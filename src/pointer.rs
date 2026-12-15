//! Pointer scanner: finds chains `[[module+base]+o1]+o2...` that lead to a target
//! address, so a value can be found again after the game restarts.
//!
//! 1. Build a pointer map: every aligned value in writable memory that points
//!    into readable memory, as (value, address), sorted by value.
//! 2. Walk backwards from the target: any pointer whose value lies in
//!    [target - max_offset, target] is a candidate. If it lives inside a module
//!    image it is a static base (a result); otherwise recurse on its address.

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::address::Resolver;
use crate::memory::{Module, ProcessHandle, Region};
use crate::scan::Progress;

#[derive(Clone, Debug)]
pub struct PointerParams {
    pub target: u64,
    pub max_depth: usize,
    pub max_offset: u64,
    pub ptr_size: usize,
    pub game_modules_only: bool,
    pub max_results: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PointerPath {
    pub module: String,
    pub base_off: u64,
    /// Offsets in the order they are applied, starting from the base.
    pub offsets: Vec<u64>,
}

impl PointerPath {
    /// The address-list expression, e.g. `[["game.exe"+1A0]+10]+8`.
    pub fn expr(&self) -> String {
        let mut e = if self.module.contains(['-', '+', '[', ']', ' ']) {
            format!("\"{}\"+{:X}", self.module, self.base_off)
        } else {
            format!("{}+{:X}", self.module, self.base_off)
        };
        for off in &self.offsets {
            e = format!("[{e}]+{off:X}");
        }
        e
    }
}

pub struct PointerResults {
    pub paths: Vec<PointerPath>,
    pub map_size: usize,
    pub truncated: bool,
}

struct Ranges(Vec<(u64, u64)>);

impl Ranges {
    fn contains(&self, v: u64) -> bool {
        let i = self.0.partition_point(|r| r.0 <= v);
        i > 0 && v < self.0[i - 1].1
    }
}

pub fn scan(
    h: &ProcessHandle,
    regions: &[Region],
    modules: &[Module],
    p: &PointerParams,
    progress: &Progress,
) -> Result<PointerResults, String> {
    let ps = p.ptr_size;
    let readable = Ranges(
        regions
            .iter()
            .filter(|r| r.read && !r.is_special())
            .map(|r| (r.start, r.end))
            .collect(),
    );
    let (lo, hi) = (
        readable.0.first().map(|r| r.0).unwrap_or(0),
        readable.0.last().map(|r| r.1).unwrap_or(0),
    );
    let bases: Vec<&Module> = modules.iter().filter(|m| !p.game_modules_only || m.is_game_module()).collect();
    if bases.is_empty() {
        return Err("No modules to use as static bases".into());
    }
    let base_ranges = Ranges(bases.iter().map(|m| (m.base, m.end)).collect());

    // ---- phase 1: pointer map
    let sources: Vec<&Region> = regions.iter().filter(|r| r.read && r.write && !r.is_special()).collect();
    const CHUNK: u64 = 4 << 20;
    let chunks: Vec<(u64, u64)> = sources
        .iter()
        .flat_map(|r| {
            (r.start..r.end).step_by(CHUNK as usize).map(move |a| (a, CHUNK.min(r.end - a)))
        })
        .collect();
    progress.total.store(chunks.iter().map(|c| c.1).sum(), Ordering::Relaxed);
    let parts = crate::scan::parallel(chunks.len(), progress, |i, buf| {
        let (base, len) = chunks[i];
        buf.resize(len as usize, 0);
        let n = h.read(base, buf);
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut o = 0;
        while o + ps <= n {
            let v = if ps == 8 {
                u64::from_le_bytes(buf[o..o + 8].try_into().unwrap())
            } else {
                u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()) as u64
            };
            if v >= lo && v < hi && v % 4 == 0 && readable.contains(v) {
                out.push((v, base + o as u64));
            }
            o += ps;
        }
        progress.done.fetch_add(len, Ordering::Relaxed);
        out
    });
    if progress.cancel.load(Ordering::Relaxed) {
        return Err("Pointer scan cancelled".into());
    }
    let mut map: Vec<(u64, u64)> = Vec::with_capacity(parts.iter().flatten().map(|v| v.len()).sum());
    for part in parts.into_iter().flatten() {
        map.extend(part);
    }
    map.sort_unstable();

    // ---- phase 2: backwards search from the target
    let mut search = Search {
        map: &map,
        bases: &base_ranges,
        modules: &bases,
        p,
        results: Vec::new(),
        path: Vec::new(),
        best_depth: HashMap::new(),
        steps: 0,
        progress,
        truncated: false,
    };
    // Second progress phase counts search steps.
    progress.done.store(0, Ordering::Relaxed);
    progress.total.store(STEP_BUDGET, Ordering::Relaxed);
    search.walk(p.target, p.max_depth);
    if progress.cancel.load(Ordering::Relaxed) && search.results.is_empty() {
        return Err("Pointer scan cancelled".into());
    }
    let mut paths = search.results;
    let truncated = search.truncated;
    // Shortest chains first, the game's own modules before others.
    paths.sort_by(|a, b| a.offsets.len().cmp(&b.offsets.len()).then(a.module.cmp(&b.module)).then(a.base_off.cmp(&b.base_off)));
    paths.dedup();
    Ok(PointerResults { paths, map_size: map.len(), truncated })
}

const STEP_BUDGET: u64 = 20_000_000;

struct Search<'a> {
    map: &'a [(u64, u64)],
    bases: &'a Ranges,
    modules: &'a [&'a Module],
    p: &'a PointerParams,
    results: Vec<PointerPath>,
    path: Vec<u64>,
    /// Remaining depth with which an address was already expanded.
    best_depth: HashMap<u64, usize>,
    steps: u64,
    progress: &'a Progress,
    truncated: bool,
}

impl Search<'_> {
    fn walk(&mut self, target: u64, depth: usize) {
        let lo = target.saturating_sub(self.p.max_offset);
        let start = self.map.partition_point(|e| e.0 < lo);
        let end = self.map.partition_point(|e| e.0 <= target);
        for &(val, addr) in &self.map[start..end] {
            self.steps += 1;
            if self.steps % 65536 == 0 {
                self.progress.done.store(self.steps.min(STEP_BUDGET), Ordering::Relaxed);
            }
            if self.results.len() >= self.p.max_results || self.steps >= STEP_BUDGET || self.progress.cancel.load(Ordering::Relaxed) {
                self.truncated = true;
                return;
            }
            self.path.push(target - val);
            if self.bases.contains(addr) {
                let i = self.modules.partition_point(|m| m.base <= addr) - 1;
                let m = self.modules[i];
                let mut offsets = self.path.clone();
                offsets.reverse();
                self.results.push(PointerPath { module: m.name.clone(), base_off: addr - m.base, offsets });
            } else if depth > 1 && self.best_depth.get(&addr).is_none_or(|&d| d < depth - 1) {
                self.best_depth.insert(addr, depth - 1);
                self.walk(addr, depth - 1);
            }
            self.path.pop();
        }
    }
}

/// Keeps only the paths that currently resolve to `target` (use after a restart
/// once the value's new address has been found with a normal scan).
pub fn rescan(paths: &[PointerPath], r: &Resolver, target: u64) -> Vec<PointerPath> {
    paths.iter().filter(|p| r.resolve(&p.expr()).is_ok_and(|a| a == target)).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{modules_from_regions, read_maps};
    use std::sync::atomic::AtomicU64;

    // Non-zero initialiser puts this in .data, a file-backed part of the test binary.
    static HOLDER: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn finds_two_level_chain() {
        // HOLDER -> outer (Box) ; outer[3] -> inner (Box) ; target = inner + 8
        let inner: Box<[u64; 4]> = Box::new([0xAAAA, 0x5EC12E7, 0, 0]);
        let mut outer: Box<[u64; 8]> = Box::new([0; 8]);
        outer[3] = inner.as_ptr() as u64;
        HOLDER.store(outer.as_ptr() as u64, Ordering::SeqCst);
        let target = inner.as_ptr() as u64 + 8;

        let pid = std::process::id() as i32;
        let h = ProcessHandle::open(pid);
        let regions = read_maps(pid).unwrap();
        let modules = modules_from_regions(&regions);
        let params = PointerParams { target, max_depth: 3, max_offset: 0x100, ptr_size: 8, game_modules_only: false, max_results: 100_000 };
        let res = scan(&h, &regions, &modules, &params, &Progress::default()).unwrap();
        let holder_addr = &HOLDER as *const _ as u64;
        let m = modules.iter().find(|m| m.base <= holder_addr && holder_addr < m.end).unwrap();
        let want = PointerPath { module: m.name.clone(), base_off: holder_addr - m.base, offsets: vec![0x18, 0x8] };
        assert!(res.paths.contains(&want), "expected {} among {} paths", want.expr(), res.paths.len());

        let r = Resolver { handle: Some(&h), modules: &modules, pointer_size: 8, symbols: None, bases: None };
        assert_eq!(r.resolve(&want.expr()).unwrap(), target);
        assert!(rescan(&res.paths, &r, target).contains(&want));
        std::hint::black_box((&inner, &outer));
    }

    /// `RCHEAT_PID=1234 cargo test --release live_pointer -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_pointer_scan() {
        use crate::scan::{first_scan, ScanRequest, ScanResults, ScanSettings, ScanType};
        use crate::value::ValueType;
        let pid: i32 = std::env::var("RCHEAT_PID").unwrap().parse().unwrap();
        let h = ProcessHandle::open(pid);
        let regions = read_maps(pid).unwrap();
        let modules = modules_from_regions(&regions);
        let req = ScanRequest { vt: ValueType::I64, scan_type: ScanType::Exact, value1: "100".into(), value2: String::new(), hex: false, case_insensitive: false };
        let st = ScanSettings { start: 0, end: 0x7FFF_FFFF_FFFF, writable_only: true, include_exec: false, alignment: 8 };
        let ScanResults::List { addrs, .. } = first_scan(&h, &regions, &st, &req, &Progress::default()).unwrap() else { panic!() };
        let r = Resolver { handle: Some(&h), modules: &modules, pointer_size: 8, symbols: None, bases: None };
        // Try a few non-static candidates; report the first one with paths.
        for &target in addrs.iter().filter(|&&a| crate::address::describe(a, &modules).is_none()).step_by(addrs.len().max(40) / 40).take(40) {
            let t = std::time::Instant::now();
            let params = PointerParams { target, max_depth: 4, max_offset: 0x1000, ptr_size: 8, game_modules_only: true, max_results: 100_000 };
            let res = scan(&h, &regions, &modules, &params, &Progress::default()).unwrap();
            if res.paths.is_empty() { continue; }
            let ok = rescan(&res.paths, &r, target).len();
            println!("target {target:X}: {} paths ({} still valid) in {:.2?}, map {} entries, truncated={}", res.paths.len(), ok, t.elapsed(), res.map_size, res.truncated);
            for p in res.paths.iter().take(5) { println!("   {}", p.expr()); }
            return;
        }
        println!("no paths found for sampled targets");
    }
}

