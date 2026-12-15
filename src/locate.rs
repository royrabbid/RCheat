//! Locating a table's base objects by reading memory.
//!
//! Cheat Engine tables often reach their values through a base pointer that a
//! script captures, e.g. `[[pHeroController]+250]+21C`. RCheat finds that object
//! from values the user can see instead: it scans for one value, walks the
//! table's own pointer path backwards (which pointer points at this struct?),
//! and checks every other value the user typed along the way. Read-only.

use std::sync::atomic::Ordering;

use crate::memory::{ProcessHandle, Region};
use crate::scan::Progress;
use crate::value::{self, ValueType};

/// A path from a table base: the value lives at
/// `a = [base]; for o in offsets[..n-1] { a = read_ptr(a + o) }; a + offsets[n-1]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasePath {
    /// Lower-case base name.
    pub base: String,
    pub offsets: Vec<i64>,
}

/// Parses `[base]+o`, `[[base]+o1]+o2`, … (hex offsets, `+` or `-`, final offset optional).
pub fn parse_base_path(expr: &str) -> Option<BasePath> {
    let s: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
    parse_inner(&s)
}

fn parse_inner(s: &str) -> Option<BasePath> {
    if !s.starts_with('[') {
        return None;
    }
    let mut depth = 0;
    let mut close = None;
    for (i, ch) in s.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close?;
    let (inner, rest) = (&s[1..close], &s[close + 1..]);
    let off = if rest.is_empty() { 0 } else { parse_off(rest)? };
    if is_ident(inner) {
        return Some(BasePath { base: inner.to_ascii_lowercase(), offsets: vec![off] });
    }
    let mut p = parse_inner(inner)?;
    p.offsets.push(off);
    Some(p)
}

fn parse_off(s: &str) -> Option<i64> {
    let (neg, digits) = match s.as_bytes().first()? {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => return None,
    };
    let v = i64::from_str_radix(digits, 16).ok()?;
    Some(if neg { -v } else { v })
}

fn is_ident(s: &str) -> bool {
    let mut ch = s.chars();
    matches!(ch.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

/// One value the user can see in the game, at a path under the base.
#[derive(Clone, Debug)]
pub struct Clue {
    pub path: BasePath,
    pub vt: ValueType,
    pub text: String,
}

enum Want {
    Bytes(Vec<u8>),
    F32(f64, f64),
    F64(f64, f64),
}

impl Want {
    fn new(vt: ValueType, text: &str) -> Result<Self, String> {
        let tol = |t: &str| 0.5 * 10f64.powi(-value::typed_decimals(t)) + 1e-9;
        Ok(match vt {
            ValueType::F32 => Want::F32(value::parse_float(text).ok_or("not a number")?, tol(text)),
            ValueType::F64 => Want::F64(value::parse_float(text).ok_or("not a number")?, tol(text)),
            ValueType::Byte | ValueType::I16 | ValueType::I32 | ValueType::I64 => Want::Bytes(value::parse_value(vt, text, false)?),
            _ => return Err("only number types can be used to locate a base".into()),
        })
    }

    fn size(&self) -> usize {
        match self {
            Want::Bytes(b) => b.len(),
            Want::F32(..) => 4,
            Want::F64(..) => 8,
        }
    }

    fn matches(&self, b: &[u8]) -> bool {
        match self {
            Want::Bytes(w) => b.len() >= w.len() && &b[..w.len()] == w.as_slice(),
            Want::F32(v, t) => b.len() >= 4 && (f32::from_le_bytes(b[..4].try_into().unwrap()) as f64 - v).abs() <= *t,
            Want::F64(v, t) => b.len() >= 8 && (f64::from_le_bytes(b[..8].try_into().unwrap()) - v).abs() <= *t,
        }
    }
}

fn read_ptr(h: &ProcessHandle, ps: usize, addr: u64) -> Option<u64> {
    if ps == 4 {
        h.read_u32(addr).map(u64::from)
    } else {
        h.read_u64(addr)
    }
}

/// Follows `offsets` from `start` (an object address): derefs after every offset but the last.
pub fn follow(h: &ProcessHandle, ps: usize, start: u64, offsets: &[i64]) -> Option<u64> {
    let (last, mid) = offsets.split_last()?;
    let mut a = start;
    for &o in mid {
        a = read_ptr(h, ps, a.wrapping_add(o as u64))?;
        if a == 0 {
            return None;
        }
    }
    Some(a.wrapping_add(*last as u64))
}

struct Check {
    offsets: Vec<i64>,
    want: Want,
}

impl Check {
    fn holds_from(&self, h: &ProcessHandle, ps: usize, level: usize, a: u64) -> bool {
        let Some(addr) = follow(h, ps, a, &self.offsets[level..]) else { return false };
        let mut b = [0u8; 8];
        let n = self.want.size();
        h.read_exact(addr, &mut b[..n]) && self.want.matches(&b[..n])
    }
}

const CHUNK: u64 = 4 << 20;
const MAX_CANDIDATES: usize = 20_000_000;

fn chunks(regions: &[Region]) -> Vec<(u64, u64)> {
    regions
        .iter()
        .filter(|r| r.read && r.write && !r.is_special())
        .flat_map(|r| (r.start..r.end).step_by(CHUNK as usize).map(move |a| (a, CHUNK.min(r.end - a))))
        .collect()
}

/// Finds the object address(es) of a table base from values the user can see.
/// `clues[0]` is the anchor that gets scanned for, so it should be a distinctive
/// 4- or 8-byte value. Returns verified candidates (all clues hold), best first.
pub fn locate(h: &ProcessHandle, regions: &[Region], ps: usize, clues: &[Clue], progress: &Progress) -> Result<Vec<u64>, String> {
    let anchor = clues.first().ok_or("enter at least one value")?;
    let checks: Vec<Check> = clues
        .iter()
        .map(|c| Ok(Check { offsets: c.path.offsets.clone(), want: Want::new(c.vt, &c.text).map_err(|e| format!("{}: {e}", c.text))? }))
        .collect::<Result<_, String>>()?;
    let n = anchor.path.offsets.len();
    let chunks = chunks(regions);
    let bytes: u64 = chunks.iter().map(|c| c.1).sum();
    progress.total.store(bytes * n as u64, Ordering::Relaxed);
    progress.done.store(0, Ordering::Relaxed);

    // Checks usable at `level` (an address reached after `level` derefs): those whose path
    // shares the anchor's first `level` offsets and continues past them.
    let usable = |level: usize| -> Vec<&Check> {
        checks
            .iter()
            .filter(|c| c.offsets.len() > level && c.offsets[..level] == anchor.path.offsets[..level])
            .collect()
    };
    let keep = |level: usize, cands: Vec<u64>| -> Vec<u64> {
        let cs = usable(level);
        let mut v: Vec<u64> = cands
            .into_iter()
            .filter(|&a| a % ps as u64 == 0 && cs.iter().all(|c| c.holds_from(h, ps, level, a)))
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };

    // ---- level n-1: scan for the anchor value
    let want = &checks[0].want;
    let size = want.size();
    let align = size.clamp(1, 4);
    let last = *anchor.path.offsets.last().unwrap();
    let parts = crate::scan::parallel(chunks.len(), progress, |i, buf| {
        let (base, len) = chunks[i];
        buf.resize(len as usize, 0);
        let got = h.read(base, buf);
        let mut out = Vec::new();
        let mut o = 0;
        while o + size <= got {
            if want.matches(&buf[o..o + size]) {
                out.push((base + o as u64).wrapping_sub(last as u64));
            }
            o += align;
        }
        progress.done.fetch_add(len, Ordering::Relaxed);
        out
    });
    check_cancel(progress)?;
    let found: usize = parts.iter().flatten().map(Vec::len).sum();
    if found > MAX_CANDIDATES {
        return Err(format!(
            "{found} places hold that first value. Put a more distinctive value first (a larger number works best)."
        ));
    }
    let mut cands = keep(n - 1, parts.into_iter().flatten().flatten().collect());

    // ---- levels n-2 … 0: which pointers point at the candidates?
    for level in (0..n - 1).rev() {
        if cands.is_empty() {
            break;
        }
        let off = anchor.path.offsets[level];
        let bloom = Bloom::new(&cands);
        let parts = crate::scan::parallel(chunks.len(), progress, |i, buf| {
            let (base, len) = chunks[i];
            buf.resize(len as usize, 0);
            let got = h.read(base, buf);
            let mut out = Vec::new();
            let mut o = 0;
            while o + ps <= got {
                let v = if ps == 8 {
                    u64::from_le_bytes(buf[o..o + 8].try_into().unwrap())
                } else {
                    u32::from_le_bytes(buf[o..o + 4].try_into().unwrap()) as u64
                };
                if bloom.maybe(v) && cands.binary_search(&v).is_ok() {
                    out.push((base + o as u64).wrapping_sub(off as u64));
                }
                o += ps;
            }
            progress.done.fetch_add(len, Ordering::Relaxed);
            out
        });
        check_cancel(progress)?;
        cands = keep(level, parts.into_iter().flatten().flatten().collect());
    }
    progress.done.store(progress.total.load(Ordering::Relaxed), Ordering::Relaxed);
    cands.truncate(100);
    Ok(cands)
}

fn check_cancel(p: &Progress) -> Result<(), String> {
    if p.cancel.load(Ordering::Relaxed) {
        Err("Search cancelled".into())
    } else {
        Ok(())
    }
}

/// Cheap pre-filter for "is this pointer one of the candidates?".
struct Bloom(Vec<u64>);

impl Bloom {
    const BITS: u32 = 26;

    fn key(v: u64) -> usize {
        (((v >> 3) ^ (v >> 29)) & ((1u64 << Self::BITS) - 1)) as usize
    }

    fn new(vals: &[u64]) -> Self {
        let mut b = vec![0u64; 1 << (Self::BITS - 6)];
        for &v in vals {
            let k = Self::key(v);
            b[k >> 6] |= 1 << (k & 63);
        }
        Bloom(b)
    }

    fn maybe(&self, v: u64) -> bool {
        let k = Self::key(v);
        self.0[k >> 6] & (1 << (k & 63)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_paths() {
        assert_eq!(parse_base_path("[pHeroController]+B1C"), Some(BasePath { base: "pherocontroller".into(), offsets: vec![0xB1C] }));
        assert_eq!(
            parse_base_path("[[[ [pHero]+610]+A4]+78]+20"),
            Some(BasePath { base: "phero".into(), offsets: vec![0x610, 0xA4, 0x78, 0x20] })
        );
        assert_eq!(parse_base_path("[pGameMap]"), Some(BasePath { base: "pgamemap".into(), offsets: vec![0] }));
        assert_eq!(parse_base_path("[[p]+8]-10"), Some(BasePath { base: "p".into(), offsets: vec![8, -0x10] }));
        assert_eq!(parse_base_path("game.exe+10"), None);
        assert_eq!(parse_base_path("[[game.exe+10]+4]"), None);
    }

    /// Builds a hero → player-data pair in this process and finds the hero from two values.
    #[test]
    fn locates_object_in_own_process() {
        let mut data = vec![0u32; 0x100];
        data[0x21C / 4] = 0x5EED_1234;
        data[0x240 / 4] = 0x0BAD_F00D;
        let mut hero = vec![0u64; 0x100];
        hero[0x250 / 8] = data.as_ptr() as u64;
        let hero_addr = hero.as_ptr() as u64;

        let pid = std::process::id() as i32;
        let h = ProcessHandle::open(pid);
        let regions = crate::memory::read_maps(pid).unwrap();
        let path = |o: Vec<i64>| BasePath { base: "phero".into(), offsets: o };
        let clues = vec![
            Clue { path: path(vec![0x250, 0x21C]), vt: ValueType::I32, text: format!("{}", 0x5EED_1234u32) },
            Clue { path: path(vec![0x250, 0x240]), vt: ValueType::I32, text: format!("{}", 0x0BAD_F00Du32) },
        ];
        let found = locate(&h, &regions, 8, &clues, &Progress::default()).unwrap();
        assert!(found.contains(&hero_addr), "hero {hero_addr:X} not in {found:X?}");
        assert_eq!(follow(&h, 8, hero_addr, &[0x250, 0x21C]), Some(data.as_ptr() as u64 + 0x21C));
        drop((data, hero));
    }
}
