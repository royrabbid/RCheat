//! The memory scanner: first scan, next scan, unknown-initial-value snapshots.
//! Work is split into chunks and spread over all CPU cores.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::memory::{ProcessHandle, Region};
use crate::value::{parse_float, parse_int, parse_pattern, typed_decimals, ValueType};

const CHUNK: u64 = 4 * 1024 * 1024;
/// Hard cap so a scan for "0" can't eat all RAM.
pub const MAX_RESULTS: usize = 150_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanType {
    Exact,
    Bigger,
    Smaller,
    Between,
    Unknown,
    Increased,
    IncreasedBy,
    Decreased,
    DecreasedBy,
    Changed,
    Unchanged,
}

impl ScanType {
    pub fn label(self) -> &'static str {
        match self {
            ScanType::Exact => "Exact Value",
            ScanType::Bigger => "Bigger than...",
            ScanType::Smaller => "Smaller than...",
            ScanType::Between => "Value between...",
            ScanType::Unknown => "Unknown initial value",
            ScanType::Increased => "Increased value",
            ScanType::IncreasedBy => "Increased value by ...",
            ScanType::Decreased => "Decreased value",
            ScanType::DecreasedBy => "Decreased value by ...",
            ScanType::Changed => "Changed value",
            ScanType::Unchanged => "Unchanged value",
        }
    }

    pub fn available(first: bool, vt: ValueType) -> Vec<ScanType> {
        use ScanType::*;
        if !vt.is_numeric() {
            return if first { vec![Exact] } else { vec![Exact, Changed, Unchanged] };
        }
        if first {
            vec![Exact, Bigger, Smaller, Between, Unknown]
        } else {
            vec![Exact, Bigger, Smaller, Between, Increased, IncreasedBy, Decreased, DecreasedBy, Changed, Unchanged]
        }
    }

    pub fn value_count(self) -> usize {
        use ScanType::*;
        match self {
            Exact | Bigger | Smaller | IncreasedBy | DecreasedBy => 1,
            Between => 2,
            Unknown | Increased | Decreased | Changed | Unchanged => 0,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanSettings {
    pub start: u64,
    pub end: u64,
    pub writable_only: bool,
    pub include_exec: bool,
    pub alignment: usize,
}

#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

impl Progress {
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 {
            0.0
        } else {
            (self.done.load(Ordering::Relaxed) as f64 / t as f64).min(1.0) as f32
        }
    }
}

pub struct SnapChunk {
    pub base: u64,
    /// Number of start offsets in this chunk; `data` has `size - 1` extra bytes of overlap.
    pub scan_len: u64,
    pub data: Vec<u8>,
}

pub enum ScanResults {
    /// Unknown initial value: a copy of memory, compared on the next scan.
    Snapshot { chunks: Vec<SnapChunk>, size: usize, align: usize },
    /// Matching addresses with the value each had at the last scan.
    List { addrs: Vec<u64>, values: Vec<u8>, size: usize },
}

impl ScanResults {
    pub fn count(&self) -> u64 {
        match self {
            ScanResults::Snapshot { chunks, size, align } => chunks
                .iter()
                .map(|c| {
                    let usable = c.data.len().saturating_sub(size - 1).min(c.scan_len as usize);
                    let first = (align - (c.base as usize % align)) % align;
                    usable.saturating_sub(first).div_ceil(*align) as u64
                })
                .sum(),
            ScanResults::List { addrs, .. } => addrs.len() as u64,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            ScanResults::Snapshot { size, .. } | ScanResults::List { size, .. } => *size,
        }
    }

    pub fn entry(&self, i: usize) -> Option<(u64, &[u8])> {
        match self {
            ScanResults::List { addrs, values, size } => {
                Some((*addrs.get(i)?, &values[i * size..(i + 1) * size]))
            }
            ScanResults::Snapshot { .. } => None,
        }
    }
}

// ---------------------------------------------------------------- matchers

pub trait Matcher: Sync {
    fn size(&self) -> usize;
    fn first(&self, cur: &[u8]) -> bool;
    fn next(&self, cur: &[u8], old: &[u8]) -> bool;
}

trait Num: Copy + PartialOrd + Send + Sync + 'static {
    const SIZE: usize;
    fn read(b: &[u8]) -> Self;
    fn parse(s: &str, hex: bool) -> Option<Self>;
    fn add(self, o: Self) -> Self;
    fn sub(self, o: Self) -> Self;
    /// Equality; floats are compared after rounding to `round` (10^decimals).
    fn eq_r(self, o: Self, round: f64) -> bool;
}

macro_rules! int_num {
    ($t:ty) => {
        impl Num for $t {
            const SIZE: usize = std::mem::size_of::<$t>();
            #[inline(always)]
            fn read(b: &[u8]) -> Self {
                <$t>::from_le_bytes(b[..Self::SIZE].try_into().unwrap())
            }
            fn parse(s: &str, hex: bool) -> Option<Self> {
                let v = parse_int(s, hex)?;
                // Accept both signed and unsigned spellings (e.g. 4294967295 for -1).
                if v < i64::MIN as i128 || v > u64::MAX as i128 {
                    return None;
                }
                Some(v as $t)
            }
            #[inline(always)]
            fn add(self, o: Self) -> Self {
                self.wrapping_add(o)
            }
            #[inline(always)]
            fn sub(self, o: Self) -> Self {
                self.wrapping_sub(o)
            }
            #[inline(always)]
            fn eq_r(self, o: Self, _: f64) -> bool {
                self == o
            }
        }
    };
}
int_num!(u8);
int_num!(i16);
int_num!(i32);
int_num!(i64);

macro_rules! float_num {
    ($t:ty, $bits:ty) => {
        impl Num for $t {
            const SIZE: usize = std::mem::size_of::<$t>();
            #[inline(always)]
            fn read(b: &[u8]) -> Self {
                <$t>::from_le_bytes(b[..Self::SIZE].try_into().unwrap())
            }
            fn parse(s: &str, hex: bool) -> Option<Self> {
                if hex {
                    Some(<$t>::from_bits(parse_int(s, true)? as $bits))
                } else {
                    parse_float(s).map(|v| v as $t)
                }
            }
            #[inline(always)]
            fn add(self, o: Self) -> Self {
                self + o
            }
            #[inline(always)]
            fn sub(self, o: Self) -> Self {
                self - o
            }
            #[inline(always)]
            fn eq_r(self, o: Self, round: f64) -> bool {
                // Cheat Engine "rounded" matching: 100 matches 99.5 ..< 100.5.
                let a = self as f64;
                a.is_finite() && (a * round).round() == (o as f64 * round).round()
            }
        }
    };
}
float_num!(f32, u32);
float_num!(f64, u64);

#[derive(Clone, Copy)]
enum Cmp<T> {
    Exact(T),
    Bigger(T),
    Smaller(T),
    Between(T, T),
    Unknown,
    Increased,
    IncBy(T),
    Decreased,
    DecBy(T),
    Changed,
    Unchanged,
}

struct NumMatcher<T: Num> {
    cmp: Cmp<T>,
    round: f64,
}

impl<T: Num> Matcher for NumMatcher<T> {
    #[inline(always)]
    fn size(&self) -> usize {
        T::SIZE
    }
    #[inline(always)]
    fn first(&self, cur: &[u8]) -> bool {
        let v = T::read(cur);
        match self.cmp {
            Cmp::Exact(x) => v.eq_r(x, self.round),
            Cmp::Bigger(x) => v > x,
            Cmp::Smaller(x) => v < x,
            Cmp::Between(a, b) => v >= a && v <= b,
            _ => true,
        }
    }
    #[inline(always)]
    fn next(&self, cur: &[u8], old: &[u8]) -> bool {
        match self.cmp {
            Cmp::Changed => cur[..T::SIZE] != old[..T::SIZE],
            Cmp::Unchanged => cur[..T::SIZE] == old[..T::SIZE],
            Cmp::Increased => T::read(cur) > T::read(old),
            Cmp::Decreased => T::read(cur) < T::read(old),
            Cmp::IncBy(d) => T::read(cur).eq_r(T::read(old).add(d), self.round),
            Cmp::DecBy(d) => T::read(cur).eq_r(T::read(old).sub(d), self.round),
            Cmp::Unknown => true,
            _ => self.first(cur),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum BytesMode {
    Exact,
    Changed,
    Unchanged,
}

struct BytesMatcher {
    pat: Vec<Option<u8>>,
    first_byte: Option<u8>,
    mode: BytesMode,
    case_insensitive: bool,
}

impl Matcher for BytesMatcher {
    fn size(&self) -> usize {
        self.pat.len()
    }
    #[inline(always)]
    fn first(&self, cur: &[u8]) -> bool {
        if self.case_insensitive {
            return self
                .pat
                .iter()
                .zip(cur)
                .all(|(p, c)| p.is_none_or(|p| p.eq_ignore_ascii_case(c)));
        }
        if let Some(f) = self.first_byte {
            if cur[0] != f {
                return false;
            }
        }
        self.pat.iter().zip(cur).all(|(p, c)| p.is_none_or(|p| p == *c))
    }
    fn next(&self, cur: &[u8], old: &[u8]) -> bool {
        let n = self.pat.len();
        match self.mode {
            BytesMode::Exact => self.first(cur),
            BytesMode::Changed => cur[..n] != old[..n],
            BytesMode::Unchanged => cur[..n] == old[..n],
        }
    }
}

/// Everything needed to start a scan, as entered in the UI.
#[derive(Clone, Debug)]
pub struct ScanRequest {
    pub vt: ValueType,
    pub scan_type: ScanType,
    pub value1: String,
    pub value2: String,
    pub hex: bool,
    pub case_insensitive: bool,
}

/// Builds the matcher for a request and calls `f` with it (monomorphised per type).
macro_rules! with_matcher {
    ($req:expr, $size_hint:expr, |$m:ident| $body:expr) => {{
        let req: &ScanRequest = $req;
        let need = |s: &str| -> Result<(), String> {
            if s.trim().is_empty() { Err("Enter a value to scan for".to_string()) } else { Ok(()) }
        };
        macro_rules! num {
            ($t:ty) => {{
                let p = |s: &str| -> Result<$t, String> {
                    need(s)?;
                    <$t as Num>::parse(s, req.hex)
                        .ok_or_else(|| format!("\"{}\" is not a valid {}", s.trim(), req.vt.label()))
                };
                let cmp = match req.scan_type {
                    ScanType::Exact => Cmp::Exact(p(&req.value1)?),
                    ScanType::Bigger => Cmp::Bigger(p(&req.value1)?),
                    ScanType::Smaller => Cmp::Smaller(p(&req.value1)?),
                    ScanType::Between => {
                        let (a, b) = (p(&req.value1)?, p(&req.value2)?);
                        if a <= b { Cmp::Between(a, b) } else { Cmp::Between(b, a) }
                    }
                    ScanType::Unknown => Cmp::Unknown,
                    ScanType::Increased => Cmp::Increased,
                    ScanType::IncreasedBy => Cmp::IncBy(p(&req.value1)?),
                    ScanType::Decreased => Cmp::Decreased,
                    ScanType::DecreasedBy => Cmp::DecBy(p(&req.value1)?),
                    ScanType::Changed => Cmp::Changed,
                    ScanType::Unchanged => Cmp::Unchanged,
                };
                let round = if req.hex { 1e15 } else { 10f64.powi(typed_decimals(&req.value1).min(15)) };
                let $m = NumMatcher::<$t> { cmp, round };
                $body
            }};
        }
        match req.vt {
            ValueType::Byte => num!(u8),
            ValueType::I16 => num!(i16),
            ValueType::I32 => num!(i32),
            ValueType::I64 => num!(i64),
            ValueType::F32 => num!(f32),
            ValueType::F64 => num!(f64),
            ValueType::String | ValueType::ByteArray => {
                let mode = match req.scan_type {
                    ScanType::Changed => BytesMode::Changed,
                    ScanType::Unchanged => BytesMode::Unchanged,
                    _ => BytesMode::Exact,
                };
                let pat: Vec<Option<u8>> = if mode != BytesMode::Exact {
                    vec![None; $size_hint]
                } else if req.vt == ValueType::String {
                    if req.value1.is_empty() {
                        return Err("Enter a string to scan for".into());
                    }
                    req.value1.bytes().map(Some).collect()
                } else {
                    parse_pattern(&req.value1)?
                };
                let $m = BytesMatcher {
                    first_byte: pat.first().copied().flatten(),
                    pat,
                    mode,
                    case_insensitive: req.case_insensitive && req.vt == ValueType::String,
                };
                $body
            }
        }
    }};
}

/// Size in bytes of the values a request scans for.
pub fn request_size(req: &ScanRequest) -> Result<usize, String> {
    match req.vt {
        ValueType::String => Ok(req.value1.len()),
        ValueType::ByteArray => Ok(parse_pattern(&req.value1)?.len()),
        vt => Ok(vt.fixed_size().unwrap()),
    }
}

// ---------------------------------------------------------------- engine

struct Chunk {
    base: u64,
    scan_len: u64,
    read_len: u64,
}

fn build_chunks(regions: &[Region], s: &ScanSettings, size: usize) -> Vec<Chunk> {
    let mut out = Vec::new();
    for r in regions {
        if !r.read || r.is_special() || (s.writable_only && !r.write) || (!s.include_exec && r.exec && !r.write) {
            continue;
        }
        let start = r.start.max(s.start);
        let end = r.end.min(s.end);
        if end <= start || end - start < size as u64 {
            continue;
        }
        let mut a = start;
        while a < end {
            let scan_len = CHUNK.min(end - a);
            let read_len = (scan_len + size as u64 - 1).min(end - a);
            out.push(Chunk { base: a, scan_len, read_len });
            a += scan_len;
        }
    }
    out
}

fn threads() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(32)
}

/// Runs `work(index)` for every index across all cores; returns per-index results in order.
pub(crate) fn parallel<R: Send>(n: usize, progress: &Progress, work: impl Fn(usize, &mut Vec<u8>) -> R + Sync) -> Vec<Option<R>> {
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = (0..n).map(|_| Mutex::new(None)).collect();
    std::thread::scope(|sc| {
        for _ in 0..threads().min(n.max(1)) {
            sc.spawn(|| {
                let mut buf = Vec::new();
                loop {
                    if progress.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= n {
                        break;
                    }
                    let r = work(i, &mut buf);
                    *slots[i].lock().unwrap() = Some(r);
                }
            });
        }
    });
    slots.into_iter().map(|m| m.into_inner().unwrap()).collect()
}

fn merge(parts: Vec<Option<(Vec<u64>, Vec<u8>)>>, size: usize, progress: &Progress) -> Result<ScanResults, String> {
    if progress.cancel.load(Ordering::Relaxed) {
        return Err("Scan cancelled".into());
    }
    let total: usize = parts.iter().flatten().map(|p| p.0.len()).sum();
    if total > MAX_RESULTS {
        return Err(format!(
            "{total} results is too many to keep in memory. Narrow the scan (another value, \
             a smaller address range, or \"Unknown initial value\" followed by a next scan)."
        ));
    }
    let mut addrs = Vec::with_capacity(total);
    let mut values = Vec::with_capacity(total * size);
    for (a, v) in parts.into_iter().flatten() {
        addrs.extend_from_slice(&a);
        values.extend_from_slice(&v);
    }
    Ok(ScanResults::List { addrs, values, size })
}

#[inline(always)]
fn first_offset(base: u64, align: usize) -> usize {
    let a = align as u64;
    ((a - base % a) % a) as usize
}

fn first_scan_impl<M: Matcher>(
    h: &ProcessHandle,
    chunks: &[Chunk],
    m: &M,
    align: usize,
    progress: &Progress,
) -> Result<ScanResults, String> {
    let size = m.size();
    let found = AtomicUsize::new(0);
    let parts = parallel(chunks.len(), progress, |i, buf| {
        let c = &chunks[i];
        buf.resize(c.read_len as usize, 0);
        let n = h.read(c.base, buf);
        let mut addrs = Vec::new();
        let mut vals = Vec::new();
        if n >= size && found.load(Ordering::Relaxed) <= MAX_RESULTS {
            let last = (n - size).min(c.scan_len as usize - 1);
            let mut o = first_offset(c.base, align);
            while o <= last {
                let cur = &buf[o..o + size];
                if m.first(cur) {
                    addrs.push(c.base + o as u64);
                    vals.extend_from_slice(cur);
                }
                o += align;
            }
        }
        found.fetch_add(addrs.len(), Ordering::Relaxed);
        progress.done.fetch_add(c.scan_len, Ordering::Relaxed);
        (addrs, vals)
    });
    merge(parts, size, progress)
}

fn snapshot(h: &ProcessHandle, chunks: &[Chunk], size: usize, align: usize, progress: &Progress) -> Result<ScanResults, String> {
    let parts = parallel(chunks.len(), progress, |i, _| {
        let c = &chunks[i];
        let mut data = vec![0u8; c.read_len as usize];
        let n = h.read(c.base, &mut data);
        data.truncate(n);
        progress.done.fetch_add(c.scan_len, Ordering::Relaxed);
        (n >= size).then(|| SnapChunk { base: c.base, scan_len: c.scan_len, data })
    });
    if progress.cancel.load(Ordering::Relaxed) {
        return Err("Scan cancelled".into());
    }
    Ok(ScanResults::Snapshot { chunks: parts.into_iter().flatten().flatten().collect(), size, align })
}

fn next_from_snapshot<M: Matcher>(
    h: &ProcessHandle,
    chunks: &[SnapChunk],
    size: usize,
    align: usize,
    m: &M,
    progress: &Progress,
) -> Result<ScanResults, String> {
    let parts = parallel(chunks.len(), progress, |i, buf| {
        let c = &chunks[i];
        buf.resize(c.data.len(), 0);
        let n = h.read(c.base, buf).min(c.data.len());
        let mut addrs = Vec::new();
        let mut vals = Vec::new();
        if n >= size {
            let last = (n - size).min(c.scan_len as usize - 1);
            let mut o = first_offset(c.base, align);
            while o <= last {
                let cur = &buf[o..o + size];
                if m.next(cur, &c.data[o..o + size]) {
                    addrs.push(c.base + o as u64);
                    vals.extend_from_slice(cur);
                }
                o += align;
            }
        }
        progress.done.fetch_add(c.scan_len, Ordering::Relaxed);
        (addrs, vals)
    });
    merge(parts, size, progress)
}

fn next_from_list<M: Matcher>(
    h: &ProcessHandle,
    addrs: &[u64],
    values: &[u8],
    size: usize,
    m: &M,
    progress: &Progress,
) -> Result<ScanResults, String> {
    const BATCH: usize = 1 << 16;
    const MAX_SPAN: u64 = 64 * 1024;
    let batches = addrs.len().div_ceil(BATCH);
    let parts = parallel(batches, progress, |b, buf| {
        let lo = b * BATCH;
        let hi = (lo + BATCH).min(addrs.len());
        let mut out_a = Vec::new();
        let mut out_v = Vec::new();
        let mut tmp = vec![0u8; size];
        let mut i = lo;
        while i < hi {
            // Group nearby addresses into one read.
            let base = addrs[i];
            let mut j = i + 1;
            while j < hi && addrs[j] + size as u64 - base <= MAX_SPAN {
                j += 1;
            }
            let span = (addrs[j - 1] + size as u64 - base) as usize;
            buf.resize(span, 0);
            let n = h.read(base, &mut buf[..span]);
            for k in i..j {
                let off = (addrs[k] - base) as usize;
                let old = &values[k * size..(k + 1) * size];
                // Group read came up short (unmapped gap): fall back to a single read.
                let cur: Option<&[u8]> = if off + size <= n {
                    Some(&buf[off..off + size])
                } else if h.read_exact(addrs[k], &mut tmp) {
                    Some(&tmp)
                } else {
                    None
                };
                if let Some(cur) = cur {
                    if m.next(cur, old) {
                        out_a.push(addrs[k]);
                        out_v.extend_from_slice(cur);
                    }
                }
            }
            i = j;
        }
        progress.done.fetch_add((hi - lo) as u64, Ordering::Relaxed);
        (out_a, out_v)
    });
    merge(parts, size, progress)
}

pub fn first_scan(
    h: &ProcessHandle,
    regions: &[Region],
    settings: &ScanSettings,
    req: &ScanRequest,
    progress: &Progress,
) -> Result<ScanResults, String> {
    let size = request_size(req)?;
    if size == 0 {
        return Err("Enter a value to scan for".into());
    }
    let align = if req.vt.is_numeric() { settings.alignment.max(1) } else { 1 };
    let chunks = build_chunks(regions, settings, size);
    if chunks.is_empty() {
        return Err("No memory regions match the scan options".into());
    }
    progress.total.store(chunks.iter().map(|c| c.scan_len).sum(), Ordering::Relaxed);
    if req.scan_type == ScanType::Unknown {
        return snapshot(h, &chunks, size, align, progress);
    }
    with_matcher!(req, size, |m| first_scan_impl(h, &chunks, &m, align, progress))
}

pub fn next_scan(h: &ProcessHandle, prev: &ScanResults, req: &ScanRequest, progress: &Progress) -> Result<ScanResults, String> {
    let size = prev.size();
    if matches!(req.vt, ValueType::String | ValueType::ByteArray)
        && req.scan_type == ScanType::Exact
        && request_size(req)? != size
    {
        return Err(format!("The value must be {size} bytes long, like the first scan"));
    }
    match prev {
        ScanResults::Snapshot { chunks, size, align } => {
            progress.total.store(chunks.iter().map(|c| c.scan_len).sum(), Ordering::Relaxed);
            with_matcher!(req, *size, |m| next_from_snapshot(h, chunks, *size, *align, &m, progress))
        }
        ScanResults::List { addrs, values, size } => {
            progress.total.store(addrs.len() as u64, Ordering::Relaxed);
            with_matcher!(req, *size, |m| next_from_list(h, addrs, values, *size, &m, progress))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::read_maps;

    fn req(vt: ValueType, st: ScanType, v: &str) -> ScanRequest {
        ScanRequest { vt, scan_type: st, value1: v.into(), value2: String::new(), hex: false, case_insensitive: false }
    }

    /// Scans this test process's own memory end-to-end.
    #[test]
    fn scan_self() {
        let pid = std::process::id() as i32;
        let h = ProcessHandle::open(pid);
        let mut target: Box<[i32; 4]> = Box::new([0x1234_5678, 7, 8, 0x1234_5678]);
        let addr = target.as_ptr() as u64;
        let settings = ScanSettings { start: 0, end: u64::MAX, writable_only: true, include_exec: false, alignment: 4 };
        let p = Progress::default();
        let r = first_scan(&h, &read_maps(pid).unwrap(), &settings, &req(ValueType::I32, ScanType::Exact, "305419896"), &p).unwrap();
        let ScanResults::List { addrs, .. } = &r else { panic!() };
        assert!(addrs.contains(&addr) && addrs.contains(&(addr + 12)));

        target[0] = 0x1234_5679; // increase by one
        std::hint::black_box(&target);
        let r2 = next_scan(&h, &r, &req(ValueType::I32, ScanType::IncreasedBy, "1"), &p).unwrap();
        let ScanResults::List { addrs, .. } = &r2 else { panic!() };
        assert!(addrs.contains(&addr));
        assert!(!addrs.contains(&(addr + 12)));

        // Unknown initial value -> decreased.
        let r = first_scan(&h, &read_maps(pid).unwrap(), &settings, &req(ValueType::I32, ScanType::Unknown, ""), &p).unwrap();
        target[1] = 3;
        std::hint::black_box(&target);
        let r2 = next_scan(&h, &r, &req(ValueType::I32, ScanType::Decreased, ""), &p).unwrap();
        let ScanResults::List { addrs, .. } = &r2 else { panic!() };
        assert!(addrs.contains(&(addr + 4)));

        // Write through the handle.
        h.write(addr + 8, &99i32.to_le_bytes()).unwrap();
        assert_eq!(std::hint::black_box(&target)[2], 99);
    }

    #[test]
    fn float_rounding() {
        let m = NumMatcher::<f32> { cmp: Cmp::Exact(100.0), round: 1.0 };
        assert!(m.first(&100.3f32.to_le_bytes()));
        assert!(!m.first(&100.6f32.to_le_bytes()));
    }

    #[test]
    fn aob() {
        let pid = std::process::id() as i32;
        let h = ProcessHandle::open(pid);
        let data: Box<[u8; 8]> = Box::new([0xDE, 0xAD, 0x11, 0xBE, 0xEF, 0x42, 0x99, 0x01]);
        let addr = data.as_ptr() as u64;
        let settings = ScanSettings { start: 0, end: u64::MAX, writable_only: true, include_exec: false, alignment: 1 };
        let r = first_scan(&h, &read_maps(pid).unwrap(), &settings, &req(ValueType::ByteArray, ScanType::Exact, "DE AD ?? BE EF 42 99"), &Progress::default()).unwrap();
        let ScanResults::List { addrs, .. } = &r else { panic!() };
        assert!(addrs.contains(&addr));
        std::hint::black_box(&data);
    }

    /// Cross-process: scan a child Python process, find its int, overwrite it.
    #[test]
    fn scan_other_process() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let script = "import ctypes,sys\nv=ctypes.c_int32(987654321)\nprint(ctypes.addressof(v),flush=True)\nsys.stdin.readline()\nprint(v.value,flush=True)\n";
        let Ok(mut child) = Command::new("python3").args(["-I", "-c", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else {
            eprintln!("python3 not available; skipping");
            return;
        };
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr: u64 = line.trim().parse().unwrap();
        let pid = child.id() as i32;
        let h = ProcessHandle::open(pid);
        let regions = read_maps(pid).unwrap();
        h.probe(&regions).unwrap();
        let settings = ScanSettings { start: 0, end: u64::MAX, writable_only: true, include_exec: false, alignment: 4 };
        let r = first_scan(&h, &regions, &settings, &req(ValueType::I32, ScanType::Exact, "987654321"), &Progress::default()).unwrap();
        let ScanResults::List { addrs, .. } = &r else { panic!() };
        assert!(addrs.contains(&addr), "child's value not found among {} results", addrs.len());
        h.write(addr, &1337i32.to_le_bytes()).unwrap();
        child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "1337");
        child.wait().unwrap();
    }

    /// Read-only scan of a real process: `RCHEAT_PID=1234 cargo test --release live -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_process_scan() {
        let pid: i32 = std::env::var("RCHEAT_PID").expect("set RCHEAT_PID").parse().unwrap();
        let h = ProcessHandle::open(pid);
        let regions = read_maps(pid).unwrap();
        h.probe(&regions).unwrap();
        let settings = ScanSettings { start: 0, end: 0x7FFF_FFFF_FFFF, writable_only: true, include_exec: false, alignment: 4 };
        for (vt, v) in [(ValueType::I64, "100"), (ValueType::I32, "100"), (ValueType::F64, "100"), (ValueType::String, "steam")] {
            let p = Progress::default();
            let t = std::time::Instant::now();
            let r = first_scan(&h, &regions, &settings, &req(vt, ScanType::Exact, v), &p).unwrap();
            let mb = p.total.load(Ordering::Relaxed) / (1024 * 1024);
            println!("{:<8} = {:<9} -> {:>9} results, {mb} MiB in {:.2?}", vt.label(), v, r.count(), t.elapsed());
            let t = std::time::Instant::now();
            let r2 = next_scan(&h, &r, &req(vt, ScanType::Unchanged, ""), &Progress::default()).unwrap();
            println!("         next scan (unchanged) -> {:>9} in {:.2?}", r2.count(), t.elapsed());
        }
    }
}
