//! "Find out what writes/accesses this address" using x86 hardware watchpoints.
//!
//! A dedicated tracer thread PTRACE_SEIZEs every thread of the target, sets
//! DR0/DR7 on each one, and collects SIGTRAPs. The CPU traps *after* the
//! instruction ran, so the reported RIP is the next instruction; the culprit is
//! decoded backwards from it. Stopping clears DR7 and detaches every thread.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, OpKind};

use crate::memory::ProcessHandle;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WatchKind {
    Writes,
    Accesses,
}

impl WatchKind {
    pub fn label(self) -> &'static str {
        match self {
            WatchKind::Writes => "writes to",
            WatchKind::Accesses => "accesses",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub insn_addr: u64,
    pub insn_len: usize,
    pub text: String,
    pub count: u64,
    pub regs: Vec<(&'static str, u64)>,
}

#[derive(Default)]
pub struct Shared {
    pub hits: Vec<Hit>,
    pub threads: usize,
    pub error: Option<String>,
    pub running: bool,
}

pub struct Watcher {
    pub addr: u64,
    pub size: usize,
    pub kind: WatchKind,
    pub shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watcher {
    pub fn start(pid: i32, addr: u64, size: usize, kind: WatchKind, bitness: u32) -> Self {
        let shared: Arc<Mutex<Shared>> = Arc::default();
        let stop = Arc::new(AtomicBool::new(false));
        let (sh, st) = (shared.clone(), stop.clone());
        shared.lock().unwrap().running = true;
        let thread = std::thread::Builder::new()
            .name("tracer".into())
            .spawn(move || {
                if let Err(e) = trace(pid, addr, size, kind, bitness, &sh, &st) {
                    sh.lock().unwrap().error = Some(e);
                }
                sh.lock().unwrap().running = false;
            })
            .expect("spawn tracer thread");
        Self { addr, size, kind, shared, stop, thread: Some(thread) }
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop();
    }
}

// ------------------------------------------------------------------ ptrace helpers

fn dr_offset(i: usize) -> usize {
    std::mem::offset_of!(libc::user, u_debugreg) + i * 8
}

unsafe fn pt(req: libc::c_uint, tid: i32, addr: usize, data: usize) -> libc::c_long {
    libc::ptrace(req, tid, addr as *mut libc::c_void, data as *mut libc::c_void)
}

fn poke_dr(tid: i32, i: usize, v: u64) -> bool {
    unsafe { pt(libc::PTRACE_POKEUSER, tid, dr_offset(i), v as usize) == 0 }
}

fn peek_dr(tid: i32, i: usize) -> u64 {
    unsafe {
        *libc::__errno_location() = 0;
        pt(libc::PTRACE_PEEKUSER, tid, dr_offset(i), 0) as u64
    }
}

fn cont(tid: i32, sig: i32) {
    unsafe { pt(libc::PTRACE_CONT, tid, 0, sig as usize) };
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// DR7 value enabling slot 0 for `len` bytes (1, 2, 4 or 8).
fn dr7_for(kind: WatchKind, len: usize) -> u64 {
    let rw = match kind {
        WatchKind::Writes => 0b01,
        WatchKind::Accesses => 0b11,
    };
    let ln = match len {
        1 => 0b00,
        2 => 0b01,
        8 => 0b10,
        _ => 0b11,
    };
    1 | (rw << 16) | (ln << 18)
}

/// Hardware watchpoints must be aligned to their length.
fn watch_range(addr: u64, size: usize) -> (u64, usize) {
    let len = match size {
        0 | 1 => 1,
        2 => 2,
        3 | 4 => 4,
        _ => 8,
    };
    let aligned = addr & !(len as u64 - 1);
    // If the value straddles the aligned window, widen to 8 bytes.
    if addr + size.min(8) as u64 > aligned + len as u64 {
        (addr & !7, 8)
    } else {
        (aligned, len)
    }
}

fn tasks(pid: i32) -> Vec<i32> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .map(|rd| rd.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect())
        .unwrap_or_default()
}

fn trace(
    pid: i32,
    addr: u64,
    size: usize,
    kind: WatchKind,
    bitness: u32,
    shared: &Mutex<Shared>,
    stop: &AtomicBool,
) -> Result<(), String> {
    crate::process::check_owner(pid)?;
    let (waddr, wlen) = watch_range(addr, size);
    let dr7 = dr7_for(kind, wlen);
    let mem = ProcessHandle::open(pid);
    let mut tids: HashSet<i32> = HashSet::new();
    let mut armed: HashSet<i32> = HashSet::new();
    let mut hits: HashMap<u64, Hit> = HashMap::new();

    // Seize every thread; repeat to catch threads spawned meanwhile.
    for _ in 0..3 {
        for tid in tasks(pid) {
            if tids.contains(&tid) {
                continue;
            }
            let r = unsafe { pt(libc::PTRACE_SEIZE, tid, 0, libc::PTRACE_O_TRACECLONE as usize) };
            if r == 0 {
                tids.insert(tid);
                unsafe { pt(libc::PTRACE_INTERRUPT, tid, 0, 0) };
            } else if tids.is_empty() && errno() == libc::EPERM {
                return Err(format!(
                    "ptrace attach to PID {pid} was refused (EPERM). Another debugger may be attached, \
                     or the game was not started with `rcheat --allow-attach %command%` (see the README)."
                ));
            }
        }
    }
    if tids.is_empty() {
        return Err("could not attach to any thread".into());
    }
    shared.lock().unwrap().threads = tids.len();

    let mut status = 0;
    while !stop.load(Ordering::Relaxed) {
        let w = unsafe { libc::waitpid(-1, &mut status, libc::__WALL | libc::WNOHANG) };
        if w == 0 {
            std::thread::sleep(Duration::from_micros(500));
            continue;
        }
        if w < 0 {
            if errno() == libc::ECHILD {
                break; // every traced thread is gone
            }
            continue;
        }
        let tid = w;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            tids.remove(&tid);
            armed.remove(&tid);
            shared.lock().unwrap().threads = tids.len();
            if tids.is_empty() {
                break;
            }
            continue;
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }
        let sig = libc::WSTOPSIG(status);
        let event = (status >> 16) & 0xff;
        if event == libc::PTRACE_EVENT_CLONE {
            let mut new_tid: libc::c_ulong = 0;
            unsafe { pt(libc::PTRACE_GETEVENTMSG, tid, 0, &mut new_tid as *mut _ as usize) };
            tids.insert(new_tid as i32);
            shared.lock().unwrap().threads = tids.len();
            cont(tid, 0);
            continue;
        }
        if event == libc::PTRACE_EVENT_STOP {
            // Our interrupt (or a new thread's first stop): arm the watchpoint.
            tids.insert(tid);
            if !armed.contains(&tid) && poke_dr(tid, 0, waddr) && poke_dr(tid, 7, dr7) {
                armed.insert(tid);
            }
            cont(tid, 0);
            continue;
        }
        if sig == libc::SIGTRAP && peek_dr(tid, 6) & 1 != 0 {
            record_hit(tid, &mem, bitness, &mut hits, shared);
            poke_dr(tid, 6, 0);
            cont(tid, 0);
            continue;
        }
        // Not ours: deliver the signal unchanged.
        cont(tid, sig);
    }

    // ---- disarm and detach every thread
    for &tid in &tids {
        unsafe { pt(libc::PTRACE_INTERRUPT, tid, 0, 0) };
    }
    let mut pending = tids.clone();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pending.is_empty() && Instant::now() < deadline {
        let w = unsafe { libc::waitpid(-1, &mut status, libc::__WALL | libc::WNOHANG) };
        if w == 0 {
            std::thread::sleep(Duration::from_micros(200));
            continue;
        }
        if w < 0 {
            break;
        }
        let tid = w;
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            pending.remove(&tid);
            continue;
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }
        let sig = libc::WSTOPSIG(status);
        let event = (status >> 16) & 0xff;
        if event == libc::PTRACE_EVENT_CLONE {
            let mut new_tid: libc::c_ulong = 0;
            unsafe { pt(libc::PTRACE_GETEVENTMSG, tid, 0, &mut new_tid as *mut _ as usize) };
            pending.insert(new_tid as i32);
        }
        let inject = if event != 0 {
            0
        } else if sig == libc::SIGTRAP && peek_dr(tid, 6) & 1 != 0 {
            record_hit(tid, &mem, bitness, &mut hits, shared);
            0
        } else {
            sig
        };
        poke_dr(tid, 7, 0);
        poke_dr(tid, 6, 0);
        poke_dr(tid, 0, 0);
        unsafe { pt(libc::PTRACE_DETACH, tid, 0, inject as usize) };
        pending.remove(&tid);
    }
    if !pending.is_empty() {
        return Err(format!("{} thread(s) did not detach cleanly", pending.len()));
    }
    Ok(())
}

fn record_hit(tid: i32, mem: &ProcessHandle, bitness: u32, hits: &mut HashMap<u64, Hit>, shared: &Mutex<Shared>) {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    if unsafe { pt(libc::PTRACE_GETREGS, tid, 0, &mut regs as *mut _ as usize) } != 0 {
        return;
    }
    let rip = regs.rip;
    let reg_list = vec![
        ("RAX", regs.rax),
        ("RBX", regs.rbx),
        ("RCX", regs.rcx),
        ("RDX", regs.rdx),
        ("RSI", regs.rsi),
        ("RDI", regs.rdi),
        ("RBP", regs.rbp),
        ("RSP", regs.rsp),
        ("R8", regs.r8),
        ("R9", regs.r9),
        ("R10", regs.r10),
        ("R11", regs.r11),
        ("R12", regs.r12),
        ("R13", regs.r13),
        ("R14", regs.r14),
        ("R15", regs.r15),
        ("RIP", regs.rip),
    ];
    let h = hits.entry(rip).or_insert_with(|| {
        let (insn_addr, insn_len, text) = decode_previous(mem, rip, bitness);
        Hit { insn_addr, insn_len, text, count: 0, regs: Vec::new() }
    });
    h.count += 1;
    h.regs = reg_list;
    let mut list: Vec<Hit> = hits.values().cloned().collect();
    list.sort_by_key(|h| h.insn_addr);
    shared.lock().unwrap().hits = list;
}

/// Finds the instruction that ends exactly at `rip` (x86 has no backwards
/// decoding, so try each start offset and prefer one with a memory operand).
pub fn decode_previous(mem: &ProcessHandle, rip: u64, bitness: u32) -> (u64, usize, String) {
    let mut buf = [0u8; 15];
    let start = rip.saturating_sub(15);
    if !mem.read_exact(start, &mut buf) {
        return (rip, 0, "?? (code not readable)".into());
    }
    let mut fallback: Option<Instruction> = None;
    let mut chosen: Option<Instruction> = None;
    for k in (1..=15usize).rev() {
        let mut dec = Decoder::with_ip(bitness, &buf[15 - k..], rip - k as u64, DecoderOptions::NONE);
        let ins = dec.decode();
        if ins.is_invalid() || ins.len() != k {
            continue;
        }
        if (0..ins.op_count()).any(|i| ins.op_kind(i) == OpKind::Memory) {
            chosen = Some(ins);
            break;
        }
        fallback.get_or_insert(ins);
    }
    match chosen.or(fallback) {
        Some(ins) => (ins.ip(), ins.len(), format_insn(&ins)),
        None => (rip, 0, "?? (could not decode)".into()),
    }
}

pub fn format_insn(ins: &Instruction) -> String {
    let mut f = IntelFormatter::new();
    f.options_mut().set_uppercase_hex(true);
    f.options_mut().set_hex_prefix("");
    f.options_mut().set_hex_suffix("");
    let mut out = String::new();
    f.format(ins, &mut out);
    out
}

/// Disassembles `count` instructions starting at `addr`.
pub fn disassemble(mem: &ProcessHandle, addr: u64, count: usize, bitness: u32) -> Vec<(u64, Vec<u8>, String)> {
    let mut buf = vec![0u8; count * 15];
    let n = mem.read(addr, &mut buf);
    buf.truncate(n);
    let mut dec = Decoder::with_ip(bitness, &buf, addr, DecoderOptions::NONE);
    let mut out = Vec::new();
    while dec.can_decode() && out.len() < count {
        let ins = dec.decode();
        let off = (ins.ip() - addr) as usize;
        let bytes = buf[off..off + ins.len()].to_vec();
        let text = if ins.is_invalid() { "??".into() } else { format_insn(&ins) };
        out.push((ins.ip(), bytes, text));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dr7_bits() {
        assert_eq!(dr7_for(WatchKind::Writes, 4), 1 | (1 << 16) | (3 << 18));
        assert_eq!(watch_range(0x1003, 4), (0x1000, 8));
        assert_eq!(watch_range(0x1004, 4), (0x1004, 4));
        assert_eq!(watch_range(0x1006, 2), (0x1006, 2));
    }

    /// Watch a child Python process that keeps incrementing an int.
    #[test]
    fn watch_child_writes() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        let script = "import ctypes,sys,time,threading\n\
                      v=ctypes.c_int64(0)\n\
                      print(ctypes.addressof(v),flush=True)\n\
                      def w():\n    while True:\n        v.value+=1; time.sleep(0.002)\n\
                      threading.Thread(target=w,daemon=True).start()\n\
                      sys.stdin.readline()\nprint(v.value,flush=True)\n";
        let Ok(mut child) = Command::new("python3").args(["-I", "-c", script]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn() else {
            return;
        };
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        let addr: u64 = line.trim().parse().unwrap();
        std::thread::sleep(Duration::from_millis(100));

        let mut w = Watcher::start(child.id() as i32, addr, 8, WatchKind::Writes, 64);
        std::thread::sleep(Duration::from_millis(400));
        w.stop();
        let sh = w.shared.lock().unwrap();
        assert!(sh.error.is_none(), "{:?}", sh.error);
        let total: u64 = sh.hits.iter().map(|h| h.count).sum();
        assert!(total > 10, "only {total} hits");
        let h = &sh.hits[0];
        assert!(h.text.contains('['), "writer should have a memory operand: {}", h.text);
        eprintln!("writer: {:X} {}  ({} hits)", h.insn_addr, h.text, total);
        drop(sh);

        // The process must keep running normally after detaching.
        let mem = ProcessHandle::open(child.id() as i32);
        let a = mem.read_u64(addr).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let b = mem.read_u64(addr).unwrap();
        assert!(b > a, "child stopped incrementing after detach");
        child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        line.clear();
        out.read_line(&mut line).unwrap();
        assert!(child.wait().unwrap().success());
    }

    /// Read-only watch on a live game: `RCHEAT_PID=1234 cargo test --release live_watch -- --ignored --nocapture`
    /// Finds a value in the main module's data that changes on its own, watches writes for 2 s, detaches.
    #[test]
    #[ignore]
    fn live_watch() {
        use crate::memory::{modules_from_regions, read_maps, Region};
        let pid: i32 = std::env::var("RCHEAT_PID").unwrap().parse().unwrap();
        let mem = ProcessHandle::open(pid);
        let regions = read_maps(pid).unwrap();
        let modules = modules_from_regions(&regions);
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap().trim().to_ascii_lowercase();
        let main = modules
            .iter()
            .filter(|m| m.name.to_ascii_lowercase().ends_with(".exe"))
            .find(|m| comm.starts_with(&m.name.to_ascii_lowercase()[..m.name.len().min(15)]) || m.is_game_module())
            .expect("no .exe module");
        println!("main module {} at {:X}-{:X}", main.name, main.base, main.end);
        // Writable regions of the main module, falling back to all writable memory.
        let mut data: Vec<&Region> = regions.iter().filter(|r| r.write && r.read && r.start >= main.base && r.end <= main.end).collect();
        if data.is_empty() {
            data = regions.iter().filter(|r| r.write && r.read && !r.is_special()).collect();
        }
        let snap = |rs: &[&Region]| -> Vec<Vec<u8>> {
            rs.iter().map(|r| { let mut b = vec![0u8; r.len() as usize]; let n = mem.read(r.start, &mut b); b.truncate(n); b }).collect()
        };
        let a = snap(&data);
        std::thread::sleep(Duration::from_millis(150));
        let b = snap(&data);
        std::thread::sleep(Duration::from_millis(150));
        let c = snap(&data);
        // Prefer a qword that changed in both intervals.
        let mut target = None;
        'outer: for (ri, r) in data.iter().enumerate() {
            let n = a[ri].len().min(b[ri].len()).min(c[ri].len());
            for o in (0..n.saturating_sub(7)).step_by(8) {
                if a[ri][o..o + 8] != b[ri][o..o + 8] && b[ri][o..o + 8] != c[ri][o..o + 8] {
                    target = Some(r.start + o as u64);
                    break 'outer;
                }
            }
        }
        let target = target.expect("no self-changing value found in module data");
        println!("watching {} ({target:X})", crate::address::describe(target, &modules).unwrap_or_default());
        let threads_before = tasks(pid).len();

        let mut w = Watcher::start(pid, target, 8, WatchKind::Writes, 64);
        std::thread::sleep(Duration::from_secs(2));
        let threads_attached = w.shared.lock().unwrap().threads;
        w.stop();
        let sh = w.shared.lock().unwrap();
        println!("attached to {threads_attached}/{threads_before} threads, error: {:?}", sh.error);
        for h in &sh.hits {
            println!("  {:>6}x  {:<40} {}", h.count, crate::address::describe(h.insn_addr, &modules).unwrap_or(format!("{:X}", h.insn_addr)), h.text);
        }
        drop(sh);

        // Health check after detach: alive, not stopped/traced, value still changing.
        std::thread::sleep(Duration::from_millis(300));
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("game exited!");
        let state = status.lines().find(|l| l.starts_with("State:")).unwrap();
        let tracer = status.lines().find(|l| l.starts_with("TracerPid:")).unwrap();
        let mut stopped = 0;
        for t in tasks(pid) {
            if let Ok(st) = std::fs::read_to_string(format!("/proc/{pid}/task/{t}/stat")) {
                let state = st.rsplit(')').next().unwrap().split_whitespace().next().unwrap().to_string();
                if state == "t" || state == "T" { stopped += 1; }
            }
        }
        let v1 = mem.read_u64(target);
        std::thread::sleep(Duration::from_millis(200));
        let v2 = mem.read_u64(target);
        println!("after detach: {state}, {tracer}, stopped threads: {stopped}, value still changing: {}", v1 != v2);
        assert_eq!(stopped, 0);
        assert!(tracer.ends_with("\t0") || tracer.trim_end().ends_with(" 0") || tracer.split_whitespace().last() == Some("0"));
    }
}

