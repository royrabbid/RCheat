//! Reading and writing another process's memory, and parsing its memory map.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::FileExt;

#[derive(Clone, Debug)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
    pub path: String,
}

impl Region {
    pub fn len(&self) -> u64 {
        self.end - self.start
    }
    pub fn perms(&self) -> String {
        format!(
            "{}{}{}{}",
            if self.read { 'r' } else { '-' },
            if self.write { 'w' } else { '-' },
            if self.exec { 'x' } else { '-' },
            if self.shared { 's' } else { 'p' }
        )
    }
    /// Mappings that should never be scanned (kernel pages, devices, GPU buffers).
    pub fn is_special(&self) -> bool {
        self.path.starts_with("[vvar")
            || self.path == "[vsyscall]"
            || self.path.starts_with("/dev/")
            || self.path.starts_with("/SYSV")
            || self.path.contains("/drm ")
            || self.path.starts_with("/memfd:") && self.path.contains("gpu")
    }
    /// A file-backed image (executable / shared library / PE module).
    pub fn is_module(&self) -> bool {
        self.path.starts_with('/')
            && !self.path.starts_with("/dev/")
            && !self.path.starts_with("/memfd:")
            && !self.path.starts_with("/SYSV")
    }
}

pub fn read_maps(pid: i32) -> io::Result<Vec<Region>> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/maps"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        // 7f1c2a000000-7f1c2a021000 rw-p 00000000 00:00 0        [heap]
        let mut it = line.splitn(6, ' ');
        let (Some(range), Some(perms), Some(_off), Some(_dev), Some(_inode)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let path = it.next().unwrap_or("").trim_start().to_string();
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(s, 16), u64::from_str_radix(e, 16)) else {
            continue;
        };
        let p = perms.as_bytes();
        out.push(Region {
            start,
            end,
            read: p.first() == Some(&b'r'),
            write: p.get(1) == Some(&b'w'),
            exec: p.get(2) == Some(&b'x'),
            shared: p.get(3) == Some(&b's'),
            path,
        });
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: u64,
    pub end: u64,
}

/// Group file-backed mappings into modules (base = lowest mapping of that file).
pub fn modules_from_regions(regions: &[Region]) -> Vec<Module> {
    let mut mods: Vec<Module> = Vec::new();
    let mut index: std::collections::HashMap<&str, usize> = Default::default();
    for r in regions.iter().filter(|r| r.is_module()) {
        let path = r.path.trim_end_matches(" (deleted)");
        match index.get(path) {
            Some(&i) => {
                let m = &mut mods[i];
                m.base = m.base.min(r.start);
                m.end = m.end.max(r.end);
            }
            None => {
                index.insert(path, mods.len());
                mods.push(Module {
                    name: path.rsplit('/').next().unwrap_or(path).to_string(),
                    path: path.to_string(),
                    base: r.start,
                    end: r.end,
                });
            }
        }
    }
    mods.sort_by_key(|m| m.base);
    mods
}

impl Module {
    /// The game's own files, as opposed to Wine/Proton DLLs and Linux system libraries.
    pub fn is_game_module(&self) -> bool {
        let p = self.path.to_ascii_lowercase();
        !(p.starts_with("/usr/")
            || p.starts_with("/lib")
            || p.starts_with("/run/host/")
            || p.starts_with("/opt/")
            || p.contains("/lib/wine/")
            || p.contains("/lib64/wine/")
            || p.contains("/windows/system32/")
            || p.contains("/windows/syswow64/")
            || p.contains("/pressure-vessel/")
            || p.contains("/steamapps/common/proton")
            || p.contains("/steamapps/common/steamlinuxruntime")
            || p.contains("/steamrt64/")
            || p.contains("/steamrt32/")
            || p.contains("/ubuntu12_32/")
            || p.contains("/ubuntu12_64/")
            || p.contains("/compatibilitytools.d/")
            || p.contains("/fonts/")
            || p.contains("/.cache/"))
    }
}

/// Handle to a target process. Reads use `process_vm_readv` (fast, no syscall
/// per page) and fall back to `/proc/pid/mem`; writes try `process_vm_writev`
/// first and fall back to `/proc/pid/mem`, which can also patch read-only pages.
pub struct ProcessHandle {
    pub pid: i32,
    mem: Option<File>,
}

impl ProcessHandle {
    pub fn open(pid: i32) -> Self {
        let path = format!("/proc/{pid}/mem");
        let mem = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .or_else(|_| File::open(&path))
            .ok();
        Self { pid, mem }
    }

    /// Reads as many bytes as possible; returns how many were read (0 on failure).
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let n = unsafe { libc::process_vm_readv(self.pid, &local, 1, &remote, 1, 0) };
        if n > 0 {
            return n as usize;
        }
        match &self.mem {
            Some(f) => f.read_at(buf, addr).unwrap_or(0),
            None => 0,
        }
    }

    pub fn read_exact(&self, addr: u64, buf: &mut [u8]) -> bool {
        self.read(addr, buf) == buf.len()
    }

    pub fn read_vec(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; len];
        self.read_exact(addr, &mut v).then_some(v)
    }

    pub fn read_u64(&self, addr: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_exact(addr, &mut b).then(|| u64::from_le_bytes(b))
    }

    pub fn read_u32(&self, addr: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_exact(addr, &mut b).then(|| u32::from_le_bytes(b))
    }

    pub fn write(&self, addr: u64, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let local = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: data.len(),
        };
        let n = unsafe { libc::process_vm_writev(self.pid, &local, 1, &remote, 1, 0) };
        if n == data.len() as isize {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match &self.mem {
            Some(f) => f.write_all_at(data, addr),
            None => Err(err),
        }
    }

    /// Checks we are allowed to read the process at all (ptrace permission).
    pub fn probe(&self, regions: &[Region]) -> Result<(), String> {
        let Some(r) = regions.iter().find(|r| r.read && !r.is_special()) else {
            return Err("process has no readable memory".into());
        };
        let mut b = [0u8; 1];
        if self.read(r.start, &mut b) == 1 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        Err(format!(
            "Cannot read the memory of PID {} ({err}).\n\n\
             Linux only lets a program read processes it started, or that allow it.\n\
             Proton games allow it already. For a native Linux game, set its Steam\n\
             launch options to the line below, then restart the game:\n  \
             {} --allow-attach %command%\n\n\
             Last resort, until reboot (affects only your own processes):\n  \
             sudo sysctl kernel.yama.ptrace_scope=0",
            self.pid,
            std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "./rcheat".into())
        ))
    }
}

/// Detects a 32-bit PE image (PE32) at `base`, used to pick the pointer size
/// for pointer paths in 32-bit Windows games running under Proton.
pub fn is_pe32(h: &ProcessHandle, base: u64) -> bool {
    let mut mz = [0u8; 2];
    if !h.read_exact(base, &mut mz) || &mz != b"MZ" {
        return false;
    }
    let Some(lfanew) = h.read_u32(base + 0x3C) else { return false };
    let pe = base + lfanew as u64;
    let mut sig = [0u8; 4];
    if !h.read_exact(pe, &mut sig) || &sig != b"PE\0\0" {
        return false;
    }
    let mut magic = [0u8; 2];
    h.read_exact(pe + 24, &mut magic) && u16::from_le_bytes(magic) == 0x10B
}
