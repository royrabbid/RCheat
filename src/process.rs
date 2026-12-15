//! Process enumeration and Steam game detection via /proc.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: i32,
    /// Friendly name: the Windows .exe name for Proton/Wine processes, else `comm`.
    pub name: String,
    pub cmdline: String,
    pub exe: String,
    pub rss_kb: u64,
    pub uid: u32,
    pub steam_app_id: Option<u32>,
    pub game_name: Option<String>,
    /// Steam/Proton/Wine plumbing processes (reaper, wineserver, services.exe, ...).
    pub is_helper: bool,
}

impl ProcessInfo {
    pub fn title(&self) -> String {
        format!("{:08X}-{}", self.pid, self.name)
    }
}

/// Processes that Steam / Proton / Wine start alongside a game. They carry the
/// game's SteamAppId but are never the process you want to scan.
const HELPER_NAMES: &[&str] = &[
    "reaper",
    "pv-bwrap",
    "bwrap",
    "srt-bwrap",
    "pv-adverb",
    "pressure-vessel",
    "pressure-vessel-wrap",
    "steam-runtime-launcher-service",
    "steam-runtime-l",
    "steam-launch-wrapper",
    "steam-launch-wr",
    "wineserver",
    "wine",
    "wine64",
    "wine-preloader",
    "wine64-preloader",
    "python3",
    "python",
    "proton",
    "sh",
    "bash",
    "gamemoderun",
    "mangohud",
    "services.exe",
    "winedevice.exe",
    "plugplay.exe",
    "explorer.exe",
    "rpcss.exe",
    "tabtip.exe",
    "xalia.exe",
    "steam-runtime-s",
    "steam-runtime-supervisor",
    "svchost.exe",
    "conhost.exe",
    "start.exe",
    "steam.exe",
    "rundll32.exe",
    "wineboot.exe",
    "winemenubuilder.exe",
    "crashpad_handler",
    "crashpad_handler.exe",
    "steamerrorreporter",
    "steamerrorreporter.exe",
    "unitycrashhandler64.exe",
    "unitycrashhandler32.exe",
    "crashreportclient.exe",
    "easyanticheat_eos_setup.exe",
];

fn read_to_string_lossy(p: impl AsRef<Path>) -> Option<String> {
    fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn basename_any(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Pull the game folder name out of a path like `.../steamapps/common/<Game>/...`.
fn steam_common_dir(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let key = "steamapps/common/";
    let key_win = "steamapps\\common\\";
    let (idx, klen) = lower
        .find(key)
        .map(|i| (i, key.len()))
        .or_else(|| lower.find(key_win).map(|i| (i, key_win.len())))?;
    let rest = &s[idx + klen..];
    let name = rest.split(['/', '\\']).next()?.trim_matches(['\'', '"']);
    (!name.is_empty()).then(|| name.to_string())
}

/// Map of Steam app id -> game name, read from every library's appmanifest_*.acf.
pub fn steam_app_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return out;
    };
    let roots = [
        home.join(".steam/steam"),
        home.join(".steam/root"),
        home.join(".local/share/Steam"),
        home.join(".var/app/com.valvesoftware.Steam/.local/share/Steam"),
        home.join("snap/steam/common/.local/share/Steam"),
    ];
    let mut libraries: Vec<PathBuf> = Vec::new();
    for root in &roots {
        let apps = root.join("steamapps");
        if apps.is_dir() {
            libraries.push(apps.clone());
        }
        if let Some(vdf) = read_to_string_lossy(apps.join("libraryfolders.vdf")) {
            for line in vdf.lines() {
                let parts: Vec<&str> = line.split('"').collect();
                // "path"		"/mnt/games/SteamLibrary"
                if parts.len() >= 4 && parts[1] == "path" {
                    libraries.push(PathBuf::from(parts[3]).join("steamapps"));
                }
            }
        }
    }
    libraries.sort();
    libraries.dedup();
    for lib in libraries {
        let Ok(dir) = fs::read_dir(&lib) else { continue };
        for ent in dir.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !(fname.starts_with("appmanifest_") && fname.ends_with(".acf")) {
                continue;
            }
            let Some(text) = read_to_string_lossy(ent.path()) else { continue };
            let mut appid = None;
            let mut name = None;
            for line in text.lines() {
                let parts: Vec<&str> = line.split('"').collect();
                if parts.len() >= 4 {
                    match parts[1] {
                        "appid" if appid.is_none() => appid = parts[3].parse::<u32>().ok(),
                        "name" if name.is_none() => name = Some(parts[3].to_string()),
                        _ => {}
                    }
                }
            }
            if let (Some(id), Some(n)) = (appid, name) {
                out.insert(id, n);
            }
        }
    }
    out
}

fn env_var(environ: &[u8], key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    environ
        .split(|&b| b == 0)
        .find(|kv| kv.starts_with(prefix.as_bytes()))
        .map(|kv| String::from_utf8_lossy(&kv[prefix.len()..]).into_owned())
}

pub fn read_process(pid: i32, app_names: &HashMap<u32, String>) -> Option<ProcessInfo> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let status = read_to_string_lossy(base.join("status"))?;
    let comm = read_to_string_lossy(base.join("comm"))
        .map(|s| s.trim_end().to_string())
        .unwrap_or_default();
    let cmd_raw = fs::read(base.join("cmdline")).unwrap_or_default();
    let args: Vec<String> = cmd_raw
        .split(|&b| b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let cmdline = args.join(" ");
    let exe = fs::read_link(base.join("exe"))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let mut uid = u32::MAX;
    let mut rss_kb = 0;
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Uid:") {
            uid = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(u32::MAX);
        } else if let Some(v) = line.strip_prefix("VmRSS:") {
            rss_kb = v.split_whitespace().next().and_then(|x| x.parse().ok()).unwrap_or(0);
        }
    }
    // Kernel threads have no cmdline and no memory worth scanning.
    if args.is_empty() && rss_kb == 0 {
        return None;
    }

    // Wine processes: argv[0] is the Windows path of the .exe.
    let argv0 = args.first().map(String::as_str).unwrap_or("");
    let name = if argv0.to_ascii_lowercase().ends_with(".exe") {
        basename_any(argv0).to_string()
    } else if !comm.is_empty() {
        comm.clone()
    } else {
        basename_any(&exe).to_string()
    };

    let environ = fs::read(base.join("environ")).unwrap_or_default();
    let steam_app_id = env_var(&environ, "SteamAppId")
        .or_else(|| env_var(&environ, "SteamGameId"))
        .or_else(|| env_var(&environ, "STEAM_COMPAT_APP_ID"))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&id| id != 0);
    let in_steamapps = cmdline.to_ascii_lowercase().contains("steamapps")
        || exe.to_ascii_lowercase().contains("steamapps");

    let game_name = steam_app_id
        .and_then(|id| app_names.get(&id).cloned())
        .or_else(|| steam_common_dir(&cmdline))
        .or_else(|| steam_common_dir(&exe));
    let steam_app_id = steam_app_id.or(if in_steamapps { Some(0) } else { None });

    let lname = name.to_ascii_lowercase();
    let lcomm = comm.to_ascii_lowercase();
    let is_helper = HELPER_NAMES.contains(&lname.as_str())
        || HELPER_NAMES.contains(&lcomm.as_str())
        || lname.starts_with("pressure-vessel")
        || lname.starts_with("steam-runtime")
        || exe.contains("/pressure-vessel/")
        || (steam_app_id.is_some() && lname == "steam");

    Some(ProcessInfo {
        pid,
        name,
        cmdline,
        exe,
        rss_kb,
        uid,
        steam_app_id,
        game_name,
        is_helper,
    })
}

pub fn list_processes() -> Vec<ProcessInfo> {
    let app_names = steam_app_names();
    let self_pid = std::process::id() as i32;
    let mut out: Vec<ProcessInfo> = fs::read_dir("/proc")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                .filter(|&pid| pid != self_pid)
                .filter_map(|pid| read_process(pid, &app_names))
                .collect()
        })
        .unwrap_or_default();
    out.sort_by_key(|p| p.pid);
    out
}

pub fn is_alive(pid: i32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// RCheat only ever attaches to processes that belong entirely to the user running it.
/// Even if the binary has been given `CAP_SYS_PTRACE`, root, system and other users'
/// processes (and set-uid programs) stay off limits. Games always run as the user.
pub fn check_owner(pid: i32) -> Result<(), String> {
    let me = current_uid();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("PID {pid} is gone or unreadable ({e})."))?;
    let ids: Vec<u32> = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .map(|v| v.split_whitespace().filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    // Real, effective and saved user ids must all be ours.
    if ids.len() >= 3 && ids[..3].iter().all(|&u| u == me) {
        Ok(())
    } else {
        Err(format!(
            "PID {pid} belongs to another user or to the system, so RCheat won't attach to it. \
             RCheat only works on your own processes (games always are)."
        ))
    }
}

/// True if RCheat is running with `CAP_SYS_PTRACE` in effect (for example after `setcap`).
pub fn has_ptrace_cap() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("CapEff:"))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        })
        .is_some_and(|caps| caps & (1 << 19) != 0) // bit 19 = CAP_SYS_PTRACE
}

/// True if RCheat is running as root (effective user id 0).
pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(test)]
mod owner_tests {
    use super::*;

    #[test]
    fn own_process_allowed_init_refused() {
        assert!(check_owner(std::process::id() as i32).is_ok());
        if !is_root() {
            assert!(check_owner(1).is_err(), "PID 1 (systemd, root) must be refused");
        }
    }
}
