//! RCheat — a Cheat Engine-style memory scanner for Linux.

mod address;
mod colors;
mod ct;
mod debugger;
mod app;
mod hotkey;
mod locate;
mod memory;
mod pointer;
mod process;
mod scan;
mod table;
mod theme;
mod value;

/// `rcheat --allow-attach <command...>`: used as a Steam launch option
/// (`…/rcheat --allow-attach %command%`). Loads `librcheat_preload.so` into the game and
/// everything it starts, so RCheat can attach without setcap or sudo. Never returns.
fn allow_attach(cmd: &[String]) -> ! {
    use std::os::unix::process::CommandExt;
    let Some((prog, args)) = cmd.split_first() else {
        eprintln!("usage: rcheat --allow-attach <command> [args...]\n\
                   In Steam, set the game's launch options to: <path>/rcheat --allow-attach %command%");
        std::process::exit(2);
    };
    let mut command = std::process::Command::new(prog);
    command.args(args);
    let lib = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(|d| d.join("librcheat_preload.so")))
        .filter(|p| p.is_file());
    match lib {
        Some(lib) => {
            // Keep anything Steam already preloads (its overlay) and add ours.
            let mut preload = lib.display().to_string();
            if let Ok(old) = std::env::var("LD_PRELOAD") {
                if !old.trim().is_empty() {
                    preload = format!("{old}:{preload}");
                }
            }
            command.env("LD_PRELOAD", preload);
        }
        None => eprintln!("rcheat: librcheat_preload.so not found next to rcheat; starting the game unchanged"),
    }
    let err = command.exec();
    eprintln!("rcheat: could not start {prog}: {err}");
    std::process::exit(127);
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--allow-attach") {
        allow_attach(&args[i + 1..]);
    }
    if process::is_root() {
        eprintln!(
            "RCheat refuses to run as root: a whole GUI app with root rights is a security risk,\n\
             and games never run as root anyway. Start it as your normal user.\n\
             For native Linux games, use the Steam launch option `rcheat --allow-attach %command%`."
        );
        std::process::exit(1);
    }
    if std::env::args().any(|a| a == "--list") {
        // Headless: print detected processes, Steam games first.
        let mut procs = process::list_processes();
        procs.sort_by_key(|p| (p.steam_app_id.is_none(), p.is_helper, std::cmp::Reverse(p.rss_kb)));
        println!("{:>8}  {:<28} {:>8}  {:<7} {}", "PID", "NAME", "RSS MB", "HELPER", "STEAM GAME");
        for p in procs.iter().filter(|p| p.steam_app_id.is_some() || p.uid == process::current_uid()).take(40) {
            let game = match (&p.game_name, p.steam_app_id) {
                (Some(g), Some(id)) => format!("{g} ({id})"),
                (None, Some(id)) => format!("app {id}"),
                _ => "-".into(),
            };
            println!("{:>8}  {:<28} {:>8}  {:<7} {}", p.pid, p.name, p.rss_kb / 1024, if p.is_helper { "yes" } else { "" }, game);
        }
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("RCheat")
            .with_app_id("rcheat")
            .with_inner_size([1100.0, 780.0])
            .with_min_inner_size([800.0, 560.0])
            .with_decorations(false) // app-drawn title bar, so it gets the sepia tint too
            .with_resizable(true),
        ..Default::default()
    };
    eframe::run_native("RCheat", options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
