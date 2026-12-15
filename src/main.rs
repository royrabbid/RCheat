//! RCheat — a Cheat Engine-style memory scanner for Linux.

mod address;
mod colors;
mod ct;
mod debugger;
mod app;
mod hotkey;
mod memory;
mod pointer;
mod process;
mod scan;
mod table;
mod theme;
mod value;

fn main() -> eframe::Result<()> {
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
