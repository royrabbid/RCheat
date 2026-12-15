//! The Cheat Engine-style user interface.

use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, Rect, Response, RichText, Sense};

use crate::address::{self, Resolver};
use crate::memory::{self, Module, ProcessHandle, Region};
use crate::pointer::{self, PointerParams, PointerPath, PointerResults};
use crate::process::{self, ProcessInfo};
use crate::scan::{self, Progress, ScanRequest, ScanResults, ScanSettings, ScanType};
use crate::ct;
use crate::locate::{self, Clue};
use crate::table::{self, CheatEntry, EntryKind, Freezer};
use crate::theme;
use crate::debugger::{self, WatchKind, Watcher};
use crate::hotkey::{self, HotkeyAction, HotkeyBinding, Hotkeys};
use crate::value::{add_delta, format_value, parse_value, ValueType};

const ROW_H: f32 = 18.0;

// ------------------------------------------------------------------ table widget

struct Col {
    title: &'static str,
    width: f32,
}

const fn col(title: &'static str, width: f32) -> Col {
    Col { title, width }
}

fn table_header(ui: &mut egui::Ui, cols: &[Col]) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_H + 2.0), Sense::hover());
    let vis = ui.visuals().clone();
    let p = ui.painter();
    p.rect_filled(rect, 0.0, vis.widgets.inactive.bg_fill);
    let mut x = rect.left() + 4.0;
    for (i, c) in cols.iter().enumerate() {
        p.text(pos2(x, rect.center().y), Align2::LEFT_CENTER, c.title, FontId::proportional(13.0), vis.strong_text_color());
        x += c.width;
        if i + 1 < cols.len() {
            p.vline(x - 4.0, rect.y_range(), vis.widgets.noninteractive.bg_stroke);
        }
    }
}

/// One row of a list. Returns the response and the column the pointer is in.
fn table_row(
    ui: &mut egui::Ui,
    cols: &[Col],
    cells: &[(String, Option<Color32>)],
    selected: bool,
    stripe: bool,
) -> (Response, Option<usize>) {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW_H), Sense::click());
    if !ui.is_rect_visible(rect) {
        return (resp, None);
    }
    let vis = ui.visuals().clone();
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, 0.0, vis.selection.bg_fill);
    } else if resp.hovered() {
        p.rect_filled(rect, 0.0, vis.widgets.hovered.weak_bg_fill);
    } else if stripe {
        p.rect_filled(rect, 0.0, theme::get().stripe());
    }
    let pointer_x = resp.hover_pos().or(resp.interact_pointer_pos()).map(|p| p.x);
    let mut x = rect.left() + 4.0;
    let mut hit = None;
    for (i, c) in cols.iter().enumerate() {
        let w = if i + 1 == cols.len() { (rect.right() - x).max(10.0) } else { c.width };
        if let Some(px) = pointer_x {
            if px >= x - 4.0 && px < x + w - 4.0 {
                hit = Some(i);
            }
        }
        if let Some((text, color)) = cells.get(i) {
            let color = if selected { vis.selection.stroke.color } else { color.unwrap_or(vis.text_color()) };
            let clip = Rect::from_min_max(pos2(x, rect.top()), pos2((x + w - 6.0).min(rect.right()), rect.bottom()));
            p.with_clip_rect(clip)
                .text(pos2(x, rect.center().y), Align2::LEFT_CENTER, text, FontId::monospace(12.5), color);
        }
        x += w;
    }
    (resp, hit)
}

/// Runs `add` with zero vertical spacing so `show_rows` row maths stays exact.
fn rows_area(ui: &mut egui::Ui, id: &str, n: usize, add: impl FnOnce(&mut egui::Ui, std::ops::Range<usize>)) {
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical()
            .id_salt(id)
            .auto_shrink([false, false])
            .show_rows(ui, ROW_H, n, add);
    });
}

/// Placeholder text, drawn dimmer than real values.
fn hint(text: &str) -> RichText {
    RichText::new(text).color(theme::get().hint)
}

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn parse_hex_addr(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u64::from_str_radix(s, 16).ok()
}

fn static_color(dark: bool) -> Color32 {
    let _ = dark;
    theme::get().green
}


// ------------------------------------------------------------------ state

struct Attached {
    info: ProcessInfo,
    handle: Arc<ProcessHandle>,
    regions: Vec<Region>,
    modules: Vec<Module>,
    pointer_size: usize,
    refreshed: Instant,
    alive: bool,
    /// Symbols registered by Auto Assembler scripts (lower-case names).
    symbols: std::collections::HashMap<String, u64>,
    /// Table bases located by memory search (lower-case names → object address).
    bases: std::collections::HashMap<String, u64>,
}

impl Attached {
    fn resolver(&self) -> Resolver<'_> {
        Resolver { handle: Some(&self.handle), modules: &self.modules, pointer_size: self.pointer_size, symbols: Some(&self.symbols), bases: Some(&self.bases) }
    }
}

type JobResult = (Result<ScanResults, String>, Option<ScanResults>);

struct ScanJob {
    progress: Arc<Progress>,
    rx: mpsc::Receiver<JobResult>,
    started: Instant,
    first: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum ProcTab {
    Steam,
    Apps,
    All,
}

#[derive(Clone, Copy)]
enum ValueTarget {
    Entry(usize),
    Address(u64, ValueType, usize),
}

struct ValueDialog {
    target: ValueTarget,
    text: String,
    hex: bool,
    error: String,
    focus: bool,
    /// Dropdown list (value, description) to pick from.
    options: Vec<(String, String)>,
}

struct EntryDialog {
    index: Option<usize>,
    description: String,
    address: String,
    vt: ValueType,
    length: usize,
    hex: bool,
    hotkeys: Vec<HotkeyBinding>,
    capturing: Option<usize>,
    error: String,
    kind: EntryKind,
    script: String,
}

struct TableDialog {
    save: bool,
    path: String,
    error: String,
    /// A file picker that is open; sends the chosen path (None if cancelled).
    browse: Option<mpsc::Receiver<Result<Option<String>, String>>>,
}

/// Opens the desktop's file picker in the background: KDE's `kdialog`, else `zenity`.
fn pick_table_file(save: bool, current: &str) -> mpsc::Receiver<Result<Option<String>, String>> {
    let (tx, rx) = mpsc::channel();
    let start = {
        let p = std::path::Path::new(current.trim());
        if p.is_file() || (save && p.parent().is_some_and(|d| d.is_dir())) {
            current.trim().to_string()
        } else if p.is_dir() {
            format!("{}/", current.trim().trim_end_matches('/'))
        } else {
            std::env::var("HOME").map(|h| format!("{h}/")).unwrap_or_default()
        }
    };
    std::thread::spawn(move || {
        let filter = "Cheat tables (*.ct *.CT *.json)";
        let kde = std::process::Command::new("kdialog")
            .arg(if save { "--getsavefilename" } else { "--getopenfilename" })
            .arg(&start)
            .arg(filter)
            .arg("--title")
            .arg(if save { "Save cheat table" } else { "Open cheat table" })
            .output();
        let out = match kde {
            Ok(o) => Ok(o),
            Err(_) => {
                let mut c = std::process::Command::new("zenity");
                c.arg("--file-selection").arg(format!("--filename={start}")).arg("--file-filter=Cheat tables | *.ct *.CT *.json").arg("--file-filter=All files | *");
                if save {
                    c.arg("--save").arg("--confirm-overwrite");
                }
                c.output()
            }
        };
        let res = match out {
            // Both tools exit with 1 when the user cancels.
            Ok(o) if o.status.success() => {
                let path = String::from_utf8_lossy(&o.stdout).trim().to_string();
                Ok((!path.is_empty()).then_some(path))
            }
            Ok(_) => Ok(None),
            Err(_) => Err("No file picker found (install kdialog or zenity); type the path instead.".into()),
        };
        let _ = tx.send(res);
    });
    rx
}

struct MemView {
    open: bool,
    addr_text: String,
    base: u64,
    selected: Option<u64>,
    write_text: String,
    msg: String,
    rows: usize,
    disasm: bool,
    disasm_addr: u64,
}

/// "Table bases" window: locate the objects a table's entries start from.
#[derive(Default)]
struct BasesWin {
    open: bool,
    /// Lower-case name of the base being located.
    sel: Option<String>,
    /// Entry index → value the user sees in the game.
    inputs: std::collections::HashMap<usize, String>,
    manual: String,
    job: Option<(Arc<Progress>, mpsc::Receiver<Result<Vec<u64>, String>>, Instant)>,
    results: Vec<u64>,
    msg: String,
}

struct PtrScan {
    open: bool,
    target_text: String,
    depth: usize,
    max_off_text: String,
    game_only: bool,
    max_results: usize,
    vt: ValueType,
    len: usize,
    job: Option<(Arc<Progress>, mpsc::Receiver<Result<PointerResults, String>>, Instant)>,
    results: Vec<PointerPath>,
    msg: String,
    rescan_text: String,
    sel: Option<usize>,
}

impl Default for PtrScan {
    fn default() -> Self {
        Self {
            open: false,
            target_text: String::new(),
            depth: 4,
            max_off_text: "1000".into(),
            game_only: true,
            max_results: 100_000,
            vt: ValueType::I32,
            len: 4,
            job: None,
            results: Vec::new(),
            msg: String::new(),
            rescan_text: String::new(),
            sel: None,
        }
    }
}

enum Action {
    Attach(ProcessInfo),
    AddResult(usize),
    ResultValue(usize),
    Browse(u64),
    ToggleEntry(usize),
    EntryValue(usize),
    EditEntry(usize),
    DeleteEntry(usize),
    DeleteEntries(Vec<usize>),
    PointerScan(u64, ValueType, usize),
    Collapse(usize),
    Watch(u64, usize, WatchKind),
}

pub struct App {
    // process selection
    procs: Vec<ProcessInfo>,
    proc_dialog: bool,
    proc_filter: String,
    proc_tab: ProcTab,
    show_helpers: bool,
    proc_selected: Option<i32>,
    attached: Option<Attached>,
    my_uid: u32,
    /// RCheat has CAP_SYS_PTRACE (setcap): shown as a warning in the title bar.
    ptrace_cap: bool,

    // scan inputs
    vt: ValueType,
    scan_type: ScanType,
    value1: String,
    value2: String,
    hex: bool,
    case_insensitive: bool,
    start_addr: String,
    end_addr: String,
    writable_only: bool,
    include_exec: bool,
    fast_scan: bool,
    alignment: String,

    // scan state
    results: Option<ScanResults>,
    results_vt: ValueType,
    undo: Option<ScanResults>,
    job: Option<ScanJob>,
    result_sel: std::collections::BTreeSet<usize>,
    result_anchor: Option<usize>,
    scan_count: u32,

    // address list
    entries: Vec<CheatEntry>,
    /// Top-level parts of a loaded .CT kept for saving (structures, comments, ...).
    ct_extra: Vec<String>,
    ct_version: String,
    entry_sel: Option<usize>,
    /// Address-list multi-selection (Ctrl/Shift-click); empty means just `entry_sel`.
    entry_multi: std::collections::BTreeSet<usize>,
    entry_anchor: Option<usize>,
    freezer: Freezer,
    hotkeys: Hotkeys,

    // dialogs
    value_dialog: Option<ValueDialog>,
    entry_dialog: Option<EntryDialog>,
    table_dialog: Option<TableDialog>,
    error_popup: Option<String>,
    about: bool,
    memview: MemView,
    ptr: PtrScan,
    bases_win: BasesWin,
    watcher: Option<Watcher>,
    watch_sel: Option<usize>,
    /// Code patched with NOPs: address -> original bytes.
    patches: std::collections::BTreeMap<u64, Vec<u8>>,

    status: String,
    actions: Vec<Action>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::init(&cc.egui_ctx);
        let mut app = Self {
            procs: Vec::new(),
            proc_dialog: false,
            proc_filter: String::new(),
            proc_tab: ProcTab::Steam,
            show_helpers: false,
            proc_selected: None,
            attached: None,
            my_uid: process::current_uid(),
            ptrace_cap: process::has_ptrace_cap(),
            vt: ValueType::I32,
            scan_type: ScanType::Exact,
            value1: String::new(),
            value2: String::new(),
            hex: false,
            case_insensitive: false,
            start_addr: "0000000000000000".into(),
            end_addr: "00007FFFFFFFFFFF".into(),
            writable_only: true,
            include_exec: false,
            fast_scan: true,
            alignment: "4".into(),
            results: None,
            results_vt: ValueType::I32,
            undo: None,
            job: None,
            result_sel: Default::default(),
            result_anchor: None,
            scan_count: 0,
            entries: Vec::new(),
            ct_extra: Vec::new(),
            ct_version: "46".into(),
            entry_sel: None,
            entry_multi: Default::default(),
            entry_anchor: None,
            freezer: Freezer::new(),
            hotkeys: Hotkeys::start(cc.egui_ctx.clone()),
            value_dialog: None,
            entry_dialog: None,
            table_dialog: None,
            error_popup: None,
            about: false,
            ptr: PtrScan::default(),
            bases_win: BasesWin::default(),
            memview: MemView {
                open: false,
                addr_text: String::new(),
                base: 0,
                selected: None,
                write_text: String::new(),
                msg: String::new(),
                rows: 24,
                disasm: false,
                disasm_addr: 0,
            },
            watcher: None,
            watch_sel: None,
            patches: Default::default(),
            status: "Select a process to begin.".into(),
            actions: Vec::new(),
        };
        app.refresh_processes();
        // Table files given on the command line (rcheat game.CT).
        for path in std::env::args().skip(1).filter(|a| {
            let l = a.to_ascii_lowercase();
            (l.ends_with(".ct") || l.ends_with(".json")) && std::path::Path::new(a).is_file()
        }) {
            app.table_dialog = Some(TableDialog { save: false, path, error: String::new(), browse: None });
            app.load_table_from_dialog();
        }
        let mut args = std::env::args();
        while let Some(a) = args.next() {
            if a == "--pid" {
                if let Some(p) = args.next().and_then(|v| v.parse::<i32>().ok()).and_then(|pid| app.procs.iter().find(|p| p.pid == pid).cloned()) {
                    app.attach(p);
                }
            }
        }
        if !app.procs.iter().any(|p| p.steam_app_id.is_some() && !p.is_helper) {
            app.proc_tab = ProcTab::Apps;
        }
        app
    }

    fn refresh_processes(&mut self) {
        self.procs = process::list_processes();
    }

    fn scanning(&self) -> bool {
        self.job.is_some()
    }

    // -------------------------------------------------------------- process

    fn attach(&mut self, info: ProcessInfo) {
        if let Err(e) = process::check_owner(info.pid) {
            self.error_popup = Some(e);
            return;
        }
        let regions = match memory::read_maps(info.pid) {
            Ok(r) => r,
            Err(e) => {
                self.error_popup = Some(format!("Can't open process {} ({}): {e}", info.pid, info.name));
                return;
            }
        };
        let handle = Arc::new(ProcessHandle::open(info.pid));
        if let Err(e) = handle.probe(&regions) {
            self.error_popup = Some(e);
            return;
        }
        let modules = memory::modules_from_regions(&regions);
        let pointer_size = modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(&info.name))
            .filter(|m| m.name.to_ascii_lowercase().ends_with(".exe"))
            .map(|m| if memory::is_pe32(&handle, m.base) { 4 } else { 8 })
            .unwrap_or(8);
        let readable: u64 = regions.iter().filter(|r| r.read && r.write).map(|r| r.len()).sum();
        self.status = format!(
            "Opened {} — {} regions, {} modules, {} MiB writable, {}-bit pointers",
            info.title(),
            regions.len(),
            modules.len(),
            readable / (1024 * 1024),
            pointer_size * 8
        );
        if let Some(job) = &self.job {
            job.progress.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.results = None;
        self.undo = None;
        self.result_sel.clear();
        self.scan_count = 0;
        for e in &mut self.entries {
            e.active = false;
        }
        self.attached = Some(Attached {
            info,
            handle,
            regions,
            modules,
            pointer_size,
            refreshed: Instant::now(),
            alive: true,
            symbols: Default::default(),
            bases: Default::default(),
        });
        self.proc_dialog = false;
    }

    fn refresh_attached(&mut self) {
        let Some(a) = &mut self.attached else { return };
        if a.refreshed.elapsed() < Duration::from_secs(2) {
            return;
        }
        a.refreshed = Instant::now();
        if !process::is_alive(a.info.pid) {
            if a.alive {
                self.status = format!("Process {} has exited.", a.info.title());
            }
            a.alive = false;
            return;
        }
        if let Ok(r) = memory::read_maps(a.info.pid) {
            a.modules = memory::modules_from_regions(&r);
            a.regions = r;
        }
    }

    // -------------------------------------------------------------- scanning

    fn request(&self) -> ScanRequest {
        ScanRequest {
            vt: self.vt,
            scan_type: self.scan_type,
            value1: self.value1.clone(),
            value2: self.value2.clone(),
            hex: self.hex,
            case_insensitive: self.case_insensitive,
        }
    }

    fn start_first_scan(&mut self) {
        let Some(a) = &self.attached else {
            self.error_popup = Some("Select a process first.".into());
            return;
        };
        let regions = memory::read_maps(a.info.pid).unwrap_or_else(|_| a.regions.clone());
        let settings = ScanSettings {
            start: parse_hex_addr(&self.start_addr).unwrap_or(0),
            end: parse_hex_addr(&self.end_addr).unwrap_or(u64::MAX),
            writable_only: self.writable_only,
            include_exec: self.include_exec,
            alignment: if self.fast_scan { self.alignment.trim().parse().unwrap_or(1).max(1) } else { 1 },
        };
        let req = self.request();
        let handle = a.handle.clone();
        let progress = Arc::new(Progress::default());
        let p = progress.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = scan::first_scan(&handle, &regions, &settings, &req, &p);
            let _ = tx.send((r, None));
        });
        self.results_vt = self.vt;
        self.job = Some(ScanJob { progress, rx, started: Instant::now(), first: true });
        self.status = "Scanning…".into();
    }

    fn start_next_scan(&mut self) {
        let (Some(a), Some(prev)) = (&self.attached, self.results.take()) else { return };
        let req = self.request();
        let handle = a.handle.clone();
        let progress = Arc::new(Progress::default());
        let p = progress.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = scan::next_scan(&handle, &prev, &req, &p);
            let _ = tx.send((r, Some(prev)));
        });
        self.job = Some(ScanJob { progress, rx, started: Instant::now(), first: false });
        self.status = "Scanning…".into();
    }

    fn poll_job(&mut self) {
        let Some(job) = &self.job else { return };
        let Ok((res, prev)) = job.rx.try_recv() else { return };
        let secs = job.started.elapsed().as_secs_f32();
        let first = job.first;
        self.job = None;
        match res {
            Ok(r) => {
                let n = r.count();
                self.status = match &r {
                    ScanResults::Snapshot { chunks, .. } => format!(
                        "Unknown initial value: saved {} MiB of memory ({} possible addresses) in {secs:.2}s. Change the value in the game, then use Next Scan.",
                        chunks.iter().map(|c| c.data.len() as u64).sum::<u64>() / (1024 * 1024),
                        thousands(n)
                    ),
                    _ => format!("Found {} in {secs:.2}s", thousands(n)),
                };
                if !first {
                    self.undo = prev;
                }
                self.results = Some(r);
                self.result_sel.clear();
                self.scan_count += 1;
                if first && self.scan_type == ScanType::Unknown {
                    self.scan_type = ScanType::Changed;
                }
            }
            Err(e) => {
                if !first {
                    self.results = prev;
                } else {
                    self.results = None;
                }
                self.status = e.clone();
                if e != "Scan cancelled" {
                    self.error_popup = Some(e);
                }
            }
        }
    }

    fn new_scan(&mut self) {
        self.results = None;
        self.undo = None;
        self.result_sel.clear();
        self.scan_count = 0;
        if !ScanType::available(true, self.vt).contains(&self.scan_type) {
            self.scan_type = ScanType::Exact;
        }
        self.status = "New scan.".into();
    }

    // -------------------------------------------------------------- per-frame data

    fn update_entries(&mut self) {
        let mut freeze = Vec::new();
        match &self.attached {
            Some(a) if a.alive => {
                let r = a.resolver();
                // parents[d] = resolved address of the latest entry at depth d ("+offset" addresses).
                let mut parents: Vec<Option<u64>> = Vec::new();
                for e in &mut self.entries {
                    let d = e.depth as usize;
                    let parent = if d > 0 { parents.get(d - 1).copied().flatten() } else { None };
                    e.resolved = if !e.has_value() {
                        Err(String::new())
                    } else {
                        let expr = e.address.trim();
                        if expr.starts_with('+') || expr.starts_with('-') {
                            match parent {
                                Some(p) => r.resolve(&format!("{p:X}{expr}")),
                                None => Err("relative address, but the parent has no address".into()),
                            }
                        } else {
                            r.resolve(expr)
                        }
                    };
                    e.current = e.resolved.as_ref().ok().and_then(|&addr| a.handle.read_vec(addr, e.size()));
                    if e.active && e.kind != EntryKind::Script {
                        if let Ok(addr) = e.resolved {
                            freeze.push((addr, e.frozen.clone()));
                        }
                    }
                    parents.resize(d, None);
                    parents.push(e.resolved.as_ref().ok().copied());
                }
                self.freezer.set(Some(a.handle.clone()), freeze);
            }
            _ => {
                for e in &mut self.entries {
                    e.current = None;
                }
                self.freezer.set(None, Vec::new());
            }
        }
    }

    fn add_entry_for(&mut self, addr: u64, vt: ValueType, len: usize, desc: &str) {
        let expr = self
            .attached
            .as_ref()
            .and_then(|a| address::describe(addr, &a.modules))
            .unwrap_or_else(|| format!("{addr:X}"));
        self.entries.push(CheatEntry::new(desc.into(), expr, vt, len));
        self.entry_sel = Some(self.entries.len() - 1);
                self.entry_multi.clear();
    }

    fn apply_actions(&mut self) {
        for act in std::mem::take(&mut self.actions) {
            match act {
                Action::Attach(p) => self.attach(p),
                Action::AddResult(i) => {
                    if let Some((addr, _)) = self.results.as_ref().and_then(|r| r.entry(i)) {
                        let len = self.results.as_ref().map(|r| r.size()).unwrap_or(4);
                        self.add_entry_for(addr, self.results_vt, len, "No description");
                    }
                }
                Action::ResultValue(i) => {
                    if let Some(r) = &self.results {
                        if let Some((addr, old)) = r.entry(i) {
                            let text = format_value(self.results_vt, old, self.hex);
                            self.value_dialog = Some(ValueDialog {
                                target: ValueTarget::Address(addr, self.results_vt, r.size()),
                                text,
                                hex: self.hex,
                                error: String::new(),
                                focus: true,
                                options: Vec::new(),
                            });
                        }
                    }
                }
                Action::PointerScan(addr, vt, len) => {
                    self.ptr.open = true;
                    self.ptr.target_text = format!("{addr:X}");
                    self.ptr.rescan_text = format!("{addr:X}");
                    self.ptr.vt = vt;
                    self.ptr.len = len;
                }
                Action::Watch(addr, size, kind) => {
                    self.watcher = None; // stops and detaches any previous watch
                    if let Some(a) = self.attached.as_ref().filter(|a| a.alive) {
                        self.watcher = Some(Watcher::start(a.info.pid, addr, size, kind, (a.pointer_size * 8) as u32));
                        self.watch_sel = None;
                    }
                }
                Action::Browse(addr) => {
                    self.memview.open = true;
                    self.memview.disasm_addr = addr;
                    self.memview.base = addr & !0xF;
                    self.memview.selected = Some(addr);
                    self.memview.addr_text = format!("{addr:X}");
                }
                Action::ToggleEntry(i) => {
                    if let Some(on) = self.entries.get(i).map(|e| !e.active) {
                        self.set_active(i, on);
                    }
                }
                Action::EntryValue(i) => {
                    if let Some(e) = self.entries.get(i) {
                        self.value_dialog = Some(ValueDialog {
                            target: ValueTarget::Entry(i),
                            text: e.current.as_ref().map(|c| format_value(e.vtype, c, e.hex)).unwrap_or_default(),
                            hex: e.hex,
                            error: String::new(),
                            focus: true,
                            options: e.dropdown.clone(),
                        });
                    }
                }
                Action::EditEntry(i) => {
                    if let Some(e) = self.entries.get(i) {
                        self.entry_dialog = Some(EntryDialog {
                            index: Some(i),
                            description: e.description.clone(),
                            address: e.address.clone(),
                            vt: e.vtype,
                            length: e.length.max(1),
                            hex: e.hex,
                            hotkeys: e.hotkeys.clone(),
                            capturing: None,
                            error: String::new(),
                            kind: e.kind,
                            script: e.script.clone(),
                        });
                    }
                }
                Action::DeleteEntry(i) => {
                    if i < self.entries.len() {
                        // A group goes together with everything under it.
                        let end = self.descendants(i).end;
                        if self.entries[i].kind == EntryKind::Script && self.entries[i].active {
                            self.set_active(i, false);
                        }
                        self.entries.drain(i..end);
                        self.entry_sel = if self.entries.is_empty() { None } else { Some(i.min(self.entries.len() - 1)) };
                        self.entry_multi.clear();
                    }
                }
                Action::DeleteEntries(mut list) => {
                    // Each selected entry goes with everything under it; overlapping
                    // ranges are merged, then removed from the bottom up.
                    list.sort_unstable();
                    list.dedup();
                    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
                    for i in list.into_iter().filter(|&i| i < self.entries.len()) {
                        if ranges.last().is_some_and(|r| r.contains(&i)) {
                            continue;
                        }
                        ranges.push(i..self.descendants(i).end);
                    }
                    for r in ranges.iter().rev() {
                        for i in r.clone() {
                            if self.entries[i].kind == EntryKind::Script && self.entries[i].active {
                                self.set_active(i, false);
                            }
                        }
                        self.entries.drain(r.clone());
                    }
                    let first = ranges.first().map_or(0, |r| r.start);
                    self.entry_sel = if self.entries.is_empty() { None } else { Some(first.min(self.entries.len() - 1)) };
                    self.entry_multi.clear();
                    self.entry_anchor = self.entry_sel;
                }
                Action::Collapse(i) => {
                    if let Some(e) = self.entries.get_mut(i) {
                        e.collapsed = !e.collapsed;
                    }
                }
            }
        }
    }

    // -------------------------------------------------------------- UI: top

    fn ui_menu(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("menu").show(ctx, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Open Process…").clicked() {
                        self.refresh_processes();
                        self.proc_dialog = true;
                        ui.close();
                    }
                    if ui.add_enabled(self.attached.is_some(), egui::Button::new("Detach")).clicked() {
                        self.attached = None;
                        self.new_scan();
                        self.status = "Detached.".into();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Load cheat table…").clicked() {
                        let path = self.default_table_path();
                        let browse = Some(pick_table_file(false, &path));
                        self.table_dialog = Some(TableDialog { save: false, path, error: String::new(), browse });
                        ui.close();
                    }
                    if ui.button("Save cheat table…").clicked() {
                        let path = self.default_table_path();
                        let browse = Some(pick_table_file(true, &path));
                        self.table_dialog = Some(TableDialog { save: true, path, error: String::new(), browse });
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Edit", |ui| {
                    if ui.button("Add address manually…").clicked() {
                        self.open_add_dialog();
                        ui.close();
                    }
                    if ui.button("Clear address list").clicked() {
                        self.entries.clear();
                        self.entry_sel = None;
                        self.entry_multi.clear();
                        ui.close();
                    }
                });
                ui.menu_button("View", |ui| {
                    if ui.button("Pointer scanner").clicked() {
                        self.ptr.open = true;
                        ui.close();
                    }
                    if ui.button("Memory viewer").clicked() {
                        self.memview.open = true;
                        ui.close();
                    }
                });
                ui.menu_button("Help", |ui| {
                    if ui.button("About").clicked() {
                        self.about = true;
                        ui.close();
                    }
                });
            });
        });

        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let btn = ui
                    .add_sized([44.0, 36.0], egui::Button::new(RichText::new("🖥").size(22.0)))
                    .on_hover_text("Select a process to open");
                if btn.clicked() {
                    self.refresh_processes();
                    self.proc_dialog = true;
                }
                ui.add_space(8.0);
                let title = match &self.attached {
                    Some(a) if a.alive => a.info.title(),
                    Some(a) => format!("{} (exited)", a.info.title()),
                    None => "No Process Selected".into(),
                };
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).strong().size(16.0));
                    if let Some(g) = self.attached.as_ref().and_then(|a| a.info.game_name.clone()) {
                        ui.label(RichText::new(format!("Steam: {g}")).weak());
                    }
                });
            });
            ui.add_space(2.0);
            if let Some(job) = &self.job {
                let f = job.progress.fraction();
                ui.add(egui::ProgressBar::new(f).show_percentage().desired_height(14.0));
            } else {
                ui.add_space(14.0 + ui.spacing().item_spacing.y);
            }
            ui.add_space(2.0);
        });
    }

    fn default_table_path(&self) -> String {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let name = self
            .attached
            .as_ref()
            .map(|a| a.info.game_name.clone().unwrap_or_else(|| a.info.name.clone()))
            .unwrap_or_else(|| "table".into());
        let safe: String = name.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).collect();
        format!("{home}/{safe}.rct.json")
    }

    fn open_add_dialog(&mut self) {
        self.entry_dialog = Some(EntryDialog {
            index: None,
            description: "No description".into(),
            address: String::new(),
            vt: ValueType::I32,
            length: 10,
            hex: false,
            hotkeys: Vec::new(),
            capturing: None,
            error: String::new(),
            kind: EntryKind::Value,
            script: String::new(),
        });
    }

    // -------------------------------------------------------------- UI: scan panel

    fn ui_scan_panel(&mut self, ui: &mut egui::Ui) {
        let scanning = self.scanning();
        let has_results = self.results.is_some();
        let attached = self.attached.as_ref().is_some_and(|a| a.alive);
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let first_label = if has_results { "New Scan" } else { "First Scan" };
            if ui.add_enabled(attached && !scanning, egui::Button::new(first_label).min_size(vec2(90.0, 26.0))).clicked() {
                if has_results { self.new_scan() } else { self.start_first_scan() }
            }
            if ui.add_enabled(attached && !scanning && has_results, egui::Button::new("Next Scan").min_size(vec2(90.0, 26.0))).clicked() {
                self.start_next_scan();
            }
            if ui
                .add_enabled(!scanning && self.undo.is_some(), egui::Button::new("Undo Scan").min_size(vec2(80.0, 26.0)))
                .clicked()
            {
                self.results = self.undo.take();
                self.result_sel.clear();
                self.status = "Restored previous results.".into();
            }
        });
        if let Some(job) = &self.job {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("Scanning… {:.0}%", job.progress.fraction() * 100.0));
                if ui.button("Cancel").clicked() {
                    job.progress.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
        ui.add_space(8.0);

        ui.add_enabled_ui(!scanning, |ui| {
            let count = self.scan_type.value_count();
            let mut enter = false;
            ui.horizontal(|ui| {
                ui.label("Value:");
                ui.checkbox(&mut self.hex, "Hex").on_hover_text("Value is hexadecimal");
            });
            if count >= 1 {
                let r = ui.add(egui::TextEdit::singleline(&mut self.value1).desired_width(f32::INFINITY).hint_text(hint(
                    match self.vt {
                        ValueType::ByteArray => "e.g. 48 8B ?? 05",
                        ValueType::String => "text to find",
                        _ => "value",
                    },
                )));
                enter |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
            if count == 2 {
                ui.label("and");
                let r = ui.add(egui::TextEdit::singleline(&mut self.value2).desired_width(f32::INFINITY));
                enter |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
            if enter && attached {
                if has_results { self.start_next_scan() } else { self.start_first_scan() }
            }
            ui.add_space(6.0);

            egui::Grid::new("scan_opts").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("Scan Type");
                let types = ScanType::available(!has_results, self.vt);
                if !types.contains(&self.scan_type) {
                    self.scan_type = types[0];
                }
                egui::ComboBox::from_id_salt("scan_type")
                    .width(210.0)
                    .selected_text(self.scan_type.label())
                    .show_ui(ui, |ui| {
                        for t in types {
                            ui.selectable_value(&mut self.scan_type, t, t.label());
                        }
                    });
                ui.end_row();

                ui.label("Value Type");
                ui.add_enabled_ui(!has_results, |ui| {
                    let before = self.vt;
                    egui::ComboBox::from_id_salt("value_type")
                        .width(210.0)
                        .selected_text(self.vt.label())
                        .show_ui(ui, |ui| {
                            for t in ValueType::ALL {
                                ui.selectable_value(&mut self.vt, t, t.label());
                            }
                        });
                    if before != self.vt {
                        self.alignment = self.vt.default_alignment().to_string();
                    }
                });
                ui.end_row();
            });
            if self.vt == ValueType::String {
                ui.checkbox(&mut self.case_insensitive, "Case insensitive");
            }

            ui.add_space(8.0);
            egui::CollapsingHeader::new("Memory Scan Options").default_open(true).show(ui, |ui| {
                egui::Grid::new("mem_opts").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
                    ui.label("Start");
                    ui.add(egui::TextEdit::singleline(&mut self.start_addr).font(egui::TextStyle::Monospace).desired_width(170.0));
                    ui.end_row();
                    ui.label("Stop");
                    ui.add(egui::TextEdit::singleline(&mut self.end_addr).font(egui::TextStyle::Monospace).desired_width(170.0));
                    ui.end_row();
                });
                ui.checkbox(&mut self.writable_only, "Writable memory only");
                ui.checkbox(&mut self.include_exec, "Include read-only code (executable)");
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.fast_scan, "Fast Scan, alignment");
                    ui.add_enabled(self.fast_scan, egui::TextEdit::singleline(&mut self.alignment).desired_width(30.0));
                });
            });
        });

        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Tips").strong());
        ui.label(
            RichText::new(
                "• Exact value: type what the game shows (health, gold…), First Scan, change it in-game, Next Scan.\n\
                 • Unknown value: First Scan with \"Unknown initial value\", then Increased/Decreased.\n\
                 • Double-click a result to add it to the address list; tick Active to freeze it.\n\
                 • Green addresses are static (inside a module) and survive restarts.\n\
                 • Godot games store numbers as 8 Bytes / Double; Unity usually 4 Bytes / Float.",
            )
            .small()
            .weak(),
        );
    }

    // -------------------------------------------------------------- UI: results

    fn ui_results(&mut self, ui: &mut egui::Ui) {
        let count = self.results.as_ref().map(|r| r.count()).unwrap_or(0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Found: {}", thousands(count))).strong());
            if !self.result_sel.is_empty() {
                let label = format!("➘ Add {} selected to address list", self.result_sel.len());
                if ui.small_button(label).on_hover_text("Ctrl+click / Shift+click to select several").clicked() {
                    for &i in &self.result_sel {
                        self.actions.push(Action::AddResult(i));
                    }
                }
            }
        });
        let cols = [col("Address", 170.0), col("Value", 150.0), col("Previous", 150.0)];
        table_header(ui, &cols);

        let Some(results) = &self.results else {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| ui.label(RichText::new("No results yet").weak()));
            return;
        };
        if let ScanResults::Snapshot { .. } = results {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.label(RichText::new("Memory snapshot saved.").strong());
                ui.label(RichText::new("Change the value in the game, then pick Increased/Decreased/Changed and press Next Scan.").weak());
            });
            return;
        }
        let dark = ui.visuals().dark_mode;
        let vt = self.results_vt;
        let size = results.size();
        let hex = self.hex;
        let attached = self.attached.as_ref();
        let n = count as usize;
        let mut sel = std::mem::take(&mut self.result_sel);
        let mut anchor = self.result_anchor;
        let actions = &mut self.actions;
        let mods = ui.input(|i| i.modifiers);
        rows_area(ui, "results", n, |ui, range| {
            let mut buf = vec![0u8; size];
            for i in range {
                let Some((addr, prev)) = results.entry(i) else { continue };
                let cur = attached.filter(|a| a.alive).map(|a| a.handle.read_exact(addr, &mut buf)).unwrap_or(false);
                let static_addr = attached.and_then(|a| address::describe(addr, &a.modules));
                let value = if cur { format_value(vt, &buf, hex) } else { "??".into() };
                let changed = cur && buf.as_slice() != prev;
                let cells = [
                    (format!("{addr:X}"), static_addr.as_ref().map(|_| static_color(dark))),
                    (value, changed.then_some(theme::get().red)),
                    (format_value(vt, prev, hex), None),
                ];
                let (resp, _) = table_row(ui, &cols, &cells, sel.contains(&i), i % 2 == 1);
                let resp = match &static_addr {
                    Some(s) => resp.on_hover_text(s),
                    None => resp,
                };
                if resp.clicked() {
                    if mods.shift {
                        let a = anchor.unwrap_or(i);
                        let (lo, hi) = (a.min(i), a.max(i));
                        // Cap range selection so a stray shift-click can't select millions.
                        sel.extend(lo..=hi.min(lo + 9_999));
                    } else if mods.command || mods.ctrl {
                        if !sel.remove(&i) {
                            sel.insert(i);
                        }
                        anchor = Some(i);
                    } else {
                        sel.clear();
                        sel.insert(i);
                        anchor = Some(i);
                    }
                }
                if resp.double_clicked() {
                    actions.push(Action::AddResult(i));
                }
                resp.context_menu(|ui| {
                    if !sel.contains(&i) {
                        sel.clear();
                        sel.insert(i);
                        anchor = Some(i);
                    }
                    let n = sel.len();
                    if ui.button(if n > 1 { format!("Add {n} to address list") } else { "Add to address list".into() }).clicked() {
                        for &k in sel.iter() {
                            actions.push(Action::AddResult(k));
                        }
                        ui.close();
                    }
                    if ui.button("Pointer scan for this address…").clicked() {
                        actions.push(Action::PointerScan(addr, vt, size));
                        ui.close();
                    }
                    if ui.button("Find out what writes to this address").clicked() {
                        actions.push(Action::Watch(addr, size, WatchKind::Writes));
                        ui.close();
                    }
                    if ui.button("Find out what accesses this address").clicked() {
                        actions.push(Action::Watch(addr, size, WatchKind::Accesses));
                        ui.close();
                    }
                    if ui.button("Change value…").clicked() {
                        actions.push(Action::ResultValue(i));
                        ui.close();
                    }
                    if ui.button("Browse this memory region").clicked() {
                        actions.push(Action::Browse(addr));
                        ui.close();
                    }
                    if ui.button("Copy address").clicked() {
                        ui.ctx().copy_text(format!("{addr:X}"));
                        ui.close();
                    }
                });
            }
        });
        self.result_sel = sel;
        self.result_anchor = anchor;
    }

    // -------------------------------------------------------------- UI: address list

    /// The address-list rows the user has selected, in table order.
    fn selected_entries(&self) -> Vec<usize> {
        if self.entry_multi.is_empty() {
            self.entry_sel.into_iter().collect()
        } else {
            self.entry_multi.iter().copied().collect()
        }
    }

    fn ui_address_list(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Memory View").clicked() {
                self.memview.open = true;
                if let Some(Ok(addr)) = self.entry_sel.and_then(|i| self.entries.get(i)).map(|e| e.resolved.clone()) {
                    self.actions.push(Action::Browse(addr));
                }
            }
            let bases = self.table_bases();
            if !bases.is_empty() {
                let located = self.attached.as_ref().map_or(0, |a| bases.iter().filter(|b| a.bases.contains_key(&b.0)).count());
                let label = if located == bases.len() {
                    "Table bases".to_string()
                } else {
                    format!("Table bases ({} to locate)", bases.len() - located)
                };
                if ui.button(label).on_hover_text("Find the objects this table's entries start from, using values you can see in the game").clicked() {
                    self.bases_win.open = true;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Add Address Manually").clicked() {
                    self.open_add_dialog();
                }
                let chosen = self.selected_entries();
                if !chosen.is_empty() {
                    let label = if chosen.len() == 1 { "Delete".to_string() } else { format!("Delete {} selected", chosen.len()) };
                    if ui.button(label).clicked() {
                        self.actions.push(Action::DeleteEntries(chosen));
                    }
                }
            });
        });
        ui.add_space(2.0);
        let cols = [col("Active", 56.0), col("Description", 300.0), col("Address", 230.0), col("Type", 110.0), col("Value", 150.0)];
        table_header(ui, &cols);

        // Visible rows: skip children of collapsed entries, and of inactive
        // entries that hide their children (CE moHideChildren).
        let entries = &self.entries;
        let mut visible: Vec<usize> = Vec::with_capacity(entries.len());
        let mut skip_below: Option<u8> = None;
        for (i, e) in entries.iter().enumerate() {
            if let Some(d) = skip_below {
                if e.depth > d {
                    continue;
                }
                skip_below = None;
            }
            visible.push(i);
            let has_kids = entries.get(i + 1).is_some_and(|n| n.depth > e.depth);
            if has_kids && (e.collapsed || (e.hide_children && !e.active)) {
                skip_below = Some(e.depth);
            }
        }

        let dark = ui.visuals().dark_mode;
        let mut sel = self.entry_sel;
        let mut multi = std::mem::take(&mut self.entry_multi);
        let mut anchor = self.entry_anchor;
        let mods = ui.input(|i| i.modifiers);
        let actions = &mut self.actions;
        let modules = self.attached.as_ref().map(|a| a.modules.as_slice()).unwrap_or(&[]);
        rows_area(ui, "addrlist", visible.len(), |ui, range| {
            for row in range {
                let i = visible[row];
                let e = &entries[i];
                let has_kids = entries.get(i + 1).is_some_and(|n| n.depth > e.depth);
                let shows_kids = has_kids && !e.collapsed && (e.active || !e.hide_children);
                let is_script = e.kind == EntryKind::Script;
                let checkable = is_script || e.has_value();
                let addr_text = match (&e.resolved, e.kind) {
                    (_, EntryKind::Script) => "<script>".to_string(),
                    (_, EntryKind::Group) if e.address.trim().is_empty() => String::new(),
                    (Ok(a), _) if e.address.contains(['[', '+', '"']) || !e.address.trim().starts_with(|c: char| c.is_ascii_hexdigit()) => {
                        format!("{} → {a:X}", e.address)
                    }
                    (Ok(_), _) => e.address.clone(),
                    (Err(_), _) => format!("{} (??)", e.address),
                };
                let is_static = e.resolved.as_ref().ok().and_then(|&a| address::describe(a, modules)).is_some();
                let ty = match (e.kind, e.vtype) {
                    (EntryKind::Script, _) => "Auto Assembler".to_string(),
                    (EntryKind::Group, _) if !e.has_value() => String::new(),
                    (_, ValueType::String | ValueType::ByteArray) => format!("{}[{}]", e.vtype.label(), e.length),
                    (_, t) => t.label().to_string(),
                };
                let value = if !e.has_value() {
                    String::new()
                } else {
                    match &e.current {
                        Some(c) => {
                            let v = format_value(e.vtype, c, e.hex);
                            match e.dropdown_text(&v) {
                                Some(t) => format!("{t}  ({v})"),
                                None => v,
                            }
                        }
                        None => "??".into(),
                    }
                };
                let indent = "      ".repeat(e.depth as usize);
                let arrow = if has_kids { if shows_kids { "▾ " } else { "▸ " } } else { "" };
                let mut desc = format!("{indent}{arrow}{}", e.description);
                if !e.hotkeys.is_empty() {
                    let keys: Vec<&str> = e.hotkeys.iter().map(|h| h.keys.as_str()).collect();
                    desc = format!("{desc}  [{}]", keys.join(", "));
                }
                let check = if !checkable { String::new() } else if e.active { "[X]".into() } else { "[ ]".into() };
                let desc_color = (e.kind == EntryKind::Group && !e.has_value()).then(|| theme::get().highlight);
                let cells = [
                    (check, e.active.then_some(theme::get().red)),
                    (desc, desc_color),
                    (addr_text, is_static.then(|| static_color(dark))),
                    (ty, None),
                    (value, None),
                ];
                let selected = multi.contains(&i) || (multi.is_empty() && sel == Some(i));
                let (resp, colhit) = table_row(ui, &cols, &cells, selected, row % 2 == 1);
                let resp = match &e.resolved {
                    Err(err) if !err.is_empty() => resp.on_hover_text(err),
                    _ => resp,
                };
                if resp.clicked() {
                    if mods.shift {
                        // Range over the rows as shown (collapsed groups are skipped).
                        let a = anchor.and_then(|a| visible.iter().position(|&v| v == a)).unwrap_or(row);
                        multi = visible[a.min(row)..=a.max(row)].iter().copied().collect();
                    } else if mods.command || mods.ctrl {
                        if multi.is_empty() {
                            multi.extend(sel);
                        }
                        if !multi.remove(&i) {
                            multi.insert(i);
                        }
                        anchor = Some(i);
                    } else {
                        multi.clear();
                        multi.insert(i);
                        anchor = Some(i);
                    }
                    sel = Some(i);
                    if mods.shift || mods.command || mods.ctrl {
                        // Selecting only: don't toggle or collapse.
                    } else if colhit == Some(0) && checkable {
                        actions.push(Action::ToggleEntry(i));
                    } else if colhit == Some(1) && has_kids {
                        // Clicking the ▸/▾ arrow collapses or expands.
                        if let Some(p) = resp.interact_pointer_pos() {
                            let arrow_x = resp.rect.left() + 4.0 + cols[0].width + e.depth as f32 * 6.0 * 7.0;
                            if p.x >= arrow_x - 4.0 && p.x <= arrow_x + 18.0 {
                                actions.push(Action::Collapse(i));
                            }
                        }
                    }
                }
                if resp.double_clicked() {
                    match colhit {
                        Some(0) => {}
                        Some(4) if e.has_value() => actions.push(Action::EntryValue(i)),
                        Some(1) if has_kids && !e.has_value() && !is_script => actions.push(Action::Collapse(i)),
                        _ => actions.push(Action::EditEntry(i)),
                    }
                }
                if resp.secondary_clicked() && !selected {
                    // Right-click outside the selection selects just that row.
                    multi.clear();
                    multi.insert(i);
                    anchor = Some(i);
                }
                let many = if selected && multi.len() > 1 { multi.len() } else { 0 };
                resp.context_menu(|ui| {
                    sel = Some(i);
                    if checkable {
                        let label = match (is_script, e.active) {
                            (true, false) => "Enable script",
                            (true, true) => "Disable script",
                            (false, false) => "Freeze (Active)",
                            (false, true) => "Unfreeze",
                        };
                        if ui.button(label).clicked() {
                            actions.push(Action::ToggleEntry(i));
                            ui.close();
                        }
                    }
                    if e.has_value() && ui.button("Change value…").clicked() {
                        actions.push(Action::EntryValue(i));
                        ui.close();
                    }
                    let edit_label = if is_script { "Edit script / description…" } else { "Edit description / address / type…" };
                    if ui.button(edit_label).clicked() {
                        actions.push(Action::EditEntry(i));
                        ui.close();
                    }
                    if has_kids && ui.button(if e.collapsed { "Expand" } else { "Collapse" }).clicked() {
                        actions.push(Action::Collapse(i));
                        ui.close();
                    }
                    if let (Ok(a), true) = (&e.resolved, e.has_value()) {
                        let a = *a;
                        if ui.button("Browse this memory region").clicked() {
                            actions.push(Action::Browse(a));
                            ui.close();
                        }
                        if ui.button("Pointer scan for this address…").clicked() {
                            actions.push(Action::PointerScan(a, e.vtype, e.size()));
                            ui.close();
                        }
                        if ui.button("Find out what writes to this address").clicked() {
                            actions.push(Action::Watch(a, e.size(), WatchKind::Writes));
                            ui.close();
                        }
                        if ui.button("Find out what accesses this address").clicked() {
                            actions.push(Action::Watch(a, e.size(), WatchKind::Accesses));
                            ui.close();
                        }
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(format!("{a:X}"));
                            ui.close();
                        }
                    }
                    ui.separator();
                    if many > 0 {
                        if ui.button(format!("Delete {many} selected")).clicked() {
                            actions.push(Action::DeleteEntries(multi.iter().copied().collect()));
                            ui.close();
                        }
                    } else {
                        let del = if has_kids { "Delete (with everything under it)" } else { "Delete" };
                        if ui.button(del).clicked() {
                            actions.push(Action::DeleteEntry(i));
                            ui.close();
                        }
                    }
                });
            }
        });
        self.entry_sel = sel;
        self.entry_multi = multi;
        self.entry_anchor = anchor;

        let typing = ui.ctx().memory(|m| m.focused().is_some());
        if !typing && self.value_dialog.is_none() && self.entry_dialog.is_none() {
            if ui.input(|i| i.key_pressed(egui::Key::Delete)) {
                let chosen = self.selected_entries();
                if !chosen.is_empty() {
                    self.actions.push(Action::DeleteEntries(chosen));
                }
            }
            if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::A)) && ui.ui_contains_pointer() {
                self.entry_multi = visible.iter().copied().collect();
            }
            if let Some(i) = self.entry_sel {
                if ui.input(|i| i.key_pressed(egui::Key::Space)) {
                    self.actions.push(Action::ToggleEntry(i));
                }
            }
        }
    }

    // -------------------------------------------------------------- UI: process dialog

    fn ui_process_dialog(&mut self, ctx: &egui::Context) {
        if !self.proc_dialog {
            return;
        }
        let mut open = true;
        let mut chosen: Option<ProcessInfo> = None;
        let mut body = |ui: &mut egui::Ui| {
                ui.horizontal(|ui| {
                    let steam_n = self.procs.iter().filter(|p| p.steam_app_id.is_some() && !p.is_helper).count();
                    ui.selectable_value(&mut self.proc_tab, ProcTab::Steam, format!("🎮 Steam games ({steam_n})"));
                    ui.selectable_value(&mut self.proc_tab, ProcTab::Apps, "Applications");
                    ui.selectable_value(&mut self.proc_tab, ProcTab::All, "All processes");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("⟳ Refresh").clicked() {
                            self.refresh_processes();
                        }
                    });
                });
                ui.horizontal(|ui| {
                    ui.label("Filter:");
                    ui.add(egui::TextEdit::singleline(&mut self.proc_filter).desired_width(240.0).hint_text(hint("name, PID or game")));
                    if self.proc_tab != ProcTab::All {
                        ui.checkbox(&mut self.show_helpers, "Show Proton/Steam helper processes");
                    }
                });
                ui.separator();

                let filter = self.proc_filter.to_lowercase();
                let mut list: Vec<&ProcessInfo> = self
                    .procs
                    .iter()
                    .filter(|p| match self.proc_tab {
                        ProcTab::Steam => p.steam_app_id.is_some() && (self.show_helpers || !p.is_helper),
                        ProcTab::Apps => p.uid == self.my_uid && p.rss_kb > 0 && (self.show_helpers || !p.is_helper),
                        ProcTab::All => true,
                    })
                    .filter(|p| {
                        filter.is_empty()
                            || p.name.to_lowercase().contains(&filter)
                            || p.pid.to_string().contains(&filter)
                            || p.game_name.as_deref().unwrap_or("").to_lowercase().contains(&filter)
                    })
                    .collect();
                match self.proc_tab {
                    // Biggest process of each game first: that's almost always the game itself.
                    ProcTab::Steam => list.sort_by(|a, b| a.game_name.cmp(&b.game_name).then(b.rss_kb.cmp(&a.rss_kb))),
                    ProcTab::Apps => list.sort_by(|a, b| b.rss_kb.cmp(&a.rss_kb)),
                    ProcTab::All => {}
                }
                if self.proc_tab == ProcTab::Steam && list.is_empty() {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("No running Steam games found.").strong());
                        ui.label(RichText::new("Start a game from Steam, then press Refresh.").weak());
                    });
                }

                let cols = [col("PID", 80.0), col("Name", 250.0), col("Memory", 100.0), col("Steam game", 200.0)];
                table_header(ui, &cols);
                let mut sel = self.proc_selected;
                let mut best_per_game: std::collections::HashSet<Option<u32>> = Default::default();
                let list_h = (ui.available_height() - 44.0).max(120.0);
                ui.allocate_ui(vec2(ui.available_width(), list_h), |ui| {
                    ui.set_min_height(list_h);
                    rows_area(ui, "procs", list.len(), |ui, range| {
                        for (i, p) in list.iter().enumerate() {
                            // Track the first (biggest) process per game for the ★ marker.
                            let star = self.proc_tab == ProcTab::Steam && !p.is_helper && best_per_game.insert(p.steam_app_id);
                            if !range.contains(&i) {
                                continue;
                            }
                            let weak = ui.visuals().weak_text_color();
                            let game = match (&p.game_name, p.steam_app_id) {
                                (Some(g), Some(id)) if id > 0 => format!("{g} ({id})"),
                                (Some(g), _) => g.clone(),
                                (None, Some(id)) if id > 0 => format!("app {id}"),
                                _ => String::new(),
                            };
                            let name = if star { format!("★ {}", p.name) } else { p.name.clone() };
                            let dim = (p.is_helper || p.uid != self.my_uid).then_some(weak);
                            let cells = [
                                (p.pid.to_string(), dim),
                                (name, dim),
                                (format!("{} MB", p.rss_kb / 1024), dim),
                                (game, dim),
                            ];
                            let (resp, _) = table_row(ui, &cols, &cells, sel == Some(p.pid), i % 2 == 1);
                            let resp = resp.on_hover_text(if p.cmdline.is_empty() { &p.exe } else { &p.cmdline });
                            if resp.clicked() {
                                sel = Some(p.pid);
                            }
                            if resp.double_clicked() {
                                chosen = Some((*p).clone());
                            }
                        }
                    });
                });
                self.proc_selected = sel;
                ui.separator();
                ui.horizontal(|ui| {
                    let selected = sel.and_then(|pid| list.iter().find(|p| p.pid == pid));
                    if ui.add_enabled(selected.is_some(), egui::Button::new("Open").min_size(vec2(80.0, 24.0))).clicked() {
                        chosen = selected.map(|p| (*p).clone());
                    }
                    if self.proc_tab == ProcTab::Steam {
                        ui.label(RichText::new("★ = the game's main process (largest memory)").weak().small());
                    }
                });
        };
        // A real OS window, so it can be moved outside the main window or to another monitor.
        let builder = egui::ViewportBuilder::default()
            .with_title("RCheat — Select a process")
            .with_app_id("rcheat")
            .with_decorations(false)
            .with_resizable(true)
            .with_inner_size([800.0, 580.0])
            .with_min_inner_size([520.0, 320.0]);
        ctx.show_viewport_immediate(egui::ViewportId::from_hash_of("rcheat_process_list"), builder, |vctx, class| {
            if class == egui::ViewportClass::Embedded {
                // Fallback for platforms that can't open extra windows.
                egui::Window::new("Process List").open(&mut open).default_size([760.0, 520.0]).show(vctx, |ui| body(ui));
            } else {
                theme::resize_edges(vctx);
                egui::TopBottomPanel::top("proc_title")
                    .frame(egui::Frame::new().fill(theme::get().title_bar))
                    .show_separator_line(false)
                    .show(vctx, |ui| theme::title_bar(ui, theme::get(), "Select a process", false));
                egui::CentralPanel::default().show(vctx, |ui| body(ui));
                if vctx.input(|i| i.viewport().close_requested() || i.key_pressed(egui::Key::Escape)) {
                    open = false;
                }
            }
        });
        if let Some(p) = chosen {
            self.actions.push(Action::Attach(p));
        }
        if !open {
            self.proc_dialog = false;
        }
    }

    // -------------------------------------------------------------- UI: dialogs

    fn ui_dialogs(&mut self, ctx: &egui::Context) {
        // Change value
        if let Some(d) = &mut self.value_dialog {
            let mut close = false;
            let mut apply = false;
            egui::Window::new("Change value").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("New value:");
                    ui.checkbox(&mut d.hex, "Hex");
                });
                if !d.options.is_empty() {
                    let current = d.options.iter().find(|(v, _)| v.eq_ignore_ascii_case(d.text.trim())).map(|(v, t)| format!("{v} : {t}"));
                    egui::ComboBox::from_id_salt("value_options")
                        .width(280.0)
                        .selected_text(current.unwrap_or_else(|| "Pick from the list…".into()))
                        .show_ui(ui, |ui| {
                            for (v, t) in &d.options {
                                if ui.selectable_label(d.text.trim().eq_ignore_ascii_case(v), format!("{v} : {t}")).clicked() {
                                    d.text = v.clone();
                                }
                            }
                        });
                }
                let mut out = egui::TextEdit::singleline(&mut d.text).desired_width(280.0).show(ui);
                if d.focus {
                    // Open with the whole value selected, so typing replaces it.
                    out.state
                        .cursor
                        .set_char_range(Some(egui::text_selection::CCursorRange::select_all(&out.galley)));
                    out.state.clone().store(ui.ctx(), out.response.id);
                    out.response.request_focus();
                    d.focus = false;
                }
                let r = out.response;
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    apply = true;
                }
                if !d.error.is_empty() {
                    ui.colored_label(theme::get().red, &d.error);
                }
                ui.horizontal(|ui| {
                    apply |= ui.button("OK").clicked();
                    close |= ui.button("Cancel").clicked();
                });
            });
            if apply {
                let (addr, vt, len) = match d.target {
                    ValueTarget::Address(a, vt, len) => (Ok(a), vt, len),
                    ValueTarget::Entry(i) => match self.entries.get(i) {
                        Some(e) => (e.resolved.clone(), e.vtype, e.length),
                        None => (Err("entry deleted".into()), ValueType::I32, 4),
                    },
                };
                let result = parse_value(vt, &d.text, d.hex).and_then(|mut bytes| {
                    if vt == ValueType::String {
                        bytes.resize(len.max(bytes.len()).min(len.max(1)), 0);
                    }
                    let addr = addr.map_err(|e| if e.is_empty() { "address can't be resolved".into() } else { e })?;
                    let h = self.attached.as_ref().ok_or("no process attached")?;
                    h.handle.write(addr, &bytes).map_err(|e| format!("write failed: {e}"))?;
                    Ok(bytes)
                });
                match result {
                    Ok(bytes) => {
                        if let ValueTarget::Entry(i) = d.target {
                            if let Some(e) = self.entries.get_mut(i) {
                                if e.active {
                                    e.frozen = bytes;
                                }
                            }
                        }
                        close = true;
                    }
                    Err(e) => d.error = e,
                }
            }
            if close {
                self.value_dialog = None;
            }
        }

        // Add / edit address
        if let Some(d) = &mut self.entry_dialog {
            let mut close = false;
            let mut apply = false;
            let title = if d.index.is_some() { "Edit address" } else { "Add address" };
            let preview = self.attached.as_ref().map(|a| a.resolver().resolve(&d.address));
            egui::Window::new(title).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                egui::Grid::new("entry_grid").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                    ui.label("Description");
                    ui.add(egui::TextEdit::singleline(&mut d.description).desired_width(300.0));
                    ui.end_row();
                    if d.kind == EntryKind::Script {
                        return;
                    }
                    ui.label("Address");
                    ui.add(egui::TextEdit::singleline(&mut d.address).font(egui::TextStyle::Monospace).desired_width(300.0).hint_text(hint("7FF6A000 or game.exe+1234 or [[game.exe+10]+8]+4")));
                    ui.end_row();
                    ui.label("");
                    match &preview {
                        Some(Ok(a)) => ui.label(RichText::new(format!("= {a:X}")).monospace().weak()),
                        Some(Err(e)) if !d.address.trim().is_empty() => ui.colored_label(theme::get().red, e),
                        _ => ui.label(""),
                    };
                    ui.end_row();
                    ui.label("Type");
                    egui::ComboBox::from_id_salt("entry_type").selected_text(d.vt.label()).show_ui(ui, |ui| {
                        for t in ValueType::ALL {
                            ui.selectable_value(&mut d.vt, t, t.label());
                        }
                    });
                    ui.end_row();
                    if d.vt.fixed_size().is_none() {
                        ui.label("Length");
                        ui.add(egui::DragValue::new(&mut d.length).range(1..=4096));
                        ui.end_row();
                    }
                    ui.label("");
                    ui.checkbox(&mut d.hex, "Show as hexadecimal");
                    ui.end_row();
                });
                if d.kind == EntryKind::Script {
                    ui.label(RichText::new("Auto Assembler script").strong());
                    egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut d.script).code_editor().desired_width(640.0).desired_rows(18));
                    });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Hotkeys").strong());
                    ui.label(RichText::new("work while the game has focus").small().weak());
                });
                let mut remove = None;
                for (k, hk) in d.hotkeys.iter_mut().enumerate() {
                    ui.horizontal(|ui| {
                        let capturing = d.capturing == Some(k);
                        ui.add(egui::TextEdit::singleline(&mut hk.keys).desired_width(110.0).hint_text(hint("Ctrl+F1")));
                        if ui.selectable_label(capturing, if capturing { "press a key…" } else { "⌨ Set" }).clicked() {
                            d.capturing = if capturing { None } else { Some(k) };
                        }
                        egui::ComboBox::from_id_salt(("hk_action", k)).width(130.0).selected_text(hk.action.label()).show_ui(ui, |ui| {
                            for a in HotkeyAction::ALL {
                                ui.selectable_value(&mut hk.action, a, a.label());
                            }
                        });
                        if hk.action.needs_value() {
                            ui.add(egui::TextEdit::singleline(&mut hk.value).desired_width(70.0));
                        }
                        ui.checkbox(&mut hk.only_while_down, "while held")
                            .on_hover_text("Only act while the keys are held down; undo when released");
                        if ui.small_button("✖").clicked() {
                            remove = Some(k);
                        }
                    });
                }
                if let Some(k) = remove {
                    d.hotkeys.remove(k);
                    d.capturing = None;
                }
                if let Some(k) = d.capturing {
                    // Capture the next key pressed in this window.
                    let pressed = ui.input(|i| {
                        i.events.iter().find_map(|e| match e {
                            egui::Event::Key { key, pressed: true, modifiers, .. } => Some((*key, *modifiers)),
                            _ => None,
                        })
                    });
                    if let Some((key, m)) = pressed {
                        let name = key.name();
                        if hotkey::parse_combo(name).is_ok() {
                            if let Some(hk) = d.hotkeys.get_mut(k) {
                                hk.keys = hotkey::combo_text(m.ctrl, m.shift, m.alt, name);
                            }
                            d.capturing = None;
                        }
                    }
                }
                if ui.small_button("+ Add hotkey").clicked() {
                    d.hotkeys.push(HotkeyBinding { keys: String::new(), action: HotkeyAction::ToggleFreeze, value: String::new(), only_while_down: false });
                    d.capturing = Some(d.hotkeys.len() - 1);
                }
                ui.label(RichText::new("[x] reads a pointer at x. Module names are case-insensitive; quote names with '-' if needed.").small().weak());
                if !d.error.is_empty() {
                    ui.colored_label(theme::get().red, &d.error);
                }
                ui.horizontal(|ui| {
                    apply |= ui.button("OK").clicked();
                    close |= ui.button("Cancel").clicked();
                });
            });
            if apply {
                let bad_hotkey = d
                    .hotkeys
                    .iter()
                    .find_map(|h| hotkey::parse_combo(&h.keys).err().map(|e| format!("Hotkey \"{}\": {e}", h.keys)));
                if d.address.trim().is_empty() && d.kind == EntryKind::Value {
                    d.error = "Enter an address".into();
                } else if let Some(e) = bad_hotkey {
                    d.error = e;
                } else {
                    let len = if d.vt.fixed_size().is_none() { d.length } else { 0 };
                    match d.index.and_then(|i| self.entries.get_mut(i)) {
                        Some(e) => {
                            e.description = d.description.clone();
                            e.address = d.address.trim().to_string();
                            if e.vtype != d.vt || e.length != len {
                                e.active = false;
                            }
                            e.vtype = d.vt;
                            e.length = len;
                            e.hex = d.hex;
                            e.hotkeys = d.hotkeys.clone();
                            if e.kind == EntryKind::Script {
                                e.script = d.script.clone();
                            }
                        }
                        None => {
                            let mut e = CheatEntry::new(d.description.clone(), d.address.trim().to_string(), d.vt, len);
                            e.hex = d.hex;
                            e.hotkeys = d.hotkeys.clone();
                            self.entries.push(e);
                            self.entry_sel = Some(self.entries.len() - 1);
                self.entry_multi.clear();
                        }
                    }
                    close = true;
                }
            }
            if close {
                self.entry_dialog = None;
            }
        }

        // Save / load table
        let mut load_now = false;
        if let Some(d) = &mut self.table_dialog {
            let mut close = false;
            let mut apply = false;
            // A file was picked: loading starts right away; saving still needs a click.
            if let Some(rx) = &d.browse {
                match rx.try_recv() {
                    Ok(res) => {
                        d.browse = None;
                        match res {
                            Ok(Some(p)) => {
                                d.path = p;
                                d.error.clear();
                                apply = !d.save;
                            }
                            Ok(None) => {}
                            Err(e) => d.error = e,
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
                    Err(mpsc::TryRecvError::Disconnected) => d.browse = None,
                }
            }
            let title = if d.save { "Save cheat table" } else { "Load cheat table" };
            egui::Window::new(title).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.label("File path:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut d.path).desired_width(460.0));
                    if d.browse.is_some() {
                        ui.spinner();
                    } else if ui.button("Browse…").clicked() {
                        d.browse = Some(pick_table_file(d.save, &d.path));
                    }
                });
                if !d.error.is_empty() {
                    ui.colored_label(theme::get().red, &d.error);
                }
                ui.horizontal(|ui| {
                    apply |= ui.button(if d.save { "Save" } else { "Load" }).clicked();
                    close |= ui.button("Cancel").clicked();
                });
            });
            if apply {
                let path = d.path.trim().to_string();
                if d.save {
                    let pname = self.attached.as_ref().map(|a| a.info.name.clone()).unwrap_or_default();
                    let result = if path.to_ascii_lowercase().ends_with(".ct") {
                        ct::save(&path, &self.entries, &self.ct_extra, &self.ct_version)
                    } else {
                        table::save(&path, &pname, &self.entries)
                    };
                    match result {
                        Ok(()) => {
                            self.status = format!("Saved {} entries to {path}", self.entries.len());
                            close = true;
                        }
                        Err(e) => d.error = e,
                    }
                } else {
                    load_now = true;
                }
            }
            if close {
                self.table_dialog = None;
            }
        }
        if load_now {
            self.load_table_from_dialog();
        }

        if let Some(msg) = &self.error_popup {
            let mut close = false;
            egui::Window::new("Error").collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
                ui.add(egui::Label::new(RichText::new(msg).monospace()).selectable(true));
                ui.add_space(6.0);
                close = ui.button("OK").clicked();
            });
            if close {
                self.error_popup = None;
            }
        }

        if self.about {
            egui::Window::new("About RCheat").open(&mut self.about).collapsible(false).resizable(false).show(ctx, |ui| {
                ui.heading("RCheat");
                ui.label("A Cheat Engine-style memory scanner for Linux, written in Rust.");
                ui.label("Reads and writes process memory with process_vm_readv/writev and /proc/<pid>/mem.");
                ui.label(RichText::new("Use it on single-player games. Online games with anti-cheat may ban you.").weak());
            });
        }
    }

    // -------------------------------------------------------------- UI: memory viewer

    fn ui_memview(&mut self, ctx: &egui::Context) {
        if !self.memview.open {
            return;
        }
        let mut open = true;
        let mut add_entry: Option<(u64, ValueType)> = None;
        let mv = &mut self.memview;
        let att = self.attached.as_ref();
        egui::Window::new("Memory Viewer").open(&mut open).default_size([760.0, 560.0]).show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("Address:");
                let r = ui.add(egui::TextEdit::singleline(&mut mv.addr_text).font(egui::TextStyle::Monospace).desired_width(260.0));
                let go = ui.button("Go").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if go {
                    let resolved = match att {
                        Some(a) => a.resolver().resolve(&mv.addr_text),
                        None => Resolver { handle: None, modules: &[], pointer_size: 8, symbols: None, bases: None }.resolve(&mv.addr_text),
                    };
                    match resolved {
                        Ok(a) => {
                            mv.base = a & !0xF;
                            mv.disasm_addr = a;
                            mv.selected = Some(a);
                            mv.msg.clear();
                        }
                        Err(e) => mv.msg = e,
                    }
                }
                let page = (mv.rows * 16) as u64;
                if ui.button("⏶ Page").clicked() {
                    mv.base = mv.base.saturating_sub(page);
                }
                if ui.button("⏷ Page").clicked() {
                    mv.base = mv.base.saturating_add(page);
                }
            });
            if let Some(a) = att {
                let region = a.regions.iter().find(|r| r.start <= mv.base && mv.base < r.end);
                let text = match region {
                    Some(r) => {
                        let m = address::describe(mv.base, &a.modules).unwrap_or_default();
                        format!("Region {:X}-{:X} {} {}  {}", r.start, r.end, r.perms(), r.path, m)
                    }
                    None => "Not in a mapped region".into(),
                };
                ui.label(RichText::new(text).small().weak());
            }
            if !mv.msg.is_empty() {
                ui.colored_label(theme::get().red, &mv.msg);
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut mv.disasm, false, "Hex view");
                ui.selectable_value(&mut mv.disasm, true, "Disassembly");
            });
            if mv.disasm {
                let Some(a) = att else { return };
                let bits = (a.pointer_size * 8) as u32;
                let list = debugger::disassemble(&a.handle, mv.disasm_addr, 28, bits);
                ui.horizontal(|ui| {
                    if ui.button("⏶").on_hover_text("Back 32 bytes (may land mid-instruction)").clicked() {
                        mv.disasm_addr = mv.disasm_addr.saturating_sub(32);
                    }
                    if ui.button("⏷").on_hover_text("Next page").clicked() {
                        if let Some((ad, b, _)) = list.last() {
                            mv.disasm_addr = ad + b.len() as u64;
                        }
                    }
                });
                let dark = ui.visuals().dark_mode;
                let cols = [col("Address", 230.0), col("Bytes", 200.0), col("Instruction", 300.0)];
                table_header(ui, &cols);
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, (ad, bytes, text)) in list.iter().enumerate() {
                        let addr_txt = address::describe(*ad, &a.modules).unwrap_or_else(|| format!("{ad:X}"));
                        let bytes_txt: String = bytes.iter().map(|b| format!("{b:02X} ")).collect();
                        let cells = [
                            (addr_txt, address::describe(*ad, &a.modules).map(|_| static_color(dark))),
                            (bytes_txt, None),
                            (text.clone(), None),
                        ];
                        let (resp, _) = table_row(ui, &cols, &cells, mv.selected == Some(*ad), i % 2 == 1);
                        if resp.clicked() {
                            mv.selected = Some(*ad);
                        }
                        resp.context_menu(|ui| {
                            if ui.button("Copy address").clicked() {
                                ui.ctx().copy_text(format!("{ad:X}"));
                                ui.close();
                            }
                            if ui.button("Copy instruction").clicked() {
                                ui.ctx().copy_text(text.clone());
                                ui.close();
                            }
                        });
                    }
                });
                return;
            }

            let rows = mv.rows;
            let mut data = vec![0u8; rows * 16];
            let mut ok = vec![false; rows * 16];
            if let Some(a) = att {
                // Read row by row so one unmapped page doesn't blank the whole view.
                for r in 0..rows {
                    let off = r * 16;
                    if a.handle.read_exact(mv.base.wrapping_add(off as u64), &mut data[off..off + 16]) {
                        ok[off..off + 16].fill(true);
                    }
                }
            }
            let resp = ui
                .scope(|ui| {
                    ui.spacing_mut().item_spacing = vec2(0.0, 0.0);
                    let font = FontId::monospace(13.0);
                    let cw = ui.fonts_mut(|f| f.glyph_width(&font, '0'));
                    let row_h = 17.0;
                    let (rect, resp) = ui.allocate_exact_size(vec2(cw * (18.0 + 16.0 * 3.0 + 2.0 + 16.0), row_h * rows as f32), Sense::click());
                    let p = ui.painter_at(rect);
                    let vis = ui.visuals().clone();
                    let addr_color = theme::get().blue;
                    for r in 0..rows {
                        let y = rect.top() + r as f32 * row_h + row_h / 2.0;
                        let row_addr = mv.base.wrapping_add((r * 16) as u64);
                        p.text(pos2(rect.left(), y), Align2::LEFT_CENTER, format!("{row_addr:016X}"), font.clone(), addr_color);
                        for c in 0..16 {
                            let i = r * 16 + c;
                            let a = row_addr + c as u64;
                            let x = rect.left() + cw * (18.0 + c as f32 * 3.0);
                            let ax = rect.left() + cw * (18.0 + 48.0 + 2.0 + c as f32);
                            if mv.selected == Some(a) {
                                p.rect_filled(Rect::from_min_size(pos2(x - 1.0, y - row_h / 2.0), vec2(cw * 2.0 + 2.0, row_h)), 2.0, vis.selection.bg_fill);
                                p.rect_filled(Rect::from_min_size(pos2(ax, y - row_h / 2.0), vec2(cw, row_h)), 2.0, vis.selection.bg_fill);
                            }
                            let (hx, ch) = if ok[i] {
                                let b = data[i];
                                (format!("{b:02X}"), if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                            } else {
                                ("??".into(), '?')
                            };
                            let color = if ok[i] && data[i] == 0 { vis.weak_text_color() } else { vis.text_color() };
                            p.text(pos2(x, y), Align2::LEFT_CENTER, hx, font.clone(), color);
                            p.text(pos2(ax, y), Align2::LEFT_CENTER, ch.to_string(), font.clone(), vis.text_color());
                        }
                    }
                    if resp.clicked() {
                        if let Some(pos) = resp.interact_pointer_pos() {
                            let r = ((pos.y - rect.top()) / row_h) as usize;
                            let col_f = (pos.x - rect.left()) / cw;
                            let c = if (18.0..66.0).contains(&col_f) {
                                Some(((col_f - 18.0) / 3.0) as usize)
                            } else if (68.0..84.0).contains(&col_f) {
                                Some((col_f - 68.0) as usize)
                            } else {
                                None
                            };
                            if let Some(c) = c.filter(|&c| c < 16 && r < rows) {
                                mv.selected = Some(mv.base + (r * 16 + c) as u64);
                            }
                        }
                    }
                    resp
                })
                .inner;
            if resp.hovered() {
                let dy = ui.input(|i| i.smooth_scroll_delta.y);
                if dy.abs() > 0.5 {
                    let lines = (dy / 17.0).round() as i64;
                    let lines = if lines == 0 { dy.signum() as i64 } else { lines };
                    mv.base = if lines > 0 {
                        mv.base.saturating_sub(lines as u64 * 16)
                    } else {
                        mv.base.saturating_add((-lines) as u64 * 16)
                    };
                }
            }

            ui.separator();
            if let (Some(sel), Some(a)) = (mv.selected, att) {
                let mut b = [0u8; 8];
                let n = a.handle.read(sel, &mut b);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{sel:X}")).monospace().strong());
                    if let Some(m) = address::describe(sel, &a.modules) {
                        ui.label(RichText::new(m).monospace().color(static_color(ui.visuals().dark_mode)));
                    }
                });
                egui::Grid::new("inspector").num_columns(4).spacing([16.0, 2.0]).show(ui, |ui| {
                    for (i, vt) in [ValueType::Byte, ValueType::I16, ValueType::I32, ValueType::I64, ValueType::F32, ValueType::F64].into_iter().enumerate() {
                        let sz = vt.fixed_size().unwrap();
                        ui.label(vt.label());
                        let v = if n >= sz { format_value(vt, &b[..sz], false) } else { "??".into() };
                        if ui.add(egui::Label::new(RichText::new(v).monospace()).sense(Sense::click())).on_hover_text("Double-click to add to address list").double_clicked() {
                            add_entry = Some((sel, vt));
                        }
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("Write bytes:");
                    ui.add(egui::TextEdit::singleline(&mut mv.write_text).font(egui::TextStyle::Monospace).desired_width(220.0).hint_text(hint("90 90 90")));
                    if ui.button("Write").clicked() {
                        mv.msg = match parse_value(ValueType::ByteArray, &mv.write_text, true) {
                            Ok(bytes) => match a.handle.write(sel, &bytes) {
                                Ok(()) => String::new(),
                                Err(e) => format!("write failed: {e}"),
                            },
                            Err(e) => e,
                        };
                    }
                    if ui.button("Add to address list").clicked() {
                        add_entry = Some((sel, ValueType::I32));
                    }
                });
            } else {
                ui.label(RichText::new("Click a byte to inspect it.").weak());
            }
        });
        if !open {
            self.memview.open = false;
        }
        if let Some((addr, vt)) = add_entry {
            self.add_entry_for(addr, vt, 0, "From memory viewer");
        }
    }
}

impl App {
    fn ui_watch(&mut self, ctx: &egui::Context) {
        let Some(w) = &mut self.watcher else { return };
        let (hits, threads, err, running) = {
            let s = w.shared.lock().unwrap();
            (s.hits.clone(), s.threads, s.error.clone(), s.running)
        };
        let mut open = true;
        let mut stop = false;
        let mut nop: Option<(u64, usize)> = None;
        let mut restore: Option<u64> = None;
        let mut show: Option<u64> = None;
        let mut sel = self.watch_sel;
        let patches = &self.patches;
        let modules = self.attached.as_ref().map(|a| a.modules.as_slice()).unwrap_or(&[]);
        let title = format!("The following opcodes {} {:X}", w.kind.label(), w.addr);
        egui::Window::new(title).id(egui::Id::new("watch_window")).open(&mut open).default_size([720.0, 460.0]).show(ctx, |ui| {
            ui.horizontal(|ui| {
                if running {
                    ui.spinner();
                    ui.label(format!("Watching {} bytes in {threads} threads — use the game to make the value change", w.size.min(8)));
                    stop = ui.button("Stop").clicked();
                } else {
                    ui.label("Stopped (watchpoints removed, threads detached).");
                }
            });
            if let Some(e) = &err {
                ui.colored_label(theme::get().red, e);
            }
            let cols = [col("Count", 70.0), col("Address", 240.0), col("Instruction", 300.0)];
            table_header(ui, &cols);
            let dark = ui.visuals().dark_mode;
            ui.allocate_ui(vec2(ui.available_width(), 180.0), |ui| {
                rows_area(ui, "watch_hits", hits.len(), |ui, range| {
                    for i in range {
                        let h = &hits[i];
                        let addr_txt = address::describe(h.insn_addr, modules).unwrap_or_else(|| format!("{:X}", h.insn_addr));
                        let patched = patches.contains_key(&h.insn_addr);
                        let cells = [
                            (h.count.to_string(), None),
                            (addr_txt, address::describe(h.insn_addr, modules).map(|_| static_color(dark))),
                            (if patched { format!("{}   (NOPed)", h.text) } else { h.text.clone() }, patched.then_some(theme::get().red)),
                        ];
                        let (resp, _) = table_row(ui, &cols, &cells, sel == Some(i), i % 2 == 1);
                        if resp.clicked() {
                            sel = Some(i);
                        }
                    }
                });
            });
            ui.separator();
            if let Some(h) = sel.and_then(|i| hits.get(i)) {
                ui.horizontal(|ui| {
                    let patched = patches.contains_key(&h.insn_addr);
                    if !patched {
                        if ui
                            .add_enabled(h.insn_len > 0, egui::Button::new("Replace with code that does nothing"))
                            .on_hover_text("Overwrite this instruction with NOPs, e.g. to stop a value from decreasing")
                            .clicked()
                        {
                            nop = Some((h.insn_addr, h.insn_len));
                        }
                    } else if ui.button("Restore original code").clicked() {
                        restore = Some(h.insn_addr);
                    }
                    if ui.button("Show in disassembler").clicked() {
                        show = Some(h.insn_addr);
                    }
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(format!("{:X} {}", h.insn_addr, h.text));
                    }
                });
                ui.label(RichText::new("Registers at the last hit:").small().weak());
                egui::Grid::new("regs").num_columns(8).spacing([8.0, 2.0]).show(ui, |ui| {
                    for (k, (name, v)) in h.regs.iter().enumerate() {
                        ui.label(RichText::new(*name).monospace().strong());
                        ui.label(RichText::new(format!("{v:016X}")).monospace());
                        if k % 4 == 3 {
                            ui.end_row();
                        }
                    }
                });
            } else {
                ui.label(RichText::new("Select an instruction for details.").weak());
            }
        });
        self.watch_sel = sel;
        if stop {
            w.stop();
        }
        if !open {
            self.watcher = None;
        }
        if let Some(a) = &self.attached {
            if let Some((addr, len)) = nop {
                match a.handle.read_vec(addr, len) {
                    Some(orig) => match a.handle.write(addr, &vec![0x90; len]) {
                        Ok(()) => {
                            self.patches.insert(addr, orig);
                            self.status = format!("Replaced {len} bytes at {addr:X} with NOPs");
                        }
                        Err(e) => self.status = format!("Patch failed: {e}"),
                    },
                    None => self.status = "Can't read code to patch".into(),
                }
            }
            if let Some(addr) = restore {
                if let Some(orig) = self.patches.remove(&addr) {
                    self.status = match a.handle.write(addr, &orig) {
                        Ok(()) => format!("Restored original code at {addr:X}"),
                        Err(e) => format!("Restore failed: {e}"),
                    };
                }
            }
        }
        if let Some(addr) = show {
            self.actions.push(Action::Browse(addr));
            self.memview.disasm = true;
        }
    }

    fn handle_hotkeys(&mut self) {
        let combos: Vec<hotkey::Combo> = self
            .entries
            .iter()
            .flat_map(|e| e.hotkeys.iter())
            .filter_map(|h| hotkey::parse_combo(&h.keys).ok())
            .collect();
        self.hotkeys.set_watched(combos);
        while let Ok((combo, down)) = self.hotkeys.rx.try_recv() {
            let todo: Vec<(usize, HotkeyBinding)> = self
                .entries
                .iter()
                .enumerate()
                .flat_map(|(i, e)| e.hotkeys.iter().map(move |h| (i, h)))
                .filter(|(_, h)| (down || h.only_while_down) && hotkey::parse_combo(&h.keys).ok() == Some(combo))
                .map(|(i, h)| (i, h.clone()))
                .collect();
            for (i, hk) in todo {
                self.run_hotkey(i, &hk, down);
            }
        }
        // Refresh the freezer right away so a change takes effect this frame.
        self.update_entries();
    }

    /// `down` = key pressed; release events only arrive for "only while held" hotkeys.
    fn run_hotkey(&mut self, i: usize, hk: &HotkeyBinding, down: bool) {
        let Some(active) = self.entries.get(i).map(|e| e.active) else { return };
        match hk.action {
            HotkeyAction::ToggleFreeze if hk.only_while_down => self.set_active(i, down),
            HotkeyAction::ToggleFreeze => self.set_active(i, !active),
            HotkeyAction::Activate => self.set_active(i, down),
            HotkeyAction::Deactivate => {
                if down {
                    self.set_active(i, false)
                }
            }
            HotkeyAction::SetValue | HotkeyAction::Increase | HotkeyAction::Decrease => {
                if !down {
                    // Released an "only while held" Set Value: stop holding it.
                    self.entries[i].active = false;
                    return;
                }
                let Some(a) = self.attached.as_ref().filter(|a| a.alive) else { return };
                let e = &mut self.entries[i];
                let Ok(addr) = e.resolved else {
                    self.status = format!("Hotkey {}: address of \"{}\" can't be resolved", hk.keys, e.description);
                    return;
                };
                let new_bytes = match hk.action {
                    HotkeyAction::SetValue => parse_value(e.vtype, &hk.value, e.hex),
                    _ => match &e.current {
                        Some(c) => add_delta(e.vtype, c, &hk.value, e.hex, hk.action == HotkeyAction::Decrease),
                        None => Err("value not readable".into()),
                    },
                };
                match new_bytes.and_then(|b| a.handle.write(addr, &b).map(|_| b).map_err(|e| e.to_string())) {
                    Ok(b) => {
                        self.status = format!("Hotkey {}: {} = {}", hk.keys, e.description, format_value(e.vtype, &b, e.hex));
                        if hk.only_while_down && hk.action == HotkeyAction::SetValue {
                            e.active = true; // hold the value while the keys are down
                        }
                        if e.active {
                            e.frozen = b;
                        }
                    }
                    Err(err) => self.status = format!("Hotkey {}: {err}", hk.keys),
                }
            }
        }
    }

    /// Loads the table named in the (open) table dialog; on failure the dialog shows why.
    fn load_table_from_dialog(&mut self) {
        let Some(path) = self.table_dialog.as_ref().map(|d| d.path.trim().to_string()) else { return };
        let mut error: Option<String> = None;
                    if path.to_ascii_lowercase().ends_with(".ct") {
                        match ct::load(&path) {
                            Ok(t) => {
                                let scripts = t.entries.iter().filter(|e| e.kind == EntryKind::Script).count();
                                self.status = format!(
                                    "Loaded {} entries ({scripts} scripts) from {path}{}",
                                    t.entries.len(),
                                    if t.lua_script.is_some() { " — the table's own Lua script was not run" } else { "" }
                                );
                                self.disable_all_scripts();
                                self.entries = t.entries;
                                self.ct_extra = t.extra;
                                self.ct_version = t.version;
                                self.entry_sel = None;
                        self.entry_multi.clear();
                                self.entry_multi.clear();
                                self.table_dialog = None;
                                let bases = self.table_bases().len();
                                if bases > 0 {
                                    self.status.push_str(&format!(" — {bases} table base(s) to locate: press \"Table bases\""));
                                }
                            }
                            Err(e) => error = Some(e),
                        }
                    } else {
                        match table::load(&path) {
                            Ok(t) => {
                                self.status = format!("Loaded {} entries from {path} (made for {})", t.entries.len(), t.process);
                                self.disable_all_scripts();
                                self.entries = t.entries;
                                self.ct_extra.clear();
                                self.entry_sel = None;
                        self.entry_multi.clear();
                                self.entry_multi.clear();
                                self.table_dialog = None;
                            }
                            Err(e) => error = Some(e),
                        }
                    }
        if let (Some(e), Some(d)) = (error, self.table_dialog.as_mut()) {
            d.error = e;
        }
    }

    /// Index range of the entries nested under entry `i`.
    fn descendants(&self, i: usize) -> std::ops::Range<usize> {
        let d = self.entries[i].depth;
        let mut j = i + 1;
        while j < self.entries.len() && self.entries[j].depth > d {
            j += 1;
        }
        i + 1..j
    }

    /// Activates / deactivates an entry: freezes a value or enables / disables a script.
    fn set_active(&mut self, i: usize, on: bool) {
        let Some(e) = self.entries.get(i) else { return };
        if e.active == on {
            return;
        }
        match e.kind {
            EntryKind::Script => {
                let desc = e.description.clone();
                match self.run_script(i, on) {
                    Ok(()) => {
                        self.entries[i].active = on;
                        self.status = format!("\"{desc}\" {}", if on { "enabled" } else { "disabled" });
                    }
                    Err(err) => {
                        self.error_popup = Some(format!("Script \"{desc}\" could not be {}:\n\n{err}", if on { "enabled" } else { "disabled" }));
                        return;
                    }
                }
            }
            _ if !e.has_value() => {}
            _ => {
                if on {
                    match e.current.clone() {
                        Some(cur) => {
                            let e = &mut self.entries[i];
                            e.frozen = cur;
                            e.active = true;
                        }
                        None => {
                            self.status = format!("Can't freeze \"{}\": address is not readable", e.description);
                            return;
                        }
                    }
                } else {
                    self.entries[i].active = false;
                }
            }
        }
        if !on && self.entries[i].deactivate_children {
            for j in self.descendants(i).rev() {
                if self.entries[j].active {
                    self.set_active(j, false);
                }
            }
        }
    }

    /// Runs the [ENABLE] or [DISABLE] part of an Auto Assembler script.
    fn run_script(&mut self, _i: usize, _enable: bool) -> Result<(), String> {
        Err("RCheat doesn't run Auto Assembler scripts, because they change the game's code. The table's value entries work: use \"Table bases\" to locate the objects they start from.".into())
    }

    /// Disables every active script (before replacing the table or detaching).
    fn disable_all_scripts(&mut self) {
        for j in (0..self.entries.len()).rev() {
            if self.entries[j].kind == EntryKind::Script && self.entries[j].active {
                self.set_active(j, false);
            }
        }
    }

    /// Table bases: names an entry's address starts from as `[name]` that RCheat can't
    /// resolve itself (in Cheat Engine a script would have stored them). Returns
    /// (lower-case name, display name, value-entry indices), in table order.
    fn table_bases(&self) -> Vec<(String, String, Vec<usize>)> {
        let mut out: Vec<(String, String, Vec<usize>)> = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if e.kind != EntryKind::Value {
                continue;
            }
            let Some(p) = locate::parse_base_path(&e.address) else { continue };
            if let Some(a) = &self.attached {
                if a.symbols.contains_key(&p.base) || a.modules.iter().any(|m| m.name.eq_ignore_ascii_case(&p.base)) {
                    continue;
                }
            }
            match out.iter_mut().find(|b| b.0 == p.base) {
                Some(b) => b.2.push(i),
                None => {
                    let shown = e.address.trim_start_matches('[').split(']').next().unwrap_or(&p.base).trim().to_string();
                    out.push((p.base.clone(), shown, vec![i]));
                }
            }
        }
        // Most-used base first; it's usually the one worth locating.
        out.sort_by_key(|b| std::cmp::Reverse(b.2.len()));
        out
    }

    fn ui_bases(&mut self, ctx: &egui::Context) {
        if !self.bases_win.open {
            return;
        }
        let bases = self.table_bases();
        // Collect a finished search.
        if let Some((_, rx, started)) = &self.bases_win.job {
            if let Ok(res) = rx.try_recv() {
                let secs = started.elapsed().as_secs_f32();
                let w = &mut self.bases_win;
                match res {
                    Ok(found) => {
                        w.msg = match found.len() {
                            0 => "Not found. Check that the values match what the game shows right now, or try other entries.".into(),
                            1 => format!("Found in {secs:.1}s and set."),
                            n => format!("{n} matches in {secs:.1}s. Pick one, or add another value and search again."),
                        };
                        if let (1, Some(name), Some(a)) = (found.len(), &w.sel, self.attached.as_mut()) {
                            a.bases.insert(name.clone(), found[0]);
                        }
                        w.results = found;
                    }
                    Err(e) => w.msg = e,
                }
                w.job = None;
            }
        }

        let mut open = true;
        let mut start = false;
        let mut set: Option<(String, Option<u64>)> = None;
        let entries = &self.entries;
        let att = self.attached.as_ref();
        let w = &mut self.bases_win;
        egui::Window::new("Table bases").open(&mut open).default_size([780.0, 560.0]).show(ctx, |ui| {
            ui.label(
                "These entries start from an object that a Cheat Engine script would find. \
                 RCheat finds it from values you can see in the game instead. It only reads memory.",
            );
            ui.add_space(4.0);
            egui::Grid::new("bases_list").num_columns(4).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                for (key, shown, idx) in &bases {
                    ui.label(RichText::new(shown).monospace());
                    ui.label(if idx.len() == 1 { "1 entry".to_string() } else { format!("{} entries", idx.len()) });
                    match att.and_then(|a| a.bases.get(key)) {
                        Some(v) => ui.label(RichText::new(format!("at {v:X}")).monospace().color(theme::get().green)),
                        None => ui.label(RichText::new("not located").color(theme::get().hint)),
                    };
                    if ui.selectable_label(w.sel.as_deref() == Some(key), "Locate…").clicked() && w.job.is_none() {
                        if w.sel.as_deref() != Some(key) {
                            w.results.clear();
                            w.msg.clear();
                        }
                        w.sel = Some(key.clone());
                    }
                    ui.end_row();
                }
            });
            let Some((key, shown, idx)) = w.sel.as_ref().and_then(|s| bases.iter().find(|b| &b.0 == s)) else { return };
            ui.separator();
            ui.label(RichText::new(format!("Locate {shown}")).strong());
            ui.label(
                "Type what the game shows right now for one or more entries (two or three works best; \
                 larger numbers narrow it down faster), then press Find.",
            );
            let busy = w.job.is_some();
            egui::ScrollArea::vertical().max_height(260.0).auto_shrink([false, true]).show(ui, |ui| {
                egui::Grid::new("bases_clues").num_columns(4).striped(true).spacing([12.0, 3.0]).show(ui, |ui| {
                    ui.label(RichText::new("Entry").strong());
                    ui.label(RichText::new("Type").strong());
                    ui.label(RichText::new("Now").strong());
                    ui.label(RichText::new("Value in game").strong());
                    ui.end_row();
                    for &i in idx {
                        let e = &entries[i];
                        if !e.vtype.is_numeric() {
                            continue;
                        }
                        ui.label(e.description.trim_matches('"'));
                        ui.label(e.vtype.label());
                        let now = match (&e.resolved, &e.current) {
                            (Ok(_), Some(b)) => format_value(e.vtype, b, e.hex),
                            _ => "?".into(),
                        };
                        ui.label(RichText::new(now).monospace());
                        let text = w.inputs.entry(i).or_default();
                        ui.add_enabled(!busy, egui::TextEdit::singleline(text).desired_width(110.0));
                        ui.end_row();
                    }
                });
            });
            ui.horizontal(|ui| {
                if let Some((p, _, _)) = &w.job {
                    ui.spinner();
                    ui.add(egui::ProgressBar::new(p.fraction()).desired_width(240.0).show_percentage());
                    if ui.button("Stop").clicked() {
                        p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                } else {
                    start = ui.add_enabled(att.is_some(), egui::Button::new("Find")).clicked();
                    if att.is_none() {
                        ui.label(RichText::new("Open the game's process first").color(theme::get().hint));
                    }
                }
            });
            if !w.msg.is_empty() {
                ui.label(&w.msg);
            }
            if w.results.len() > 1 {
                egui::ScrollArea::vertical().id_salt("bases_res").max_height(120.0).show(ui, |ui| {
                    for &r in &w.results {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("{r:X}")).monospace());
                            if ui.small_button("Use").clicked() {
                                set = Some((key.clone(), Some(r)));
                            }
                        });
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.label("Or set the address yourself:");
                ui.add(egui::TextEdit::singleline(&mut w.manual).font(egui::TextStyle::Monospace).desired_width(160.0));
                if ui.button("Set").clicked() {
                    match u64::from_str_radix(w.manual.trim().trim_start_matches("0x"), 16) {
                        Ok(v) => set = Some((key.clone(), Some(v))),
                        Err(_) => w.msg = "Type the address in hex".into(),
                    }
                }
                if att.is_some_and(|a| a.bases.contains_key(key)) && ui.button("Forget").clicked() {
                    set = Some((key.clone(), None));
                }
            });
        });
        if !open {
            w.open = false;
        }
        if let (Some((key, v)), Some(a)) = (set, self.attached.as_mut()) {
            match v {
                Some(v) => a.bases.insert(key, v),
                None => a.bases.remove(&key),
            };
        }
        if start {
            self.start_locate(&bases);
        }
    }

    fn start_locate(&mut self, bases: &[(String, String, Vec<usize>)]) {
        let Some(a) = &self.attached else { return };
        let w = &mut self.bases_win;
        let Some((_, _, idx)) = w.sel.as_ref().and_then(|s| bases.iter().find(|b| &b.0 == s)) else { return };
        let mut clues: Vec<Clue> = idx
            .iter()
            .filter_map(|&i| {
                let text = w.inputs.get(&i)?.trim();
                let e = &self.entries[i];
                if text.is_empty() {
                    return None;
                }
                Some(Clue { path: locate::parse_base_path(&e.address)?, vt: e.vtype, text: text.to_string() })
            })
            .collect();
        if clues.is_empty() {
            w.msg = "Type at least one value first.".into();
            return;
        }
        // Scan for the most distinctive value: wide types first, then the largest number.
        let rank = |c: &Clue| {
            let wide = matches!(c.vt, ValueType::I32 | ValueType::I64 | ValueType::F32 | ValueType::F64);
            let mag = c.text.trim().parse::<f64>().map(f64::abs).unwrap_or(0.0);
            (!wide, -(mag as i64))
        };
        clues.sort_by_key(rank);
        if rank(&clues[0]).0 {
            w.msg = "Include at least one 4- or 8-byte value (like health or currency); single bytes are too common to search for.".into();
            return;
        }
        let progress = Arc::new(Progress::default());
        let (tx, rx) = mpsc::channel();
        let (h, regions, ps, p) = (a.handle.clone(), a.regions.clone(), a.pointer_size, progress.clone());
        std::thread::spawn(move || {
            let _ = tx.send(locate::locate(&h, &regions, ps, &clues, &p));
        });
        w.results.clear();
        w.msg.clear();
        w.job = Some((progress, rx, Instant::now()));
    }

    fn ui_pointer_scan(&mut self, ctx: &egui::Context) {
        if !self.ptr.open {
            return;
        }
        // Collect a finished job.
        if let Some((_, rx, started)) = &self.ptr.job {
            if let Ok(res) = rx.try_recv() {
                let secs = started.elapsed().as_secs_f32();
                match res {
                    Ok(r) => {
                        self.ptr.msg = format!(
                            "{} pointer paths found in {secs:.1}s (pointer map: {} entries){}",
                            thousands(r.paths.len() as u64),
                            thousands(r.map_size as u64),
                            if r.truncated { " — stopped early at the limit; lower the level or max offset" } else { "" }
                        );
                        self.ptr.results = r.paths;
                        self.ptr.sel = None;
                    }
                    Err(e) => self.ptr.msg = e,
                }
                self.ptr.job = None;
            }
        }

        let mut open = true;
        let mut start = false;
        let mut rescan = false;
        let mut add: Vec<usize> = Vec::new();
        let att = self.attached.as_ref();
        let ps = &mut self.ptr;
        egui::Window::new("Pointer Scanner").open(&mut open).default_size([820.0, 520.0]).show(ctx, |ui| {
            let busy = ps.job.is_some();
            ui.add_enabled_ui(!busy, |ui| {
                egui::Grid::new("ptr_params").num_columns(4).spacing([10.0, 6.0]).show(ui, |ui| {
                    ui.label("Address to find");
                    ui.add(egui::TextEdit::singleline(&mut ps.target_text).font(egui::TextStyle::Monospace).desired_width(220.0));
                    ui.label("Max level");
                    ui.add(egui::DragValue::new(&mut ps.depth).range(1..=7));
                    ui.end_row();
                    ui.label("Max offset (hex)");
                    ui.add(egui::TextEdit::singleline(&mut ps.max_off_text).font(egui::TextStyle::Monospace).desired_width(80.0));
                    ui.label("Max results");
                    ui.add(egui::DragValue::new(&mut ps.max_results).range(100..=5_000_000).speed(1000));
                    ui.end_row();
                    ui.label("Value type");
                    egui::ComboBox::from_id_salt("ptr_vt").selected_text(ps.vt.label()).show_ui(ui, |ui| {
                        for t in ValueType::ALL {
                            ui.selectable_value(&mut ps.vt, t, t.label());
                        }
                    });
                    ui.checkbox(&mut ps.game_only, "Only the game's own modules as base")
                        .on_hover_text("Ignore Wine/Proton DLLs and Linux system libraries as static bases");
                    ui.end_row();
                });
            });
            ui.horizontal(|ui| {
                if busy {
                    if let Some((p, _, _)) = &ps.job {
                        ui.spinner();
                        ui.add(egui::ProgressBar::new(p.fraction()).desired_width(260.0).show_percentage());
                        if ui.button("Stop").clicked() {
                            p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    ui.ctx().request_repaint_after(Duration::from_millis(100));
                } else {
                    start = ui.add_enabled(att.is_some(), egui::Button::new("Start pointer scan")).clicked();
                }
            });
            if !ps.msg.is_empty() {
                ui.label(RichText::new(&ps.msg).small());
            }
            ui.separator();

            ui.horizontal(|ui| {
                ui.label("Rescan — keep paths that now point to:");
                ui.add(egui::TextEdit::singleline(&mut ps.rescan_text).font(egui::TextStyle::Monospace).desired_width(160.0));
                rescan = ui.add_enabled(!busy && !ps.results.is_empty() && att.is_some(), egui::Button::new("Rescan")).clicked();
                ui.label(RichText::new(format!("{} paths", thousands(ps.results.len() as u64))).weak());
            });

            let max_off = ps.results.iter().map(|p| p.offsets.len()).max().unwrap_or(1);
            let mut cols = vec![col("Base address", 260.0)];
            const OFF_TITLES: [&str; 7] = ["Offset 0", "Offset 1", "Offset 2", "Offset 3", "Offset 4", "Offset 5", "Offset 6"];
            for t in OFF_TITLES.iter().take(max_off) {
                cols.push(col(t, 72.0));
            }
            cols.push(col("Points to", 150.0));
            cols.push(col("Value", 120.0));
            table_header(ui, &cols);
            let dark = ui.visuals().dark_mode;
            let results = &ps.results;
            let mut sel = ps.sel;
            let vt = ps.vt;
            let len = ps.len;
            rows_area(ui, "ptr_results", results.len(), |ui, range| {
                for i in range {
                    let p = &results[i];
                    let resolved = att.map(|a| a.resolver().resolve(&p.expr()));
                    let mut cells: Vec<(String, Option<Color32>)> = Vec::new();
                    let base = if p.module.contains(['-', '+', ' ']) { format!("\"{}\"+{:X}", p.module, p.base_off) } else { format!("{}+{:X}", p.module, p.base_off) };
                    cells.push((base, Some(static_color(dark))));
                    for k in 0..max_off {
                        cells.push((p.offsets.get(k).map(|o| format!("{o:X}")).unwrap_or_default(), None));
                    }
                    let (to, val) = match (resolved, att) {
                        (Some(Ok(a)), Some(at)) => {
                            let v = at.handle.read_vec(a, vt.size(len)).map(|b| format_value(vt, &b, false)).unwrap_or_else(|| "??".into());
                            (format!("{a:X}"), v)
                        }
                        _ => ("??".into(), "??".into()),
                    };
                    cells.push((to, None));
                    cells.push((val, None));
                    let (resp, _) = table_row(ui, &cols, &cells, sel == Some(i), i % 2 == 1);
                    let resp = resp.on_hover_text(p.expr());
                    if resp.clicked() {
                        sel = Some(i);
                    }
                    if resp.double_clicked() {
                        add.push(i);
                    }
                    resp.context_menu(|ui| {
                        sel = Some(i);
                        if ui.button("Add to address list").clicked() {
                            add.push(i);
                            ui.close();
                        }
                        if ui.button("Copy expression").clicked() {
                            ui.ctx().copy_text(p.expr());
                            ui.close();
                        }
                    });
                }
            });
            ps.sel = sel;
        });
        if !open {
            self.ptr.open = false;
        }

        if start {
            let Some(a) = &self.attached else { return };
            let target = match a.resolver().resolve(&self.ptr.target_text) {
                Ok(t) => t,
                Err(e) => {
                    self.ptr.msg = format!("Address: {e}");
                    return;
                }
            };
            let Some(max_offset) = parse_hex_addr(&self.ptr.max_off_text) else {
                self.ptr.msg = "Max offset must be a hex number".into();
                return;
            };
            let params = PointerParams {
                target,
                max_depth: self.ptr.depth,
                max_offset,
                ptr_size: a.pointer_size,
                game_modules_only: self.ptr.game_only,
                max_results: self.ptr.max_results,
            };
            let handle = a.handle.clone();
            let regions = memory::read_maps(a.info.pid).unwrap_or_else(|_| a.regions.clone());
            let modules = memory::modules_from_regions(&regions);
            let progress = Arc::new(Progress::default());
            let p = progress.clone();
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(pointer::scan(&handle, &regions, &modules, &params, &p));
            });
            self.ptr.rescan_text = format!("{target:X}");
            self.ptr.msg = format!("Scanning for pointers to {target:X}…");
            self.ptr.job = Some((progress, rx, Instant::now()));
        }

        if rescan {
            if let Some(a) = &self.attached {
                match a.resolver().resolve(&self.ptr.rescan_text) {
                    Ok(t) => {
                        let before = self.ptr.results.len();
                        self.ptr.results = pointer::rescan(&self.ptr.results, &a.resolver(), t);
                        self.ptr.sel = None;
                        self.ptr.msg = format!("Rescan: kept {} of {} paths pointing to {t:X}", self.ptr.results.len(), before);
                    }
                    Err(e) => self.ptr.msg = format!("Rescan address: {e}"),
                }
            }
        }

        for i in add {
            if let Some(p) = self.ptr.results.get(i) {
                let len = if self.ptr.vt.fixed_size().is_none() { self.ptr.len } else { 0 };
                self.entries.push(CheatEntry::new("Pointer".into(), p.expr(), self.ptr.vt, len));
                self.entry_sel = Some(self.entries.len() - 1);
                self.entry_multi.clear();
            }
        }
    }
}

impl eframe::App for App {
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Never leave hardware watchpoints armed in the game.
        self.watcher = None;
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_job();
        self.refresh_attached();
        self.update_entries();
        self.handle_hotkeys();

        theme::resize_edges(ctx);
        let mut title = match &self.attached {
            Some(a) if a.alive => format!("RCheat — {}", a.info.title()),
            _ => "RCheat".to_string(),
        };
        if self.ptrace_cap {
            // setcap is a standing risk: keep it visible so it isn't forgotten.
            title.push_str("   ⚠ setcap ptrace is on (remove: sudo setcap -r rcheat)");
        }
        egui::TopBottomPanel::top("title_bar")
            .frame(egui::Frame::new().fill(theme::get().title_bar))
            .show_separator_line(false)
            .show(ctx, |ui| theme::title_bar(ui, theme::get(), &title, true));
        self.ui_menu(ctx);

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&self.status).small());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(Err(e)) = &*self.hotkeys.available.lock().unwrap() {
                        ui.label(RichText::new("⌨ hotkeys off").small().weak()).on_hover_text(e);
                    }
                    if self.entries.iter().any(|e| e.active) {
                        ui.label(RichText::new(format!("❄ {} frozen", self.entries.iter().filter(|e| e.active).count())).small().color(theme::get().red));
                    }
                });
            });
        });

        egui::TopBottomPanel::bottom("addrlist")
            .resizable(true)
            .default_height(250.0)
            .min_height(120.0)
            .show(ctx, |ui| self.ui_address_list(ui));

        egui::SidePanel::right("scan")
            .resizable(true)
            .default_width(340.0)
            .min_width(300.0)
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| self.ui_scan_panel(ui));
            });

        egui::CentralPanel::default().show(ctx, |ui| self.ui_results(ui));

        self.ui_process_dialog(ctx);
        self.ui_memview(ctx);
        self.ui_pointer_scan(ctx);
        self.ui_bases(ctx);
        self.ui_watch(ctx);
        self.ui_dialogs(ctx);
        self.apply_actions();

        ctx.request_repaint_after(Duration::from_millis(if self.scanning() { 50 } else { 250 }));
    }
}
