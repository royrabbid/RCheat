//! The address list ("cheat table"), saving/loading it, and the freeze thread.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::hotkey::HotkeyBinding;
use crate::memory::ProcessHandle;
use crate::value::ValueType;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum EntryKind {
    /// An address with a value.
    #[default]
    Value,
    /// A header that only groups the entries below it (may still have an address).
    Group,
    /// A Cheat Engine Auto Assembler script.
    Script,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct CheatEntry {
    pub description: String,
    /// Address expression: `7FF61234`, `game.exe+1234`, `[[game.exe+10]+8]+4`...
    pub address: String,
    pub vtype: ValueType,
    /// Length in bytes for String / Array of byte entries.
    #[serde(default)]
    pub length: usize,
    #[serde(default)]
    pub hex: bool,
    #[serde(default)]
    pub hotkeys: Vec<HotkeyBinding>,
    #[serde(default)]
    pub kind: EntryKind,
    /// Nesting level: entries follow their parent, one level deeper (tree in pre-order).
    #[serde(default)]
    pub depth: u8,
    #[serde(default)]
    pub collapsed: bool,
    /// Auto Assembler script text ([ENABLE] / [DISABLE] sections).
    #[serde(default)]
    pub script: String,
    /// Value -> description list shown instead of the raw value.
    #[serde(default)]
    pub dropdown: Vec<(String, String)>,
    /// Children are only shown while this entry is active (CE moHideChildren).
    #[serde(default)]
    pub hide_children: bool,
    /// Deactivating this entry deactivates its children (CE moDeactivateChildrenAsWell).
    #[serde(default)]
    pub deactivate_children: bool,
    /// Strings stored as UTF-16 (CE "Unicode").
    #[serde(default)]
    pub unicode: bool,
    /// Cheat Engine ID, kept so .CT files round-trip.
    #[serde(default)]
    pub ct_id: Option<u32>,
    /// Unknown .CT child elements, written back unchanged.
    #[serde(default)]
    pub ct_extra: Vec<String>,

    #[serde(skip)]
    pub active: bool,
    #[serde(skip)]
    pub frozen: Vec<u8>,
    #[serde(skip, default = "unresolved")]
    pub resolved: Result<u64, String>,
    #[serde(skip)]
    pub current: Option<Vec<u8>>,
}

fn unresolved() -> Result<u64, String> {
    Err(String::new())
}

impl CheatEntry {
    pub fn new(description: String, address: String, vtype: ValueType, length: usize) -> Self {
        Self {
            description,
            address,
            vtype,
            length,
            hex: false,
            hotkeys: Vec::new(),
            kind: EntryKind::Value,
            depth: 0,
            collapsed: false,
            script: String::new(),
            dropdown: Vec::new(),
            hide_children: false,
            deactivate_children: false,
            unicode: false,
            ct_id: None,
            ct_extra: Vec::new(),
            active: false,
            frozen: Vec::new(),
            resolved: unresolved(),
            current: None,
        }
    }
    pub fn size(&self) -> usize {
        self.vtype.size(self.length)
    }
    pub fn has_value(&self) -> bool {
        self.kind == EntryKind::Value || (self.kind == EntryKind::Group && !self.address.trim().is_empty())
    }
    /// Text from the dropdown list for a formatted value, if any.
    pub fn dropdown_text(&self, value: &str) -> Option<&str> {
        let norm = |s: &str| s.trim().trim_start_matches('0').to_ascii_uppercase();
        self.dropdown.iter().find(|(v, _)| norm(v) == norm(value)).map(|(_, t)| t.as_str())
    }
}

#[derive(Serialize, Deserialize)]
pub struct CheatTable {
    pub format: String,
    pub process: String,
    pub entries: Vec<CheatEntry>,
}

pub fn save(path: &str, process: &str, entries: &[CheatEntry]) -> Result<(), String> {
    let t = CheatTable { format: "rcheat-table-1".into(), process: process.into(), entries: entries.to_vec() };
    let json = serde_json::to_string_pretty(&t).map_err(|e| e.to_string())?;
    std::fs::write(path, json).map_err(|e| format!("{path}: {e}"))
}

pub fn load(path: &str) -> Result<CheatTable, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

#[derive(Default)]
struct FreezeState {
    handle: Option<Arc<ProcessHandle>>,
    items: Vec<(u64, Vec<u8>)>,
}

/// Rewrites frozen values every 25 ms on a background thread, so freezing
/// keeps working even while the window is minimised or a scan is running.
pub struct Freezer {
    state: Arc<Mutex<FreezeState>>,
}

impl Freezer {
    pub fn new() -> Self {
        let state: Arc<Mutex<FreezeState>> = Arc::default();
        let s = state.clone();
        std::thread::Builder::new()
            .name("freezer".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(25));
                let (h, items) = {
                    let g = s.lock().unwrap();
                    (g.handle.clone(), g.items.clone())
                };
                if let Some(h) = h {
                    for (addr, bytes) in items {
                        let _ = h.write(addr, &bytes);
                    }
                }
            })
            .expect("spawn freezer thread");
        Self { state }
    }

    pub fn set(&self, handle: Option<Arc<ProcessHandle>>, items: Vec<(u64, Vec<u8>)>) {
        let mut g = self.state.lock().unwrap();
        g.handle = handle;
        g.items = items;
    }
}
