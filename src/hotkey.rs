//! Global hotkeys that work while the game has focus.
//!
//! Polls the X server's keyboard state (XQueryKeymap) on a background thread,
//! so no root, no /dev/input access and no key grabbing is needed. Works in X11
//! sessions and for X11/XWayland games (all Proton games).

use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use x11_dl::xlib;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub enum HotkeyAction {
    #[default]
    ToggleFreeze,
    SetValue,
    Increase,
    Decrease,
    Activate,
    Deactivate,
}

impl HotkeyAction {
    pub const ALL: [HotkeyAction; 6] =
        [Self::ToggleFreeze, Self::Activate, Self::Deactivate, Self::SetValue, Self::Increase, Self::Decrease];
    pub fn label(self) -> &'static str {
        match self {
            Self::ToggleFreeze => "Toggle freeze",
            Self::SetValue => "Set value to",
            Self::Increase => "Increase value by",
            Self::Decrease => "Decrease value by",
            Self::Activate => "Activate / freeze",
            Self::Deactivate => "Deactivate / unfreeze",
        }
    }
    pub fn needs_value(self) -> bool {
        matches!(self, Self::SetValue | Self::Increase | Self::Decrease)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, Default)]
pub struct HotkeyBinding {
    /// e.g. "Ctrl+F1", "Shift+Num5", "Alt+K".
    pub keys: String,
    pub action: HotkeyAction,
    #[serde(default)]
    pub value: String,
    /// Act while the keys are held, undo on release (CE OnlyWhileDown).
    #[serde(default)]
    pub only_while_down: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Combo {
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    pub keysym: u64,
}

const XK_CONTROL_L: u64 = 0xFFE3;
const XK_CONTROL_R: u64 = 0xFFE4;
const XK_SHIFT_L: u64 = 0xFFE1;
const XK_SHIFT_R: u64 = 0xFFE2;
const XK_ALT_L: u64 = 0xFFE9;
const XK_ALT_R: u64 = 0xFFEA;

fn key_to_keysym(name: &str) -> Option<u64> {
    let n = name.trim();
    let u = n.to_ascii_uppercase();
    if let Some(f) = u.strip_prefix('F').and_then(|d| d.parse::<u64>().ok()) {
        if (1..=24).contains(&f) {
            return Some(0xFFBE + f - 1);
        }
    }
    if let Some(d) = u.strip_prefix("NUM").or_else(|| u.strip_prefix("KP")).and_then(|d| d.parse::<u64>().ok()) {
        if d <= 9 {
            return Some(0xFFB0 + d);
        }
    }
    if u.len() == 1 {
        let c = u.as_bytes()[0];
        if c.is_ascii_uppercase() {
            return Some((c + 32) as u64); // keysyms for letters are lowercase ASCII
        }
        if c.is_ascii_digit() {
            return Some(c as u64);
        }
    }
    Some(match u.as_str() {
        "INSERT" | "INS" => 0xFF63,
        "DELETE" | "DEL" => 0xFFFF,
        "HOME" => 0xFF50,
        "END" => 0xFF57,
        "PAGEUP" | "PGUP" => 0xFF55,
        "PAGEDOWN" | "PGDN" => 0xFF56,
        "UP" => 0xFF52,
        "DOWN" => 0xFF54,
        "LEFT" => 0xFF51,
        "RIGHT" => 0xFF53,
        "SPACE" => 0x20,
        "NUM+" | "KPADD" => 0xFFAB,
        "NUM-" | "KPSUBTRACT" => 0xFFAD,
        "NUM*" | "KPMULTIPLY" => 0xFFAA,
        "NUM/" | "KPDIVIDE" => 0xFFAF,
        "PAUSE" => 0xFF13,
        "SCROLLLOCK" => 0xFF14,
        _ => return None,
    })
}

/// Parses "Ctrl+Shift+F5" style text.
pub fn parse_combo(s: &str) -> Result<Combo, String> {
    let mut c = Combo { ctrl: false, shift: false, alt: false, keysym: 0 };
    let parts: Vec<&str> = s.split('+').map(str::trim).collect();
    // Allow "Num+" (keypad plus): an empty trailing part after a '+' means the key is '+'.
    let mut key: Option<String> = None;
    for (i, p) in parts.iter().enumerate() {
        match p.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => c.ctrl = true,
            "shift" => c.shift = true,
            "alt" => c.alt = true,
            "" if i + 1 == parts.len() && i > 0 => key = Some(format!("{}+", parts[i - 1])),
            _ => key = Some(p.to_string()),
        }
    }
    let key = key.ok_or("no key given")?;
    c.keysym = key_to_keysym(&key).ok_or_else(|| format!("unknown key \"{key}\""))?;
    Ok(c)
}

/// Text for a key pressed in the RCheat window (used by "press a key" capture).
pub fn combo_text(ctrl: bool, shift: bool, alt: bool, key: &str) -> String {
    let mut s = String::new();
    if ctrl {
        s += "Ctrl+";
    }
    if shift {
        s += "Shift+";
    }
    if alt {
        s += "Alt+";
    }
    s + key
}

pub struct Hotkeys {
    watched: Arc<Mutex<Vec<Combo>>>,
    /// (combo, pressed): true on press, false on release.
    pub rx: mpsc::Receiver<(Combo, bool)>,
    pub available: Arc<Mutex<Option<Result<(), String>>>>,
}

impl Hotkeys {
    pub fn start(ctx: eframe::egui::Context) -> Self {
        let watched: Arc<Mutex<Vec<Combo>>> = Arc::default();
        let available: Arc<Mutex<Option<Result<(), String>>>> = Arc::default();
        let (tx, rx) = mpsc::channel();
        let w = watched.clone();
        let av = available.clone();
        std::thread::Builder::new()
            .name("hotkeys".into())
            .spawn(move || {
                if let Err(e) = poll_loop(&w, &tx, &ctx, &av) {
                    *av.lock().unwrap() = Some(Err(e));
                }
            })
            .expect("spawn hotkey thread");
        Self { watched, rx, available }
    }

    pub fn set_watched(&self, combos: Vec<Combo>) {
        *self.watched.lock().unwrap() = combos;
    }
}

fn poll_loop(
    watched: &Mutex<Vec<Combo>>,
    tx: &mpsc::Sender<(Combo, bool)>,
    ctx: &eframe::egui::Context,
    available: &Mutex<Option<Result<(), String>>>,
) -> Result<(), String> {
    let x = xlib::Xlib::open().map_err(|e| format!("libX11 not available: {e}"))?;
    let display = unsafe { (x.XOpenDisplay)(std::ptr::null()) };
    if display.is_null() {
        return Err("can't open the X display (pure Wayland session?)".into());
    }
    *available.lock().unwrap() = Some(Ok(()));
    let code = |sym: u64| unsafe { (x.XKeysymToKeycode)(display, sym as xlib::KeySym) };
    let mut prev_down: Vec<Combo> = Vec::new();
    loop {
        std::thread::sleep(Duration::from_millis(30));
        let combos = watched.lock().unwrap().clone();
        if combos.is_empty() {
            prev_down.clear();
            continue;
        }
        prev_down.retain(|c| combos.contains(c));
        let mut keys = [0 as std::os::raw::c_char; 32];
        unsafe { (x.XQueryKeymap)(display, keys.as_mut_ptr()) };
        let down = |sym: u64| {
            let kc = code(sym) as usize;
            kc != 0 && (keys[kc / 8] as u8) & (1 << (kc % 8)) != 0
        };
        let ctrl = down(XK_CONTROL_L) || down(XK_CONTROL_R);
        let shift = down(XK_SHIFT_L) || down(XK_SHIFT_R);
        let alt = down(XK_ALT_L) || down(XK_ALT_R);
        let mut now_down = Vec::new();
        for c in combos {
            if c.ctrl == ctrl && c.shift == shift && c.alt == alt && down(c.keysym) {
                now_down.push(c);
                if !prev_down.contains(&c) {
                    // Rising edge: fire once per press.
                    let _ = tx.send((c, true));
                    ctx.request_repaint();
                }
            }
        }
        for c in prev_down.iter().filter(|c| !now_down.contains(c)) {
            let _ = tx.send((*c, false));
            ctx.request_repaint();
        }
        prev_down = now_down;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combos() {
        let c = parse_combo("Ctrl+F1").unwrap();
        assert!(c.ctrl && !c.shift && c.keysym == 0xFFBE);
        assert_eq!(parse_combo("shift+num5").unwrap().keysym, 0xFFB5);
        assert_eq!(parse_combo("K").unwrap().keysym, b'k' as u64);
        assert_eq!(parse_combo("Num+").unwrap().keysym, 0xFFAB);
        assert!(parse_combo("Ctrl+").is_err() || parse_combo("Ctrl+").unwrap().keysym != 0);
        assert!(parse_combo("Bogus").is_err());
    }
}
