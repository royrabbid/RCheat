//! Cheat Engine .CT tables (XML): import into the address list and export back.
//! Unknown elements are kept as raw XML so a table survives a load/save round trip.

use crate::hotkey::{HotkeyAction, HotkeyBinding};
use crate::table::{CheatEntry, EntryKind};
use crate::value::ValueType;

// ------------------------------------------------------------------ minimal XML DOM

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
    pub text: String,
}

impl Node {
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }
    fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.as_str())
    }
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';') else {
            out.push_str(rest);
            return out;
        };
        let ent = &rest[1..end];
        let ch = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") || ent.starts_with("#X") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        };
        match ch {
            Some(c) => out.push(c),
            None => out.push_str(&rest[..=end]),
        }
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn escape_attr(s: &str) -> String {
    escape(s).replace('"', "&quot;")
}

/// Parses an XML document (elements, attributes, text, CDATA; comments and
/// processing instructions are skipped). Returns the root element.
pub fn parse_xml(src: &str) -> Result<Node, String> {
    // XML normalises line endings to \n; the writer emits \r\n again.
    let normalized = src.replace("\r\n", "\n");
    let src = normalized.as_str();
    let b = src.as_bytes();
    let mut i = 0;
    let mut stack: Vec<Node> = vec![Node { name: "#document".into(), ..Default::default() }];
    while i < b.len() {
        if b[i] == b'<' {
            if src[i..].starts_with("<!--") {
                i = src[i..].find("-->").map(|e| i + e + 3).ok_or("unterminated comment")?;
            } else if src[i..].starts_with("<![CDATA[") {
                let e = src[i..].find("]]>").ok_or("unterminated CDATA")?;
                stack.last_mut().unwrap().text.push_str(&src[i + 9..i + e]);
                i += e + 3;
            } else if src[i..].starts_with("<?") || src[i..].starts_with("<!") {
                i = src[i..].find('>').map(|e| i + e + 1).ok_or("unterminated declaration")?;
            } else if src[i..].starts_with("</") {
                let e = src[i..].find('>').ok_or("unterminated end tag")?;
                let name = src[i + 2..i + e].trim();
                let node = stack.pop().ok_or("unbalanced XML")?;
                if node.name != name {
                    return Err(format!("expected </{}>, found </{name}>", node.name));
                }
                stack.last_mut().ok_or("unbalanced XML")?.children.push(node);
                i += e + 1;
            } else {
                // Start tag: find its end, respecting quoted attribute values.
                let mut j = i + 1;
                let mut quote: Option<u8> = None;
                while j < b.len() {
                    match (quote, b[j]) {
                        (None, b'"') | (None, b'\'') => quote = Some(b[j]),
                        (Some(q), c) if c == q => quote = None,
                        (None, b'>') => break,
                        _ => {}
                    }
                    j += 1;
                }
                if j >= b.len() {
                    return Err("unterminated start tag".into());
                }
                let self_closing = b[j - 1] == b'/';
                let inner = &src[i + 1..if self_closing { j - 1 } else { j }];
                let (name, rest) = inner.split_once(|c: char| c.is_whitespace()).unwrap_or((inner, ""));
                let mut node = Node { name: name.trim().to_string(), ..Default::default() };
                let mut r = rest.trim();
                while let Some(eq) = r.find('=') {
                    let key = r[..eq].trim().to_string();
                    let after = r[eq + 1..].trim_start();
                    let q = after.chars().next().ok_or("bad attribute")?;
                    let end = after[1..].find(q).ok_or("unterminated attribute")?;
                    node.attrs.push((key, unescape(&after[1..1 + end])));
                    r = after[end + 2..].trim_start();
                }
                if self_closing {
                    stack.last_mut().unwrap().children.push(node);
                } else {
                    stack.push(node);
                }
                i = j + 1;
            }
        } else {
            let e = src[i..].find('<').map(|e| i + e).unwrap_or(b.len());
            stack.last_mut().unwrap().text.push_str(&unescape(&src[i..e]));
            i = e;
        }
    }
    let doc = stack.pop().ok_or("empty document")?;
    if !stack.is_empty() {
        return Err(format!("unclosed element <{}>", doc.name));
    }
    doc.children.into_iter().next().ok_or_else(|| "no root element".to_string())
}

/// Serialises a node back to XML (used for unknown elements).
pub fn to_xml(n: &Node, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    out.push_str(&pad);
    out.push('<');
    out.push_str(&n.name);
    for (k, v) in &n.attrs {
        out.push_str(&format!(" {k}=\"{}\"", escape_attr(v)));
    }
    if n.children.is_empty() && n.text.is_empty() {
        out.push_str("/>\r\n");
        return;
    }
    out.push('>');
    if n.children.is_empty() {
        out.push_str(&escape(&n.text).replace('\n', "\r\n"));
    } else {
        out.push_str("\r\n");
        for c in &n.children {
            to_xml(c, indent + 1, out);
        }
        out.push_str(&pad);
    }
    out.push_str(&format!("</{}>\r\n", n.name));
}

// ------------------------------------------------------------------ table model

/// A loaded .CT table: entries plus top-level parts RCheat doesn't use
/// (structures, comments, table Lua script...), kept for saving.
pub struct CtTable {
    pub entries: Vec<CheatEntry>,
    pub extra: Vec<String>,
    pub version: String,
    /// The table's main Lua script, if any (not run automatically).
    pub lua_script: Option<String>,
}

fn vtype_from_ce(s: &str) -> Option<ValueType> {
    Some(match s {
        "Byte" => ValueType::Byte,
        "2 Bytes" => ValueType::I16,
        "4 Bytes" => ValueType::I32,
        "8 Bytes" => ValueType::I64,
        "Float" => ValueType::F32,
        "Double" => ValueType::F64,
        "String" => ValueType::String,
        "Array of byte" => ValueType::ByteArray,
        _ => return None,
    })
}

fn vtype_to_ce(v: ValueType) -> &'static str {
    match v {
        ValueType::Byte => "Byte",
        ValueType::I16 => "2 Bytes",
        ValueType::I32 => "4 Bytes",
        ValueType::I64 => "8 Bytes",
        ValueType::F32 => "Float",
        ValueType::F64 => "Double",
        ValueType::String => "String",
        ValueType::ByteArray => "Array of byte",
    }
}

/// Windows virtual-key code -> RCheat key name.
fn vk_name(vk: u32) -> Option<String> {
    Some(match vk {
        0x30..=0x39 | 0x41..=0x5A => char::from_u32(vk)?.to_string(),
        0x60..=0x69 => format!("Num{}", vk - 0x60),
        0x70..=0x87 => format!("F{}", vk - 0x6F),
        0x6A => "Num*".into(),
        0x6B => "Num+".into(),
        0x6D => "Num-".into(),
        0x6F => "Num/".into(),
        0x20 => "Space".into(),
        0x21 => "PageUp".into(),
        0x22 => "PageDown".into(),
        0x23 => "End".into(),
        0x24 => "Home".into(),
        0x25 => "Left".into(),
        0x26 => "Up".into(),
        0x27 => "Right".into(),
        0x28 => "Down".into(),
        0x2D => "Insert".into(),
        0x2E => "Delete".into(),
        0x13 => "Pause".into(),
        0x91 => "ScrollLock".into(),
        _ => return None,
    })
}

fn name_vk(name: &str) -> Option<u32> {
    let u = name.trim().to_ascii_uppercase();
    (0..=0xFFu32).find(|&vk| vk_name(vk).is_some_and(|n| n.to_ascii_uppercase() == u))
}

fn hotkey_from_ce(h: &Node) -> Option<HotkeyBinding> {
    let action = match h.child_text("Action")?.trim() {
        "Toggle Activation" | "Toggle Activation, allow increase" | "Toggle Activation, allow decrease" => HotkeyAction::ToggleFreeze,
        "Activate" | "Activate, allow increase" | "Activate, allow decrease" => HotkeyAction::Activate,
        "Deactivate" => HotkeyAction::Deactivate,
        "Set Value" => HotkeyAction::SetValue,
        "Increase Value" => HotkeyAction::Increase,
        "Decrease Value" => HotkeyAction::Decrease,
        _ => return None,
    };
    let mut ctrl = false;
    let mut shift = false;
    let mut alt = false;
    let mut key = None;
    for k in h.child("Keys")?.children.iter().filter_map(|k| k.text.trim().parse::<u32>().ok()) {
        match k {
            0x10 | 0xA0 | 0xA1 => shift = true,
            0x11 | 0xA2 | 0xA3 => ctrl = true,
            0x12 | 0xA4 | 0xA5 => alt = true,
            vk => key = vk_name(vk),
        }
    }
    Some(HotkeyBinding {
        keys: crate::hotkey::combo_text(ctrl, shift, alt, &key?),
        action,
        value: h.child_text("Value").unwrap_or("").trim().to_string(),
        only_while_down: h.attr("OnlyWhileDown") == Some("1"),
    })
}

fn parse_dropdown(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            let (v, t) = l.split_once(':')?;
            Some((v.trim().to_string(), t.trim().to_string()))
        })
        .collect()
}

const KNOWN: &[&str] = &[
    "ID", "Description", "VariableType", "Address", "Offsets", "AssemblerScript", "CheatEntries", "ShowAsHex",
    "GroupHeader", "Options", "Hotkeys", "DropDownList", "DropDownListLink", "Length", "Unicode", "ByteLength",
];

fn import_entries(list: &Node, depth: u8, out: &mut Vec<CheatEntry>, links: &mut Vec<(usize, String)>) {
    for n in list.children.iter().filter(|c| c.name == "CheatEntry") {
        let desc = n.child_text("Description").unwrap_or("").trim();
        let desc = desc.strip_prefix('"').and_then(|d| d.strip_suffix('"')).unwrap_or(desc).to_string();
        let vt_text = n.child_text("VariableType").unwrap_or("").trim().to_string();
        let mut address = n.child_text("Address").unwrap_or("").trim().to_string();
        // CE lists offsets last-applied first.
        if let Some(offs) = n.child("Offsets") {
            for o in offs.children.iter().rev() {
                address = format!("[{address}]+{}", o.text.trim());
            }
        }
        let script = n.child_text("AssemblerScript").map(|s| s.replace("\r\n", "\n"));
        let is_group = n.child_text("GroupHeader").map(str::trim) == Some("1");
        let vt = vtype_from_ce(&vt_text);
        let kind = if script.is_some() || vt_text == "Auto Assembler Script" {
            EntryKind::Script
        } else if is_group || vt.is_none() && address.is_empty() {
            EntryKind::Group
        } else {
            EntryKind::Value
        };
        let mut e = CheatEntry::new(desc, address, vt.unwrap_or(ValueType::I32), 0);
        e.kind = kind;
        e.depth = depth;
        e.script = script.unwrap_or_default();
        e.ct_id = n.child_text("ID").and_then(|s| s.trim().parse().ok());
        e.hex = n.child_text("ShowAsHex").map(str::trim) == Some("1");
        e.unicode = n.child_text("Unicode").map(str::trim) == Some("1");
        e.length = match e.vtype {
            ValueType::String => n.child_text("Length").and_then(|s| s.trim().parse().ok()).unwrap_or(10),
            ValueType::ByteArray => n.child_text("ByteLength").and_then(|s| s.trim().parse().ok()).unwrap_or(4),
            _ => 0,
        };
        if e.unicode {
            e.length *= 2;
        }
        if let Some(o) = n.child("Options") {
            e.hide_children = o.attr("moHideChildren") == Some("1");
            e.deactivate_children = o.attr("moDeactivateChildrenAsWell") == Some("1");
        }
        if let Some(d) = n.child_text("DropDownList") {
            e.dropdown = parse_dropdown(d);
        }
        if let Some(l) = n.child_text("DropDownListLink") {
            links.push((out.len(), l.trim().trim_matches('"').to_string()));
        }
        if let Some(hk) = n.child("Hotkeys") {
            e.hotkeys = hk.children.iter().filter_map(hotkey_from_ce).collect();
        }
        if vt.is_none() && !vt_text.is_empty() && kind == EntryKind::Group && vt_text != "Auto Assembler Script" {
            e.description = format!("{} [unsupported type: {vt_text}]", e.description);
        }
        for c in n.children.iter().filter(|c| !KNOWN.contains(&c.name.as_str())) {
            let mut x = String::new();
            to_xml(c, 0, &mut x);
            e.ct_extra.push(x);
        }
        // Option attributes other than the two we model.
        if let Some(o) = n.child("Options") {
            let mut keep = o.clone();
            keep.attrs.retain(|(k, _)| k != "moHideChildren" && k != "moDeactivateChildrenAsWell");
            if !keep.attrs.is_empty() {
                let mut x = String::new();
                to_xml(&keep, 0, &mut x);
                e.ct_extra.push(x);
            }
        }
        out.push(e);
        if let Some(kids) = n.child("CheatEntries") {
            import_entries(kids, depth + 1, out, links);
        }
    }
}

pub fn load(path: &str) -> Result<CtTable, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim_start_matches('\u{feff}');
    let root = parse_xml(text).map_err(|e| format!("{path}: not a valid .CT file ({e})"))?;
    if root.name != "CheatTable" {
        return Err(format!("{path}: not a Cheat Engine table (root is <{}>)", root.name));
    }
    let mut entries = Vec::new();
    let mut links = Vec::new();
    if let Some(list) = root.child("CheatEntries") {
        import_entries(list, 0, &mut entries, &mut links);
    }
    // Resolve DropDownListLink (by description).
    for (i, target) in links {
        if let Some(list) = entries.iter().find(|e| e.description == target && !e.dropdown.is_empty()).map(|e| e.dropdown.clone()) {
            entries[i].dropdown = list;
        }
    }
    let mut extra = Vec::new();
    let mut lua_script = None;
    for c in root.children.iter().filter(|c| c.name != "CheatEntries") {
        if c.name == "LuaScript" {
            lua_script = Some(c.text.replace("\r\n", "\n"));
        }
        let mut x = String::new();
        to_xml(c, 1, &mut x);
        extra.push(x);
    }
    Ok(CtTable {
        entries,
        extra,
        version: root.attr("CheatEngineTableVersion").unwrap_or("46").to_string(),
        lua_script,
    })
}

// ------------------------------------------------------------------ export

fn tag(out: &mut String, pad: &str, name: &str, text: &str) {
    out.push_str(&format!("{pad}<{name}>{}</{name}>\r\n", escape(text).replace('\n', "\r\n")));
}

/// Splits `[[base]+o1]+o2` back into base + CE offsets (last-applied first).
fn split_pointer(expr: &str) -> (String, Vec<String>) {
    let mut e = expr.trim().to_string();
    let mut offs = Vec::new();
    loop {
        if !e.starts_with('[') {
            break;
        }
        // Find the bracket matching the first '['.
        let mut depth = 0;
        let mut close = None;
        for (i, ch) in e.char_indices() {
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
        let Some(c) = close else { break };
        let rest = e[c + 1..].trim();
        let Some(off) = rest.strip_prefix('+') else { break };
        let off = off.trim();
        if off.is_empty() || !off.chars().all(|ch| ch.is_ascii_hexdigit()) {
            break;
        }
        offs.push(off.to_string());
        e = e[1..c].trim().to_string();
    }
    (e, offs)
}

fn export_entries(entries: &[CheatEntry], start: usize, depth: u8, indent: usize, out: &mut String, next_id: &mut u32) -> usize {
    let pad = "  ".repeat(indent);
    let mut i = start;
    while i < entries.len() && entries[i].depth >= depth {
        let e = &entries[i];
        if e.depth > depth {
            // Orphaned deeper entry: treat as a child of the previous one.
            i = export_entries(entries, i, e.depth, indent, out, next_id);
            continue;
        }
        let p2 = format!("{pad}  ");
        out.push_str(&format!("{pad}<CheatEntry>\r\n"));
        let id = e.ct_id.unwrap_or_else(|| {
            *next_id += 1;
            *next_id
        });
        tag(out, &p2, "ID", &id.to_string());
        tag(out, &p2, "Description", &format!("\"{}\"", e.description));
        // One <Options>: CE's other flags (kept from import) plus the two RCheat models.
        let mut opts: Vec<(String, String)> = e
            .ct_extra
            .iter()
            .filter(|x| x.trim_start().starts_with("<Options"))
            .filter_map(|x| parse_xml(x).ok())
            .flat_map(|n| n.attrs)
            .collect();
        if e.hide_children {
            opts.push(("moHideChildren".into(), "1".into()));
        }
        if e.deactivate_children {
            opts.push(("moDeactivateChildrenAsWell".into(), "1".into()));
        }
        if !opts.is_empty() {
            let attrs: String = opts.iter().map(|(k, v)| format!(" {k}=\"{}\"", escape_attr(v))).collect();
            out.push_str(&format!("{p2}<Options{attrs}/>\r\n"));
        }
        if !e.dropdown.is_empty() {
            let list: String = e.dropdown.iter().map(|(v, t)| format!("{v}:{t}\n")).collect();
            out.push_str(&format!("{p2}<DropDownList DisplayValueAsItem=\"1\">{}</DropDownList>\r\n", escape(&list).replace('\n', "\r\n")));
        }
        match e.kind {
            EntryKind::Script => {
                tag(out, &p2, "VariableType", "Auto Assembler Script");
                tag(out, &p2, "AssemblerScript", &e.script);
            }
            EntryKind::Group => {
                tag(out, &p2, "GroupHeader", "1");
                if !e.address.trim().is_empty() {
                    tag(out, &p2, "Address", &e.address);
                }
            }
            EntryKind::Value => {
                if e.hex {
                    tag(out, &p2, "ShowAsHex", "1");
                }
                tag(out, &p2, "VariableType", vtype_to_ce(e.vtype));
                match e.vtype {
                    ValueType::String => {
                        tag(out, &p2, "Length", &(if e.unicode { e.length / 2 } else { e.length }).to_string());
                        tag(out, &p2, "Unicode", if e.unicode { "1" } else { "0" });
                    }
                    ValueType::ByteArray => tag(out, &p2, "ByteLength", &e.length.to_string()),
                    _ => {}
                }
                let (base, offs) = split_pointer(&e.address);
                tag(out, &p2, "Address", &base);
                if !offs.is_empty() {
                    out.push_str(&format!("{p2}<Offsets>\r\n"));
                    // Already last-applied first, which is CE's order.
                    for o in &offs {
                        tag(out, &format!("{p2}  "), "Offset", o);
                    }
                    out.push_str(&format!("{p2}</Offsets>\r\n"));
                }
            }
        }
        if !e.hotkeys.is_empty() {
            out.push_str(&format!("{p2}<Hotkeys>\r\n"));
            for (k, h) in e.hotkeys.iter().enumerate() {
                let Ok(c) = crate::hotkey::parse_combo(&h.keys) else { continue };
                let action = match h.action {
                    HotkeyAction::ToggleFreeze => "Toggle Activation",
                    HotkeyAction::Activate => "Activate",
                    HotkeyAction::Deactivate => "Deactivate",
                    HotkeyAction::SetValue => "Set Value",
                    HotkeyAction::Increase => "Increase Value",
                    HotkeyAction::Decrease => "Decrease Value",
                };
                let key = h.keys.rsplit('+').next().unwrap_or("");
                let key = if key.is_empty() { "Num+" } else { key };
                out.push_str(&format!("{p2}  <Hotkey{}>\r\n", if h.only_while_down { " OnlyWhileDown=\"1\"" } else { "" }));
                tag(out, &format!("{p2}    "), "Action", action);
                out.push_str(&format!("{p2}    <Keys>\r\n"));
                for (on, vk) in [(c.ctrl, 0x11), (c.shift, 0x10), (c.alt, 0x12)] {
                    if on {
                        tag(out, &format!("{p2}      "), "Key", &vk.to_string());
                    }
                }
                if let Some(vk) = name_vk(key) {
                    tag(out, &format!("{p2}      "), "Key", &vk.to_string());
                }
                out.push_str(&format!("{p2}    </Keys>\r\n"));
                if h.action.needs_value() {
                    tag(out, &format!("{p2}    "), "Value", &h.value);
                }
                tag(out, &format!("{p2}    "), "ID", &k.to_string());
                out.push_str(&format!("{p2}  </Hotkey>\r\n"));
            }
            out.push_str(&format!("{p2}</Hotkeys>\r\n"));
        }
        for x in e.ct_extra.iter().filter(|x| !x.trim_start().starts_with("<Options")) {
            for line in x.lines() {
                out.push_str(&format!("{p2}{line}\r\n"));
            }
        }
        i += 1;
        if i < entries.len() && entries[i].depth > depth {
            out.push_str(&format!("{p2}<CheatEntries>\r\n"));
            i = export_entries(entries, i, depth + 1, indent + 2, out, next_id);
            out.push_str(&format!("{p2}</CheatEntries>\r\n"));
        }
        out.push_str(&format!("{pad}</CheatEntry>\r\n"));
    }
    i
}

pub fn save(path: &str, entries: &[CheatEntry], extra: &[String], version: &str) -> Result<(), String> {
    let mut out = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<CheatTable CheatEngineTableVersion=\"{version}\">\r\n  <CheatEntries>\r\n");
    let mut next_id = entries.iter().filter_map(|e| e.ct_id).max().unwrap_or(0);
    export_entries(entries, 0, 0, 2, &mut out, &mut next_id);
    out.push_str("  </CheatEntries>\r\n");
    for x in extra {
        out.push_str(x);
    }
    out.push_str("</CheatTable>\r\n");
    std::fs::write(path, out).map_err(|e| format!("{path}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="46">
  <CheatEntries>
    <CheatEntry>
      <ID>1</ID>
      <Description>"Script &amp; stuff"</Description>
      <Options moHideChildren="1" moAllowManualCollapseAndExpand="1"/>
      <VariableType>Auto Assembler Script</VariableType>
      <AssemblerScript Async="1">[ENABLE]
mov eax,1 // a &lt; b
[DISABLE]
</AssemblerScript>
      <CheatEntries>
        <CheatEntry>
          <ID>2</ID>
          <Description>"Fly"</Description>
          <DropDownList ReadOnly="1">00:off
01:on
</DropDownList>
          <ShowAsHex>1</ShowAsHex>
          <VariableType>Byte</VariableType>
          <Address>[FlyUp]+248</Address>
          <Offsets>
            <Offset>6E</Offset>
            <Offset>10</Offset>
          </Offsets>
          <Hotkeys>
            <Hotkey OnlyWhileDown="1">
              <Action>Set Value</Action>
              <Keys><Key>17</Key><Key>83</Key></Keys>
              <Value>1</Value>
              <ID>0</ID>
            </Hotkey>
          </Hotkeys>
        </CheatEntry>
      </CheatEntries>
    </CheatEntry>
  </CheatEntries>
  <UserdefinedSymbols/>
</CheatTable>"#;

    #[test]
    fn import_sample() {
        let dir = std::env::temp_dir().join(format!("rcheat-ct-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.CT");
        std::fs::write(&p, SAMPLE).unwrap();
        let t = load(p.to_str().unwrap()).unwrap();
        assert_eq!(t.entries.len(), 2);
        let s = &t.entries[0];
        assert_eq!(s.kind, EntryKind::Script);
        assert_eq!(s.description, "Script & stuff");
        assert!(s.script.contains("mov eax,1 // a < b"));
        assert!(s.hide_children);
        let v = &t.entries[1];
        assert_eq!(v.depth, 1);
        assert_eq!(v.vtype, ValueType::Byte);
        assert_eq!(v.address, "[[[FlyUp]+248]+10]+6E");
        assert_eq!(v.dropdown, vec![("00".into(), "off".into()), ("01".into(), "on".into())]);
        assert_eq!(v.hotkeys[0].keys, "Ctrl+S");
        assert!(v.hotkeys[0].only_while_down);

        // Round trip.
        let p2 = dir.join("t2.CT");
        save(p2.to_str().unwrap(), &t.entries, &t.extra, &t.version).unwrap();
        let t2 = load(p2.to_str().unwrap()).unwrap();
        assert_eq!(t2.entries.len(), 2);
        assert_eq!(t2.entries[1].address, v.address);
        assert_eq!(t2.entries[0].script, s.script);
        assert_eq!(t2.entries[1].hotkeys[0].keys, "Ctrl+S");
        assert_eq!(t2.extra.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The user's real table (skipped if it isn't there).
    #[test]
    fn silksong_table_round_trip() {
        let Some(home) = std::env::var_os("HOME") else { return };
        let path = std::path::Path::new(&home).join("Downloads/Hollow Knight Silksong.CT");
        if !path.exists() {
            return;
        }
        let t = load(path.to_str().unwrap()).unwrap();
        let scripts = t.entries.iter().filter(|e| e.kind == EntryKind::Script).count();
        let pointers = t.entries.iter().filter(|e| e.address.starts_with('[')).count();
        eprintln!("entries {}, scripts {scripts}, pointer entries {pointers}, top-level extras {}", t.entries.len(), t.extra.len());
        assert_eq!(t.entries.len(), 279);
        assert_eq!(scripts, 162);
        assert!(t.extra.iter().any(|x| x.contains("<Structures")));

        let out = std::env::temp_dir().join(format!("rcheat-silk-{}.CT", std::process::id()));
        save(out.to_str().unwrap(), &t.entries, &t.extra, &t.version).unwrap();
        let t2 = load(out.to_str().unwrap()).unwrap();
        assert_eq!(t2.entries.len(), t.entries.len());
        for (a, b) in t.entries.iter().zip(&t2.entries) {
            assert_eq!(a.description, b.description);
            assert_eq!(a.address, b.address, "{}", a.description);
            assert_eq!(a.script, b.script, "{}", a.description);
            assert_eq!(a.depth, b.depth);
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.dropdown, b.dropdown);
            assert_eq!(a.hotkeys, b.hotkeys);
        }
        // Structures survive byte-for-byte in size terms.
        for (a, b) in t.extra.iter().zip(&t2.extra) {
            if a != b {
                let i = a.bytes().zip(b.bytes()).position(|(x, y)| x != y).unwrap_or(a.len().min(b.len()));
                eprintln!("extra differs at {i}: {:?} vs {:?}", &a[i.saturating_sub(60)..(i + 20).min(a.len())], &b[i.saturating_sub(60)..(i + 20).min(b.len())]);
            }
        }
        let sz = |t: &CtTable| t.extra.iter().map(|x| x.len()).sum::<usize>();
        assert_eq!(sz(&t), sz(&t2));
        let _ = std::fs::remove_file(out);
    }
}

