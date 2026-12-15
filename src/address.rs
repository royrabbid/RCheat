//! Address expressions, Cheat Engine style:
//!   `7FF6A1B20000`, `0x1234`, `game.exe+1A2B`, `"Game-Win64.exe"+10`,
//!   `[[game.exe+1A2B]+10]+8` (pointer chain; `[x]` reads a pointer at x).

use crate::memory::{Module, ProcessHandle};

pub struct Resolver<'a> {
    pub handle: Option<&'a ProcessHandle>,
    pub modules: &'a [Module],
    pub pointer_size: usize,
    /// Symbols registered by scripts (`registersymbol`), keys lower-case.
    pub symbols: Option<&'a std::collections::HashMap<String, u64>>,
    /// Table bases located by RCheat (lower-case names): `[name]` evaluates to the
    /// object address directly. In Cheat Engine a script stores that pointer in a
    /// variable; RCheat finds the object by reading memory instead.
    pub bases: Option<&'a std::collections::HashMap<String, u64>>,
}

impl Resolver<'_> {
    pub fn resolve(&self, expr: &str) -> Result<u64, String> {
        let chars: Vec<char> = expr.trim().chars().collect();
        if chars.is_empty() {
            return Err("empty address".into());
        }
        let mut pos = 0;
        let v = self.expr(&chars, &mut pos)?;
        skip_ws(&chars, &mut pos);
        if pos != chars.len() {
            return Err(format!("unexpected '{}' at position {}", chars[pos], pos + 1));
        }
        Ok(v)
    }

    fn expr(&self, c: &[char], pos: &mut usize) -> Result<u64, String> {
        let mut acc = self.term(c, pos)?;
        loop {
            skip_ws(c, pos);
            match c.get(*pos) {
                Some('+') => {
                    *pos += 1;
                    acc = acc.wrapping_add(self.term(c, pos)?);
                }
                Some('-') => {
                    *pos += 1;
                    acc = acc.wrapping_sub(self.term(c, pos)?);
                }
                _ => return Ok(acc),
            }
        }
    }

    fn term(&self, c: &[char], pos: &mut usize) -> Result<u64, String> {
        skip_ws(c, pos);
        match c.get(*pos) {
            None => Err("unexpected end of address".into()),
            Some('[') => {
                *pos += 1;
                if let Some(v) = self.base_ref(c, pos) {
                    return Ok(v);
                }
                let addr = self.expr(c, pos)?;
                skip_ws(c, pos);
                if c.get(*pos) != Some(&']') {
                    return Err("missing ']'".into());
                }
                *pos += 1;
                self.deref(addr)
            }
            Some('"') => {
                *pos += 1;
                let start = *pos;
                while *pos < c.len() && c[*pos] != '"' {
                    *pos += 1;
                }
                if *pos >= c.len() {
                    return Err("missing closing quote".into());
                }
                let name: String = c[start..*pos].iter().collect();
                *pos += 1;
                self.module(&name).ok_or_else(|| format!("unknown module \"{name}\""))
            }
            Some(_) => {
                // A bare token runs until an operator or bracket. Module names may
                // contain '-', so try the longest prefix that is a module first.
                let start = *pos;
                let mut end = start;
                while end < c.len() && !matches!(c[end], '+' | '[' | ']') {
                    end += 1;
                }
                let token: String = c[start..end].iter().collect::<String>();
                let token_trim = token.trim_end();
                // Longest match: whole token as module, else split on the first '-'.
                if let Some(b) = self.module(token_trim) {
                    *pos = start + token_trim.chars().count();
                    return Ok(b);
                }
                let mut tend = start;
                while tend < end && c[tend] != '-' {
                    tend += 1;
                }
                // Make sure a leading '-' (e.g. "-8") is not swallowed.
                if tend == start {
                    return Err(format!("unexpected '{}'", c[start]));
                }
                let tok: String = c[start..tend].iter().collect::<String>();
                let tok = tok.trim();
                *pos = tend;
                if let Some(v) = parse_hex(tok) {
                    return Ok(v);
                }
                self.module(tok).ok_or_else(|| format!("\"{tok}\" is not a hex number or loaded module"))
            }
        }
    }

    /// `[name]` where `name` is a located table base: returns its object address and
    /// moves past the `]`. `pos` points just after the `[`.
    fn base_ref(&self, c: &[char], pos: &mut usize) -> Option<u64> {
        let bases = self.bases?;
        let close = (*pos..c.len()).find(|&i| c[i] == ']')?;
        let name: String = c[*pos..close].iter().collect::<String>().trim().to_ascii_lowercase();
        let v = *bases.get(&name)?;
        *pos = close + 1;
        Some(v)
    }

    fn module(&self, name: &str) -> Option<u64> {
        let name = name.trim();
        if let Some(v) = self.symbols.and_then(|s| s.get(&name.to_ascii_lowercase())) {
            return Some(*v);
        }
        self.modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(name))
            .map(|m| m.base)
    }

    fn deref(&self, addr: u64) -> Result<u64, String> {
        let h = self.handle.ok_or("no process attached")?;
        let v = if self.pointer_size == 4 {
            h.read_u32(addr).map(|v| v as u64)
        } else {
            h.read_u64(addr)
        };
        v.ok_or_else(|| format!("can't read pointer at {addr:X}"))
    }
}

fn skip_ws(c: &[char], pos: &mut usize) {
    while *pos < c.len() && c[*pos].is_whitespace() {
        *pos += 1;
    }
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).or_else(|| s.strip_prefix('$')).unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// Formats an absolute address as `module+offset` when it lies in a module image.
pub fn describe(addr: u64, modules: &[Module]) -> Option<String> {
    let i = modules.partition_point(|m| m.base <= addr);
    let m = modules.get(i.checked_sub(1)?)?;
    (addr < m.end).then(|| {
        if m.name.contains(['-', '+', '[', ']']) {
            format!("\"{}\"+{:X}", m.name, addr - m.base)
        } else {
            format!("{}+{:X}", m.name, addr - m.base)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mods() -> Vec<Module> {
        vec![
            Module { name: "game.exe".into(), path: "/g/game.exe".into(), base: 0x400000, end: 0x500000 },
            Module { name: "Game-Win64.exe".into(), path: "/g/Game-Win64.exe".into(), base: 0x140000000, end: 0x150000000 },
        ]
    }

    #[test]
    fn resolves() {
        let m = mods();
        let r = Resolver { handle: None, modules: &m, pointer_size: 8, symbols: None, bases: None };
        assert_eq!(r.resolve("1000").unwrap(), 0x1000);
        assert_eq!(r.resolve("0x10 + 10").unwrap(), 0x20);
        assert_eq!(r.resolve("game.exe+10").unwrap(), 0x400010);
        assert_eq!(r.resolve("GAME.EXE + 10 - 8").unwrap(), 0x400008);
        assert_eq!(r.resolve("Game-Win64.exe+4").unwrap(), 0x140000004);
        assert_eq!(r.resolve("\"Game-Win64.exe\"+4").unwrap(), 0x140000004);
        assert!(r.resolve("[game.exe+10]").is_err());
        assert!(r.resolve("nothing+1").is_err());
        assert_eq!(describe(0x400123, &m).unwrap(), "game.exe+123");
        assert_eq!(describe(0x140000010, &m).unwrap(), "\"Game-Win64.exe\"+10");
        assert!(describe(0x10, &m).is_none());
    }
}
