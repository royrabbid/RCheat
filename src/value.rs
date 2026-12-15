//! Value types, formatting and parsing.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize, Default, Hash)]
pub enum ValueType {
    Byte,
    I16,
    #[default]
    I32,
    I64,
    F32,
    F64,
    String,
    ByteArray,
}

impl ValueType {
    pub const ALL: [ValueType; 8] = [
        ValueType::Byte,
        ValueType::I16,
        ValueType::I32,
        ValueType::I64,
        ValueType::F32,
        ValueType::F64,
        ValueType::String,
        ValueType::ByteArray,
    ];

    pub fn label(self) -> &'static str {
        match self {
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

    pub fn fixed_size(self) -> Option<usize> {
        match self {
            ValueType::Byte => Some(1),
            ValueType::I16 => Some(2),
            ValueType::I32 | ValueType::F32 => Some(4),
            ValueType::I64 | ValueType::F64 => Some(8),
            ValueType::String | ValueType::ByteArray => None,
        }
    }

    /// Size in bytes, using `len` for variable-length types.
    pub fn size(self, len: usize) -> usize {
        self.fixed_size().unwrap_or(len.max(1))
    }

    pub fn is_numeric(self) -> bool {
        self.fixed_size().is_some()
    }

    pub fn default_alignment(self) -> usize {
        match self {
            ValueType::Byte | ValueType::String | ValueType::ByteArray => 1,
            ValueType::I16 => 2,
            _ => 4,
        }
    }
}

pub fn format_value(vt: ValueType, b: &[u8], hex: bool) -> String {
    macro_rules! int {
        ($t:ty, $u:ty) => {{
            let n = std::mem::size_of::<$t>();
            if b.len() < n {
                return "??".into();
            }
            let v = <$t>::from_le_bytes(b[..n].try_into().unwrap());
            if hex {
                format!("{:X}", v as $u)
            } else {
                v.to_string()
            }
        }};
    }
    match vt {
        ValueType::Byte => match b.first() {
            Some(v) if hex => format!("{v:02X}"),
            Some(v) => v.to_string(),
            None => "??".into(),
        },
        ValueType::I16 => int!(i16, u16),
        ValueType::I32 => int!(i32, u32),
        ValueType::I64 => int!(i64, u64),
        ValueType::F32 => {
            if b.len() < 4 {
                return "??".into();
            }
            let v = f32::from_le_bytes(b[..4].try_into().unwrap());
            if hex {
                format!("{:08X}", v.to_bits())
            } else {
                format_float(v as f64, 6)
            }
        }
        ValueType::F64 => {
            if b.len() < 8 {
                return "??".into();
            }
            let v = f64::from_le_bytes(b[..8].try_into().unwrap());
            if hex {
                format!("{:016X}", v.to_bits())
            } else {
                format_float(v, 10)
            }
        }
        ValueType::String => b
            .iter()
            .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
            .collect(),
        ValueType::ByteArray => b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" "),
    }
}

fn format_float(v: f64, max_decimals: usize) -> String {
    if !v.is_finite() || v.abs() >= 1e15 || (v != 0.0 && v.abs() < 1e-6) {
        return format!("{v:e}");
    }
    let s = format!("{v:.max_decimals$}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.to_string() }
}

/// Parses an integer, accepting decimal, `0x` hex, `$` hex, or plain hex when `hex` is set.
pub fn parse_int(s: &str, hex: bool) -> Option<i128> {
    let s = s.trim().replace('_', "");
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r.trim().to_string()),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).or_else(|| s.strip_prefix('$')) {
        i128::from_str_radix(h, 16).ok()?
    } else if hex {
        i128::from_str_radix(&s, 16).ok()?
    } else {
        s.parse::<i128>().ok()?
    };
    Some(if neg { -v } else { v })
}

pub fn parse_float(s: &str) -> Option<f64> {
    s.trim().replace(',', ".").parse::<f64>().ok()
}

/// Number of decimals the user typed ("1.50" -> 2), used for rounded float matching.
pub fn typed_decimals(s: &str) -> i32 {
    let s = s.trim().replace(',', ".");
    if s.contains(['e', 'E']) {
        return 15;
    }
    match s.split_once('.') {
        Some((_, frac)) => frac.len() as i32,
        None => 0,
    }
}

/// Parses an array-of-bytes pattern. `??` / `?` / `**` are wildcards.
/// Accepts "AA BB ?? CC" or "AABB??CC".
pub fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let mut tokens: Vec<String> = Vec::new();
    for t in s.split(|c: char| c.is_whitespace() || c == ',') {
        if t.is_empty() {
            continue;
        }
        let t = t.trim_start_matches("0x");
        if t.len() > 2 {
            if t.len() % 2 != 0 {
                return Err(format!("odd number of hex digits in \"{t}\""));
            }
            for i in (0..t.len()).step_by(2) {
                tokens.push(t[i..i + 2].to_string());
            }
        } else {
            tokens.push(t.to_string());
        }
    }
    if tokens.is_empty() {
        return Err("enter some bytes".into());
    }
    tokens
        .iter()
        .map(|t| {
            if t.chars().all(|c| c == '?' || c == '*') {
                Ok(None)
            } else {
                u8::from_str_radix(t, 16).map(Some).map_err(|_| format!("\"{t}\" is not a hex byte"))
            }
        })
        .collect()
}

/// Converts user text into the bytes to write for a value type.
pub fn parse_value(vt: ValueType, s: &str, hex: bool) -> Result<Vec<u8>, String> {
    let bad = || format!("\"{}\" is not a valid {}", s.trim(), vt.label());
    macro_rules! int {
        ($t:ty, $u:ty) => {{
            let v = parse_int(s, hex).ok_or_else(bad)?;
            if v < <$t>::MIN as i128 || v > <$u>::MAX as i128 {
                return Err(format!("{} is out of range for {}", v, vt.label()));
            }
            Ok((v as $t).to_le_bytes().to_vec())
        }};
    }
    match vt {
        ValueType::Byte => int!(i8, u8),
        ValueType::I16 => int!(i16, u16),
        ValueType::I32 => int!(i32, u32),
        ValueType::I64 => int!(i64, u64),
        ValueType::F32 => {
            if hex {
                let bits = parse_int(s, true).ok_or_else(bad)? as u32;
                Ok(bits.to_le_bytes().to_vec())
            } else {
                Ok((parse_float(s).ok_or_else(bad)? as f32).to_le_bytes().to_vec())
            }
        }
        ValueType::F64 => {
            if hex {
                let bits = parse_int(s, true).ok_or_else(bad)? as u64;
                Ok(bits.to_le_bytes().to_vec())
            } else {
                Ok(parse_float(s).ok_or_else(bad)?.to_le_bytes().to_vec())
            }
        }
        ValueType::String => Ok(s.as_bytes().to_vec()),
        ValueType::ByteArray => parse_pattern(s)?
            .into_iter()
            .map(|b| b.ok_or_else(|| "wildcards can't be written".to_string()))
            .collect(),
    }
}

/// Adds (or subtracts) a user-entered amount to a numeric value.
pub fn add_delta(vt: ValueType, cur: &[u8], delta: &str, hex: bool, negate: bool) -> Result<Vec<u8>, String> {
    let bad = || format!("\"{}\" is not a valid amount", delta.trim());
    macro_rules! int {
        ($t:ty) => {{
            let n = std::mem::size_of::<$t>();
            let v = <$t>::from_le_bytes(cur.get(..n).ok_or("value not readable")?.try_into().unwrap());
            let d = parse_int(delta, hex).ok_or_else(bad)? as $t;
            let r = if negate { v.wrapping_sub(d) } else { v.wrapping_add(d) };
            Ok(r.to_le_bytes().to_vec())
        }};
    }
    match vt {
        ValueType::Byte => int!(u8),
        ValueType::I16 => int!(i16),
        ValueType::I32 => int!(i32),
        ValueType::I64 => int!(i64),
        ValueType::F32 => {
            let v = f32::from_le_bytes(cur.get(..4).ok_or("value not readable")?.try_into().unwrap());
            let d = parse_float(delta).ok_or_else(bad)? as f32;
            Ok((if negate { v - d } else { v + d }).to_le_bytes().to_vec())
        }
        ValueType::F64 => {
            let v = f64::from_le_bytes(cur.get(..8).ok_or("value not readable")?.try_into().unwrap());
            let d = parse_float(delta).ok_or_else(bad)?;
            Ok((if negate { v - d } else { v + d }).to_le_bytes().to_vec())
        }
        _ => Err(format!("can't add to a {}", vt.label())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ints() {
        assert_eq!(parse_value(ValueType::I32, "-5", false).unwrap(), (-5i32).to_le_bytes());
        assert_eq!(parse_value(ValueType::I32, "FF", true).unwrap(), 255i32.to_le_bytes());
        assert_eq!(parse_value(ValueType::Byte, "255", false).unwrap(), vec![255]);
        assert!(parse_value(ValueType::Byte, "256", false).is_err());
        assert_eq!(format_value(ValueType::I32, &100i32.to_le_bytes(), false), "100");
        assert_eq!(format_value(ValueType::I32, &255i32.to_le_bytes(), true), "FF");
    }

    #[test]
    fn deltas() {
        assert_eq!(add_delta(ValueType::I32, &5i32.to_le_bytes(), "10", false, false).unwrap(), 15i32.to_le_bytes());
        assert_eq!(add_delta(ValueType::F64, &1.5f64.to_le_bytes(), "0.5", false, true).unwrap(), 1.0f64.to_le_bytes());
    }

    #[test]
    fn floats() {
        assert_eq!(format_value(ValueType::F32, &100.5f32.to_le_bytes(), false), "100.5");
        assert_eq!(typed_decimals("1.50"), 2);
        assert_eq!(typed_decimals("3"), 0);
    }

    #[test]
    fn patterns() {
        assert_eq!(parse_pattern("AA ?? 0b").unwrap(), vec![Some(0xAA), None, Some(0x0B)]);
        assert_eq!(parse_pattern("AABB").unwrap(), vec![Some(0xAA), Some(0xBB)]);
        assert!(parse_pattern("AAB").is_err());
    }
}
