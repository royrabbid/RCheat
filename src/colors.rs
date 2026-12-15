//! Sepia colour maths, ported from excel_sorter (Qt-exact HSL/HSV conversions).


#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Rgba {
        Rgba { r, g, b, a }
    }

    pub fn to_egui(self) -> eframe::egui::Color32 {
        eframe::egui::Color32::from_rgba_unmultiplied(self.r, self.g, self.b, self.a)
    }

    /// QColor.lightnessF().
    pub fn lightness_f(&self) -> f64 {
        to_hsl16(*self).2 as f64 / 65535.0
    }

    /// QColor.darker(factor) for factor in percent (e.g. 125).
    pub fn darker(&self, factor: u32) -> Rgba {
        // Qt: convert to HSV, divide value by factor/100, convert back.
        let (h, s, v) = rgb_to_hsv(*self);
        let v = (v as u32 * 100 / factor) as u16;
        let mut c = hsv_to_rgb(h, s, v);
        c.a = self.a;
        c
    }
}

/// Python's round(): halves go to the even neighbour.
pub fn py_round(x: f64) -> f64 {
    let r = x.round();
    if (x - x.trunc()).abs() == 0.5 { 2.0 * (x / 2.0).round() } else { r }
}

/// Qt's qRound for non-negative and negative doubles.
fn q_round(x: f64) -> i64 {
    if x >= 0.0 { (x + 0.5) as i64 } else { (x - 0.5) as i64 }
}

/// Qt's qt_div_257: 16-bit channel -> 8-bit, rounded (not a plain >> 8).
fn div_257(x: u16) -> u8 {
    let x = x as u32;
    ((x - (x >> 8) + 0x80) >> 8) as u8
}

fn clamp_u8(x: f64) -> u8 {
    x.clamp(0.0, 255.0) as u8
}

/// QColor from "RRGGBB", "RGB" or "RRGGBBAA" (alpha last, as VS Code writes it); '#' optional.
/// ≙ comments._parse_color. Returns None when invalid.
fn to_hsl16(c: Rgba) -> (i32, u16, u16) {
    let r = (c.r as u32 * 0x101) as f64 / 65535.0;
    let g = (c.g as u32 * 0x101) as f64 / 65535.0;
    let b = (c.b as u32 * 0x101) as f64 / 65535.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let sum = max + min;
    let l = 0.5 * sum;
    let lightness = q_round(l * 65535.0) as u16;
    if delta.abs() < f64::EPSILON {
        return (-1, 0, lightness);
    }
    let s = if l < 0.5 { delta / sum } else { delta / (2.0 - sum) };
    let mut h = if (max - r).abs() < f64::EPSILON {
        (g - b) / delta
    } else if (max - g).abs() < f64::EPSILON {
        2.0 + (b - r) / delta
    } else {
        4.0 + (r - g) / delta
    };
    h *= 60.0;
    if h < 0.0 {
        h += 360.0;
    }
    (q_round(h * 100.0) as i32, q_round(s * 65535.0) as u16, lightness)
}

/// QColor.getHslF(): (hue 0..1 or -1, saturation, lightness, alpha).
pub fn get_hsl_f(c: Rgba) -> (f64, f64, f64, f64) {
    let (h, s, l) = to_hsl16(c);
    let hue = if h < 0 { -1.0 } else { h as f64 / 36000.0 };
    (hue, s as f64 / 65535.0, l as f64 / 65535.0, (c.a as u32 * 0x101) as f64 / 65535.0)
}

/// QColor.fromHslF(h, s, l, a), read back as 8-bit RGBA.
pub fn from_hsl_f(h: f64, s: f64, l: f64, a: f64) -> Rgba {
    let hue16: i64 = if h == -1.0 { -1 } else { q_round(h * 36000.0) };
    let sat16 = q_round(s * 65535.0) as u16;
    let light16 = q_round(l * 65535.0) as u16;
    let alpha16 = q_round(a * 65535.0) as u16;
    let (r, g, b) = if sat16 == 0 || hue16 < 0 {
        (light16, light16, light16)
    } else if light16 == 0 {
        (0, 0, 0)
    } else {
        let h = if hue16 == 36000 { 0.0 } else { hue16 as f64 / 36000.0 };
        let s = sat16 as f64 / 65535.0;
        let l = light16 as f64 / 65535.0;
        let temp2 = if l < 0.5 { l * (1.0 + s) } else { l + s - l * s };
        let temp1 = 2.0 * l - temp2;
        let channel = |mut t: f64| -> u16 {
            if t < 0.0 {
                t += 1.0;
            } else if t > 1.0 {
                t -= 1.0;
            }
            let v = if 6.0 * t < 1.0 {
                temp1 + (temp2 - temp1) * t * 6.0
            } else if 2.0 * t < 1.0 {
                temp2
            } else if 3.0 * t < 2.0 {
                temp1 + (temp2 - temp1) * (2.0 / 3.0 - t) * 6.0
            } else {
                temp1
            };
            q_round(v * 65535.0) as u16
        };
        // Qt turns a channel of exactly 1 into 0
        let fix = |v: u16| if v == 1 { 0 } else { v };
        (fix(channel(h + 1.0 / 3.0)), fix(channel(h)), fix(channel(h - 1.0 / 3.0)))
    };
    Rgba::new(div_257(r), div_257(g), div_257(b), div_257(alpha16))
}

fn rgb_to_hsv(c: Rgba) -> (i32, u16, u16) {
    let r = (c.r as u32 * 0x101) as f64 / 65535.0;
    let g = (c.g as u32 * 0x101) as f64 / 65535.0;
    let b = (c.b as u32 * 0x101) as f64 / 65535.0;
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let value = q_round(max * 65535.0) as u16;
    if delta.abs() < f64::EPSILON {
        return (-1, 0, value);
    }
    let sat = q_round(delta / max * 65535.0) as u16;
    let mut h = if (r - max).abs() < f64::EPSILON {
        (g - b) / delta
    } else if (g - max).abs() < f64::EPSILON {
        2.0 + (b - r) / delta
    } else {
        4.0 + (r - g) / delta
    };
    h *= 60.0;
    if h < 0.0 {
        h += 360.0;
    }
    (q_round(h * 100.0) as i32, sat, value)
}

fn hsv_to_rgb(hue: i32, sat: u16, value: u16) -> Rgba {
    if sat == 0 || hue < 0 {
        let v = div_257(value);
        return Rgba::new(v, v, v, 255);
    }
    let h = if hue == 36000 { 0.0 } else { hue as f64 / 6000.0 };
    let s = sat as f64 / 65535.0;
    let v = value as f64 / 65535.0;
    let i = h.floor() as i32;
    let f = h - i as f64;
    let p = v * (1.0 - s);
    let (r, g, b) = if i & 1 != 0 {
        let q = v * (1.0 - s * f);
        match i {
            1 => (q, v, p),
            3 => (p, q, v),
            _ => (v, p, q),
        }
    } else {
        let t = v * (1.0 - s * (1.0 - f));
        match i {
            0 => (v, t, p),
            2 => (p, v, t),
            _ => (t, p, v),
        }
    };
    let ch = |x: f64| div_257(q_round(x * 65535.0) as u16);
    Rgba::new(ch(r), ch(g), ch(b), 255)
}

/// ≙ theme.sepia: `color` moved towards `tone`'s hue/saturation at its own lightness.
pub fn sepia(color: Rgba, tone: Rgba, strength: f64) -> Rgba {
    if strength <= 0.0 {
        return color;
    }
    let (th, ts, _, _) = get_hsl_f(tone);
    let toned = from_hsl_f(th, ts, color.lightness_f(), 1.0);
    let m = |a: u8, s: u8| clamp_u8(py_round(a as f64 + (s as f64 - a as f64) * strength));
    Rgba::new(m(color.r, toned.r), m(color.g, toned.g), m(color.b, toned.b), color.a)
}
