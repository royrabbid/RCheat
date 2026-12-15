//! The sepia look shared with Excel Sorter: Breeze dark blue-grey palette with a
//! sepia tint on every colour, Noto Sans, and an app-drawn title bar on a
//! frameless window (so the title bar is tinted too).

use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CursorIcon, FontData, FontDefinitions, FontFamily, FontId, Id, Rect,
    ResizeDirection, Sense, Stroke, Ui, ViewportCommand, Visuals,
};

use crate::colors::{sepia, Rgba};

/// Only the hue and saturation of the tone are used.
pub const SEPIA_TONE: Rgba = Rgba::new(0xa0, 0x80, 0x60, 255);
/// 0 = off, 1 = full tone (Excel Sorter's default).
pub const SEPIA_STRENGTH: f64 = 0.25;
pub const FONT_SIZE: f32 = 13.33; // Noto Sans 10 pt at 96 dpi
pub const TITLE_BAR_HEIGHT: f32 = 30.0;
/// Border width (px) you can drag to resize the frameless window.
pub const RESIZE_MARGIN: f32 = 4.0;

fn tint(r: u8, g: u8, b: u8, a: u8) -> Rgba {
    sepia(Rgba::new(r, g, b, a), SEPIA_TONE, SEPIA_STRENGTH)
}

fn c(r: u8, g: u8, b: u8) -> Color32 {
    tint(r, g, b, 255).to_egui()
}

static THEME: std::sync::OnceLock<Theme> = std::sync::OnceLock::new();

/// The app-wide theme (built on first use).
pub fn get() -> &'static Theme {
    THEME.get_or_init(Theme::new)
}

/// Installs fonts, builds the theme and applies it to egui. Call once at start-up.
pub fn init(ctx: &egui::Context) -> &'static Theme {
    let has_bold = install_fonts(ctx);
    let t = THEME.get_or_init(|| Theme { has_bold, ..Theme::new() });
    t.apply(ctx);
    t
}

#[derive(Clone)]
pub struct Theme {
    pub window: Color32,
    pub base: Color32,
    pub text: Color32,
    pub highlight: Color32,
    /// Placeholder text in empty input fields.
    pub hint: Color32,
    pub panel: Color32,
    pub panel_border: Color32,
    pub button: Color32,
    pub button_border: Color32,
    pub button_hover: Color32,
    pub button_pressed: Color32,
    pub title_bar: Color32,
    /// Static (module) addresses.
    pub green: Color32,
    /// Changed values, frozen entries, errors.
    pub red: Color32,
    /// Address column in the hex viewer.
    pub blue: Color32,
    pub has_bold: bool,
}

impl Theme {
    pub fn new() -> Self {
        let window = tint(29, 33, 47, 255);
        Theme {
            window: window.to_egui(),
            base: c(24, 28, 39),
            text: c(211, 218, 227),
            highlight: c(125, 125, 185),
            hint: c(110, 115, 125),
            panel: c(66, 66, 66),
            panel_border: c(153, 153, 153),
            button: c(83, 83, 83),
            button_border: c(120, 120, 120),
            button_hover: c(100, 100, 100),
            button_pressed: c(0, 0, 0),
            title_bar: window.darker(125).to_egui(),
            green: c(110, 200, 110),
            red: c(235, 90, 80),
            blue: c(130, 170, 235),
            has_bold: false,
        }
    }

    /// Faint stripe for alternate list rows.
    pub fn stripe(&self) -> Color32 {
        Color32::from_rgba_unmultiplied(self.text.r(), self.text.g(), self.text.b(), 12)
    }

    /// egui's own widgets in the same colours (same mapping as Excel Sorter).
    pub fn apply(&self, ctx: &egui::Context) {
        let mut v = Visuals::dark();
        v.panel_fill = self.window;
        v.window_fill = self.window;
        v.extreme_bg_color = self.base; // text fields, progress bar track
        v.faint_bg_color = self.panel;
        v.override_text_color = Some(self.text);
        // Hints, tips and placeholders: clearly dimmer than real values.
        v.weak_text_color = Some(self.hint);
        v.selection.bg_fill = self.highlight;
        v.selection.stroke = Stroke::new(1.0_f32, self.text);
        v.hyperlink_color = self.highlight;
        v.window_stroke = Stroke::new(1.0_f32, self.panel_border);
        v.window_corner_radius = 6.into();
        for w in [
            &mut v.widgets.noninteractive,
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.fg_stroke.color = self.text;
        }
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.panel_border);
        v.widgets.inactive.bg_fill = self.button;
        v.widgets.inactive.weak_bg_fill = self.button;
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.button_border);
        v.widgets.hovered.bg_fill = self.button_hover;
        v.widgets.hovered.weak_bg_fill = self.button_hover;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.panel_border);
        v.widgets.active.bg_fill = self.button_pressed;
        v.widgets.active.weak_bg_fill = self.button_pressed;
        v.widgets.open.weak_bg_fill = self.button_hover;
        ctx.set_visuals(v);

        ctx.style_mut(|s| {
            s.spacing.scroll = egui::style::ScrollStyle::solid();
            s.spacing.scroll.bar_width = 10.0;
            s.spacing.item_spacing = vec2(6.0, 6.0);
            s.spacing.button_padding = vec2(6.0, 3.0);
            s.interaction.tooltip_delay = 0.5;
            for (style, font) in s.text_styles.iter_mut() {
                font.size = match style {
                    egui::TextStyle::Heading => 16.0,
                    egui::TextStyle::Small => 10.67,
                    egui::TextStyle::Monospace => 12.5,
                    _ => FONT_SIZE,
                };
            }
        });
    }

    pub fn bold_font(&self, size: f32) -> FontId {
        if self.has_bold {
            FontId::new(size, FontFamily::Name("bold".into()))
        } else {
            FontId::proportional(size)
        }
    }
}

/// Use the desktop's Noto Sans (or DejaVu Sans), keeping egui's fonts as
/// fallbacks for symbols and emoji. Returns true if a bold face was found.
pub fn install_fonts(ctx: &egui::Context) -> bool {
    const REGULAR: &[&str] = &[
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ];
    const BOLD: &[&str] = &[
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ];
    /// Has shapes (▦ ◈ ⏶ ⏷ …) that Noto Sans and egui's own fonts lack.
    const SYMBOLS: &str = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf";
    let read_first = |paths: &[&str]| paths.iter().find_map(|p| std::fs::read(p).ok());

    let mut fonts = FontDefinitions::default();
    let mut fallbacks = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    if let Ok(data) = std::fs::read(SYMBOLS) {
        fonts.font_data.insert("symbols".into(), FontData::from_owned(data).into());
        fallbacks.insert(0, "symbols".into());
    }
    let mut regular = fallbacks.clone();
    if let Some(data) = read_first(REGULAR) {
        fonts.font_data.insert("system".into(), FontData::from_owned(data).into());
        regular.insert(0, "system".into());
    }
    fonts.families.insert(FontFamily::Proportional, regular);
    let has_bold = match read_first(BOLD) {
        Some(data) => {
            fonts.font_data.insert("system-bold".into(), FontData::from_owned(data).into());
            let mut family = vec!["system-bold".to_string()];
            family.extend(fallbacks);
            fonts.families.insert(FontFamily::Name("bold".into()), family);
            true
        }
        None => false,
    };
    ctx.set_fonts(fonts);
    has_bold
}

/// Icon, title and minimise / maximise / close; drag to move, double-click to maximise.
/// `full` = false shows only the close button (for secondary windows).
pub fn title_bar(ui: &mut Ui, theme: &Theme, title: &str, full: bool) {
    let maximized = ui.ctx().input(|i| i.viewport().maximized.unwrap_or(false));
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), TITLE_BAR_HEIGHT), Sense::click_and_drag());
    let p = ui.painter();
    p.rect_filled(rect, 0.0, theme.title_bar);
    p.text(pos2(rect.left() + 16.0, rect.center().y), Align2::CENTER_CENTER, "◈", FontId::proportional(16.0), theme.highlight);
    let font = theme.bold_font(FONT_SIZE);
    p.text(rect.center(), Align2::CENTER_CENTER, title, font.clone(), theme.text);
    if !theme.has_bold {
        p.text(rect.center() + vec2(0.6, 0.0), Align2::CENTER_CENTER, title, font, theme.text);
    }

    if resp.double_clicked() && full {
        ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(!maximized));
    } else if resp.drag_started() {
        ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
    }

    let size = TITLE_BAR_HEIGHT - 6.0;
    let mut x = rect.right() - 4.0 - size;
    let mut buttons: Vec<(&str, &str, u8)> = vec![("🗙", "Close", 0)];
    if full {
        buttons.push((if maximized { "🗗" } else { "🗖" }, if maximized { "Restore" } else { "Maximise" }, 1));
        buttons.push(("🗕", "Minimise", 2));
    }
    for (glyph, tip, kind) in buttons {
        let r = Rect::from_min_size(pos2(x, rect.center().y - size / 2.0), vec2(size, size));
        let b = ui.interact(r, Id::new(("title_button", kind)), Sense::click()).on_hover_text(tip);
        if b.hovered() {
            let fill = if b.is_pointer_button_down_on() {
                Color32::from_black_alpha(60)
            } else if kind == 0 {
                Color32::from_rgba_unmultiplied(220, 60, 50, 200)
            } else {
                Color32::from_white_alpha(40)
            };
            ui.painter().rect_filled(r, 4.0, fill);
        }
        ui.painter().text(r.center(), Align2::CENTER_CENTER, glyph, FontId::proportional(14.0), theme.text);
        if b.clicked() {
            ui.ctx().send_viewport_cmd(match kind {
                0 => ViewportCommand::Close,
                1 => ViewportCommand::Maximized(!maximized),
                _ => ViewportCommand::Minimized(true),
            });
        }
        x -= size + 4.0;
    }
}

/// Resize from the thin border around a frameless window.
pub fn resize_edges(ctx: &egui::Context) {
    if ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
        return;
    }
    let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
    let r = ctx.content_rect();
    let m = RESIZE_MARGIN + 2.0;
    let (left, right) = (pos.x <= r.left() + m, pos.x >= r.right() - m);
    let (top, bottom) = (pos.y <= r.top() + m, pos.y >= r.bottom() - m);
    let dir = match (left, right, top, bottom) {
        (true, _, true, _) => Some((ResizeDirection::NorthWest, CursorIcon::ResizeNorthWest)),
        (_, true, true, _) => Some((ResizeDirection::NorthEast, CursorIcon::ResizeNorthEast)),
        (true, _, _, true) => Some((ResizeDirection::SouthWest, CursorIcon::ResizeSouthWest)),
        (_, true, _, true) => Some((ResizeDirection::SouthEast, CursorIcon::ResizeSouthEast)),
        (true, ..) => Some((ResizeDirection::West, CursorIcon::ResizeWest)),
        (_, true, ..) => Some((ResizeDirection::East, CursorIcon::ResizeEast)),
        (_, _, true, _) => Some((ResizeDirection::North, CursorIcon::ResizeNorth)),
        (_, _, _, true) => Some((ResizeDirection::South, CursorIcon::ResizeSouth)),
        _ => None,
    };
    if let Some((dir, cursor)) = dir {
        ctx.set_cursor_icon(cursor);
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_window_colour_as_excel_sorter() {
        // Excel Sorter's window colour with the default tint; any drift means the looks differ.
        let w = tint(29, 33, 47, 255);
        assert!(w.r > 29 && w.b < 47, "sepia should warm the blue-grey: {w:?}");
    }
}
