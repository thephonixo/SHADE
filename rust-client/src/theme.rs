use eframe::egui::{self, Color32, FontId, Pos2, Rect, RichText, Rounding, Stroke, Vec2};

// ── Refined Obsidian, Cobalt & Emerald Design System ────────────────────────
// Layered dark surface hierarchy for calm, high-contrast desktop readability.
pub const BG: Color32 = Color32::from_rgb(13, 16, 22);
pub const PANEL: Color32 = Color32::from_rgb(19, 23, 31);
pub const BG_ELEVATED: Color32 = Color32::from_rgb(24, 29, 39);
pub const PANEL_GLASS: Color32 = Color32::from_rgb(29, 35, 47);
pub const PANEL_HOVER: Color32 = Color32::from_rgb(38, 45, 60);
pub const LINE: Color32 = Color32::from_rgb(52, 61, 79);
pub const LINE_SOFT: Color32 = Color32::from_rgb(35, 42, 56);
pub const GLASS_HIGHLIGHT: Color32 = Color32::from_rgba_premultiplied(255, 255, 255, 18);

// Primary Brand Accent — Vivid Cobalt
pub const ACCENT: Color32 = Color32::from_rgb(78, 144, 255);
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(108, 164, 255);
pub const ACCENT_DIM: Color32 = Color32::from_rgb(52, 110, 220);
pub const ACCENT_BG: Color32 = Color32::from_rgb(23, 41, 74);
pub const ACCENT_BG_SOFT: Color32 = Color32::from_rgb(20, 32, 56);

// Semantic Accents
pub const TEAL: Color32 = Color32::from_rgb(52, 206, 142);
pub const TEAL_BG: Color32 = Color32::from_rgb(18, 46, 36);

pub const CYAN: Color32 = Color32::from_rgb(88, 178, 242);
pub const CYAN_BG: Color32 = Color32::from_rgb(20, 42, 64);

pub const GOLD: Color32 = Color32::from_rgb(230, 182, 82);
pub const GOLD_BG: Color32 = Color32::from_rgb(48, 39, 20);

// Typography Contrast Hierarchy
pub const TEXT: Color32 = Color32::from_rgb(240, 244, 249);
pub const TEXT_SOFT: Color32 = Color32::from_rgb(188, 198, 214);
pub const MUTED: Color32 = Color32::from_rgb(126, 139, 159);
pub const MUTED_DIM: Color32 = Color32::from_rgb(94, 106, 126);

// Status Palette
pub const OK: Color32 = Color32::from_rgb(52, 206, 142);
pub const OK_BG: Color32 = Color32::from_rgb(18, 46, 36);
pub const WARN: Color32 = Color32::from_rgb(236, 176, 68);
pub const WARN_BG: Color32 = Color32::from_rgb(49, 37, 18);
pub const DANGER: Color32 = Color32::from_rgb(235, 87, 98);
pub const DANGER_HOVER: Color32 = Color32::from_rgb(245, 108, 118);
pub const DANGER_BG: Color32 = Color32::from_rgb(52, 22, 27);

// Message Bubbles (with guaranteed legibility for metadata)
pub const BUBBLE_OUT: Color32 = Color32::from_rgb(42, 102, 218);
pub const BUBBLE_OUT_BORDER: Color32 = Color32::from_rgb(86, 144, 248);
pub const BUBBLE_OUT_META: Color32 = Color32::from_rgba_premultiplied(185, 193, 205, 205);
pub const BUBBLE_IN: Color32 = Color32::from_rgb(27, 32, 43);
pub const BUBBLE_IN_BORDER: Color32 = Color32::from_rgb(46, 55, 72);

const AVATAR_COLORS: [(Color32, Color32); 8] = [
    (Color32::from_rgb(58, 124, 198), Color32::from_rgb(44, 98, 162)),
    (Color32::from_rgb(46, 152, 132), Color32::from_rgb(34, 118, 104)),
    (Color32::from_rgb(92, 108, 202), Color32::from_rgb(72, 86, 164)),
    (Color32::from_rgb(176, 86, 124), Color32::from_rgb(142, 64, 98)),
    (Color32::from_rgb(196, 126, 58), Color32::from_rgb(156, 96, 42)),
    (Color32::from_rgb(54, 152, 98), Color32::from_rgb(40, 118, 76)),
    (Color32::from_rgb(126, 92, 188), Color32::from_rgb(98, 70, 152)),
    (Color32::from_rgb(52, 142, 182), Color32::from_rgb(38, 110, 144)),
];

pub fn avatar_pair(seed: &str) -> (Color32, Color32) {
    let mut h: u32 = 2166136261;
    for b in seed.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    AVATAR_COLORS[(h as usize) % AVATAR_COLORS.len()]
}

pub fn apply_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "NotoSansArabic".to_owned(),
        egui::FontData::from_static(include_bytes!("../assets/NotoSansArabic-Regular.ttf")),
    );
    if let Some(vec) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        let pos = 1.min(vec.len());
        vec.insert(pos, "NotoSansArabic".to_owned());
    }
    if let Some(vec) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
        let pos = 1.min(vec.len());
        vec.insert(pos, "NotoSansArabic".to_owned());
    }
    ctx.set_fonts(fonts);
}

pub fn apply_theme_variant(ctx: &egui::Context, variant: &str) {
    apply_theme(ctx);
    let mut style = (*ctx.style()).clone();
    match variant {
        "oled_black" => {
            style.visuals.panel_fill = Color32::BLACK;
            style.visuals.window_fill = Color32::from_rgb(8, 8, 10);
            style.visuals.extreme_bg_color = Color32::BLACK;
            style.visuals.faint_bg_color = Color32::from_rgb(14, 14, 18);
            style.visuals.code_bg_color = Color32::from_rgb(6, 6, 8);
            style.visuals.hyperlink_color = Color32::from_rgb(168, 128, 255);
        }
        "midnight_blue" => {
            style.visuals.panel_fill = Color32::from_rgb(8, 14, 28);
            style.visuals.window_fill = Color32::from_rgb(12, 20, 38);
            style.visuals.extreme_bg_color = Color32::from_rgb(10, 18, 34);
            style.visuals.faint_bg_color = Color32::from_rgb(18, 28, 52);
            style.visuals.code_bg_color = Color32::from_rgb(7, 12, 24);
            style.visuals.hyperlink_color = Color32::from_rgb(96, 176, 255);
        }
        _ => {
            style.visuals.panel_fill = BG;
            style.visuals.window_fill = PANEL;
            style.visuals.hyperlink_color = ACCENT_HOVER;
        }
    }
    ctx.set_style(style);
}

pub fn apply_theme(ctx: &egui::Context) {
    apply_fonts(ctx);
    // Force Dark theme regardless of Windows/macOS Light Mode so TextEdits,
    // sliders, and scrollbars never fall back to blinding white egui defaults.
    ctx.set_theme(egui::Theme::Dark);

    let mut vis = egui::Visuals::dark();
    let input_bg = Color32::from_rgb(15, 20, 30);
    let rail_bg = Color32::from_rgb(26, 34, 49);
    let hover_bg = Color32::from_rgb(35, 45, 65);

    vis.dark_mode = true;
    vis.panel_fill = BG;
    vis.window_fill = PANEL;
    vis.extreme_bg_color = input_bg;
    vis.faint_bg_color = BG_ELEVATED;
    vis.code_bg_color = Color32::from_rgb(12, 16, 24);
    vis.hyperlink_color = ACCENT_HOVER;
    vis.warn_fg_color = WARN;
    vis.error_fg_color = DANGER;

    vis.widgets.noninteractive.bg_fill = Color32::from_rgb(20, 26, 37);
    vis.widgets.noninteractive.weak_bg_fill = input_bg;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE_SOFT);
    vis.widgets.noninteractive.rounding = Rounding::same(9.0);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);

    vis.widgets.inactive.bg_fill = rail_bg;
    vis.widgets.inactive.weak_bg_fill = Color32::from_rgb(21, 28, 40);
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, LINE);
    vis.widgets.inactive.rounding = Rounding::same(9.0);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_SOFT);

    vis.widgets.hovered.bg_fill = hover_bg;
    vis.widgets.hovered.weak_bg_fill = hover_bg;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT.linear_multiply(0.8));
    vis.widgets.hovered.rounding = Rounding::same(9.0);
    vis.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, Color32::WHITE);

    vis.widgets.active.bg_fill = ACCENT;
    vis.widgets.active.weak_bg_fill = ACCENT_DIM;
    vis.widgets.active.bg_stroke = Stroke::new(1.2_f32, ACCENT_HOVER);
    vis.widgets.active.rounding = Rounding::same(9.0);
    vis.widgets.active.fg_stroke = Stroke::new(1.4_f32, Color32::WHITE);

    vis.widgets.open.bg_fill = hover_bg;
    vis.widgets.open.weak_bg_fill = hover_bg;
    vis.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    vis.widgets.open.rounding = Rounding::same(9.0);
    vis.widgets.open.fg_stroke = Stroke::new(1.2_f32, TEXT);

    vis.selection.bg_fill = ACCENT_BG;
    vis.selection.stroke = Stroke::new(1.0_f32, ACCENT_HOVER);
    vis.text_cursor.stroke = Stroke::new(2.0_f32, ACCENT_HOVER);
    vis.override_text_color = Some(TEXT);
    vis.window_rounding = Rounding::same(16.0);
    vis.window_stroke = Stroke::new(1.0_f32, LINE);
    vis.window_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 12.0),
        blur: 32.0,
        spread: 0.0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 140),
    };
    vis.popup_shadow = egui::epaint::Shadow {
        offset: Vec2::new(0.0, 6.0),
        blur: 18.0,
        spread: 0.0,
        color: Color32::from_rgba_unmultiplied(0, 0, 0, 110),
    };

    ctx.set_visuals_of(egui::Theme::Dark, vis.clone());
    ctx.set_visuals_of(egui::Theme::Light, vis.clone());
    ctx.set_visuals(vis.clone());

    let mut style = (*ctx.style()).clone();
    style.visuals = vis;
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(14.0, 8.0);
    style.spacing.text_edit_width = 260.0;
    style.spacing.slider_width = 190.0;
    style.spacing.interact_size = Vec2::new(40.0, 26.0);
    style.spacing.scroll = egui::style::ScrollStyle::floating();
    style.animation_time = 0.14;
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style.clone());
    ctx.set_style(style);
}

pub fn apply_compact_mode(ctx: &egui::Context, compact: bool) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut(|style| {
        style.spacing.scroll = egui::style::ScrollStyle::floating();
        if compact {
            style.spacing.item_spacing = Vec2::new(6.0, 5.0);
            style.spacing.button_padding = Vec2::new(10.0, 6.0);
        } else {
            style.spacing.item_spacing = Vec2::new(8.0, 8.0);
            style.spacing.button_padding = Vec2::new(14.0, 8.0);
        }
    });
}

/// Adjusts global egui text sizes cleanly without disturbing Dark theme visuals.
pub fn apply_font_scale(ctx: &egui::Context, scale: f32) {
    let s = scale.clamp(0.85, 1.25);
    ctx.style_mut(|style| {
        style.text_styles.insert(
            egui::TextStyle::Small,
            FontId::new(10.5 * s, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Body,
            FontId::new(13.5 * s, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Button,
            FontId::new(13.0 * s, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Heading,
            FontId::new(18.0 * s, egui::FontFamily::Proportional),
        );
        style.text_styles.insert(
            egui::TextStyle::Monospace,
            FontId::new(12.2 * s, egui::FontFamily::Monospace),
        );
    });
}

/// Sleek dark Obsidian code/card container for invite cards and monospace keys.
pub fn dark_code_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgb(13, 18, 27))
        .rounding(Rounding::same(11.0))
        .stroke(Stroke::new(1.0_f32, LINE))
        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(PANEL)
        .rounding(Rounding::same(14.0))
        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
        .inner_margin(egui::Margin::same(18.0))
}

pub fn modal_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(PANEL)
        .rounding(Rounding::same(18.0))
        .stroke(Stroke::new(1.0_f32, LINE))
        .inner_margin(egui::Margin::same(22.0))
        .shadow(egui::epaint::Shadow {
            offset: Vec2::new(0.0, 14.0),
            blur: 36.0,
            spread: 0.0,
            color: Color32::from_rgba_unmultiplied(0, 0, 0, 155),
        })
}

pub fn glass_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(BG_ELEVATED)
        .rounding(Rounding::same(10.0))
        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
        .inner_margin(egui::Margin::same(12.0))
}

pub fn glass_card_elevated() -> egui::Frame {
    egui::Frame::none()
        .fill(PANEL_GLASS)
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, LINE))
        .inner_margin(egui::Margin::same(14.0))
}

pub fn glass_divider(ui: &mut egui::Ui) {
    let (_, rect) = ui.allocate_space(Vec2::new(ui.available_width(), 1.0));
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0_f32, LINE_SOFT),
    );
}

pub fn callout_frame(fg: Color32, bg: Color32) -> egui::Frame {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(11.0))
        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.45)))
        .inner_margin(egui::Margin::symmetric(14.0, 10.0))
}

/// Clean elevated header card with subtle accent top line.
pub fn hero_banner(
    ui: &mut egui::Ui,
    _c1: Color32,
    _c2: Color32,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let resp = egui::Frame::none()
        .fill(PANEL)
        .rounding(Rounding::same(14.0))
        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
        .inner_margin(egui::Margin::symmetric(20.0, 18.0))
        .show(ui, |ui| {
            add_contents(ui);
        });
    let r = resp.response.rect;
    ui.painter().line_segment(
        [
            Pos2::new(r.left() + 18.0, r.top() + 1.0),
            Pos2::new(r.right() - 18.0, r.top() + 1.0),
        ],
        Stroke::new(1.0_f32, GLASS_HIGHLIGHT),
    );
}

pub fn stat_tile(ui: &mut egui::Ui, value: &str, label: &str, accent: Color32) {
    egui::Frame::none()
        .fill(PANEL)
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
        .inner_margin(egui::Margin::symmetric(14.0, 13.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(RichText::new(crate::rtl::fa(value)).size(19.0).strong().color(accent));
                ui.add_space(3.0);
                ui.label(RichText::new(crate::rtl::fa(label)).size(11.5).color(MUTED));
            });
        });
}

/// Clean, cohesive empty state panel with geometric vector icon, title and optional subtitle.
pub fn empty_state(ui: &mut egui::Ui, icon: NavIcon, title: &str, subtitle: Option<&str>) {
    ui.vertical_centered(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(48.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 24.0, BG_ELEVATED);
        ui.painter()
            .circle_stroke(rect.center(), 24.0, Stroke::new(1.0_f32, LINE_SOFT));
        draw_vector_icon(&ui.painter(), rect.center(), 21.0, icon, MUTED);
        ui.add_space(10.0);
        ui.label(
            RichText::new(crate::rtl::fa(title))
                .size(13.5)
                .strong()
                .color(TEXT_SOFT),
        );
        if let Some(sub) = subtitle {
            ui.add_space(3.0);
            ui.label(
                RichText::new(crate::rtl::fa(sub))
                    .size(12.0)
                    .color(MUTED),
            );
        }
    });
}

pub fn field_label(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(crate::rtl::fa(text)).size(12.0).color(TEXT_SOFT));
    ui.add_space(3.0);
}

pub fn primary_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let r = ui.add(
        egui::Button::new(
            RichText::new(crate::rtl::fa(label))
                .color(Color32::WHITE)
                .strong()
                .size(12.8),
        )
        .fill(ACCENT)
        .stroke(Stroke::new(1.0_f32, ACCENT_HOVER.linear_multiply(0.35)))
        .rounding(Rounding::same(9.0))
        .min_size(Vec2::new(0.0, 34.0)),
    );
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

pub fn primary_btn_full(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let r = ui.add(
        egui::Button::new(
            RichText::new(crate::rtl::fa(label))
                .color(Color32::WHITE)
                .strong()
                .size(13.2),
        )
        .fill(ACCENT)
        .stroke(Stroke::new(1.0_f32, ACCENT_HOVER.linear_multiply(0.4)))
        .rounding(Rounding::same(10.0))
        .min_size(Vec2::new(ui.available_width(), 38.0)),
    );
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

pub fn teal_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let r = ui.add(
        egui::Button::new(
            RichText::new(crate::rtl::fa(label))
                .color(Color32::from_rgb(10, 26, 20))
                .strong()
                .size(12.8),
        )
        .fill(OK)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(9.0))
        .min_size(Vec2::new(0.0, 34.0)),
    );
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

pub fn ghost_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let r = ui.add(
        egui::Button::new(RichText::new(crate::rtl::fa(label)).color(TEXT_SOFT).size(12.3))
            .fill(PANEL_GLASS)
            .stroke(Stroke::new(1.0_f32, LINE))
            .rounding(Rounding::same(9.0))
            .min_size(Vec2::new(0.0, 32.0)),
    );
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

pub fn danger_btn(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let r = ui.add(
        egui::Button::new(
            RichText::new(crate::rtl::fa(label))
                .color(Color32::WHITE)
                .strong()
                .size(12.3),
        )
        .fill(DANGER)
        .stroke(Stroke::new(1.0_f32, DANGER_HOVER.linear_multiply(0.35)))
        .rounding(Rounding::same(9.0))
        .min_size(Vec2::new(0.0, 32.0)),
    );
    if r.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    r
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .rounding(Rounding::same(99.0))
        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.22)))
        .inner_margin(egui::Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(
                RichText::new(crate::rtl::fa(text))
                    .size(10.8)
                    .strong()
                    .color(fg),
            );
        });
}

pub fn section_title(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>) {
    ui.label(
        RichText::new(crate::rtl::fa(title))
            .size(15.0)
            .strong()
            .color(TEXT),
    );
    if let Some(sub) = subtitle {
        ui.add_space(2.0);
        ui.label(RichText::new(crate::rtl::fa(sub)).size(12.0).color(MUTED));
    }
    ui.add_space(8.0);
}

#[derive(Clone, Copy)]
pub enum NavIcon {
    Chats,
    Contacts,
    Groups,
    Channels,
    Network,
    Security,
    Settings,
    Send,
    Search,
    Attach,
    Info,
    Timer,
    Palette,
    SidebarToggle,
    Refresh,
    Lock,
    Check,
    Close,
    Copy,
    Edit,
    Trash,
    Reply,
    Warning,
    Key,
    Plus,
}

/// Crisp custom-drawn geometric vector icons (consistent stroke weight across all screens).
pub fn draw_vector_icon(
    painter: &egui::Painter,
    center: Pos2,
    size: f32,
    icon: NavIcon,
    color: Color32,
) {
    let s = size * 0.5;
    let stroke = Stroke::new((size * 0.095).clamp(1.35, 2.0), color);
    match icon {
        NavIcon::Chats => {
            let rect = Rect::from_center_size(
                center - Vec2::new(0.0, s * 0.08),
                Vec2::new(s * 1.65, s * 1.22),
            );
            painter.rect_stroke(rect, Rounding::same(s * 0.34), stroke);
            let tail = vec![
                Pos2::new(rect.left() + s * 0.35, rect.bottom()),
                Pos2::new(rect.left() + s * 0.24, rect.bottom() + s * 0.35),
                Pos2::new(rect.left() + s * 0.72, rect.bottom()),
            ];
            painter.add(egui::Shape::line(tail, stroke));
        }
        NavIcon::Contacts => {
            painter.circle_stroke(center + Vec2::new(0.0, -s * 0.34), s * 0.34, stroke);
            let pts: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let a = std::f32::consts::PI * (i as f32 / 10.0);
                    Pos2::new(
                        center.x - a.cos() * s * 0.72,
                        center.y + s * 0.72 - a.sin() * s * 0.45,
                    )
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
        }
        NavIcon::Groups => {
            painter.circle_stroke(center + Vec2::new(-s * 0.25, -s * 0.30), s * 0.28, stroke);
            painter.circle_stroke(center + Vec2::new(s * 0.36, -s * 0.22), s * 0.22, stroke);
            let pts: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let a = std::f32::consts::PI * (i as f32 / 10.0);
                    Pos2::new(
                        center.x - s * 0.22 - a.cos() * s * 0.56,
                        center.y + s * 0.65 - a.sin() * s * 0.38,
                    )
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
        }
        NavIcon::Channels => {
            let pts = vec![
                Pos2::new(center.x - s * 0.65, center.y - s * 0.24),
                Pos2::new(center.x + s * 0.46, center.y - s * 0.62),
                Pos2::new(center.x + s * 0.46, center.y + s * 0.62),
                Pos2::new(center.x - s * 0.65, center.y + s * 0.24),
            ];
            painter.add(egui::Shape::convex_polygon(pts, Color32::TRANSPARENT, stroke));
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.35, center.y + s * 0.32),
                    Pos2::new(center.x - s * 0.20, center.y + s * 0.74),
                ],
                stroke,
            );
        }
        NavIcon::Network => {
            painter.circle_stroke(center, s * 0.74, stroke);
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.74, center.y),
                    Pos2::new(center.x + s * 0.74, center.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - s * 0.74),
                    Pos2::new(center.x, center.y + s * 0.74),
                ],
                stroke,
            );
        }
        NavIcon::Security => {
            let pts = vec![
                Pos2::new(center.x, center.y - s * 0.78),
                Pos2::new(center.x + s * 0.66, center.y - s * 0.46),
                Pos2::new(center.x + s * 0.56, center.y + s * 0.30),
                Pos2::new(center.x, center.y + s * 0.80),
                Pos2::new(center.x - s * 0.56, center.y + s * 0.30),
                Pos2::new(center.x - s * 0.66, center.y - s * 0.46),
            ];
            painter.add(egui::Shape::convex_polygon(pts, Color32::TRANSPARENT, stroke));
        }
        NavIcon::Settings => {
            painter.circle_stroke(center, s * 0.30, stroke);
            for i in 0..6 {
                let a = (i as f32) * std::f32::consts::TAU / 6.0;
                let p1 = Pos2::new(center.x + a.cos() * s * 0.50, center.y + a.sin() * s * 0.50);
                let p2 = Pos2::new(center.x + a.cos() * s * 0.78, center.y + a.sin() * s * 0.78);
                painter.line_segment([p1, p2], stroke);
            }
        }
        NavIcon::Send => {
            let pts = vec![
                Pos2::new(center.x + s * 0.72, center.y),
                Pos2::new(center.x - s * 0.55, center.y - s * 0.62),
                Pos2::new(center.x - s * 0.25, center.y),
                Pos2::new(center.x - s * 0.55, center.y + s * 0.62),
            ];
            painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        NavIcon::Search => {
            let c = center - Vec2::splat(s * 0.14);
            painter.circle_stroke(c, s * 0.50, stroke);
            painter.line_segment(
                [c + Vec2::splat(s * 0.36), c + Vec2::splat(s * 0.78)],
                stroke,
            );
        }
        NavIcon::Attach => {
            let r = Rect::from_center_size(center, Vec2::new(s * 0.70, s * 1.32));
            painter.rect_stroke(r, Rounding::same(s * 0.35), stroke);
        }
        NavIcon::Info => {
            painter.circle_stroke(center, s * 0.76, stroke);
            painter.circle_filled(center + Vec2::new(0.0, -s * 0.34), (s * 0.11).max(1.3), color);
            painter.line_segment(
                [center + Vec2::new(0.0, -s * 0.08), center + Vec2::new(0.0, s * 0.42)],
                stroke,
            );
        }
        NavIcon::Palette => {
            painter.circle_stroke(center, s * 0.72, stroke);
            painter.circle_filled(center + Vec2::new(-s * 0.28, -s * 0.22), s * 0.14, color);
            painter.circle_filled(center + Vec2::new(s * 0.26, -s * 0.24), s * 0.14, color);
            painter.circle_filled(center + Vec2::new(s * 0.28, s * 0.24), s * 0.14, color);
        }
        NavIcon::SidebarToggle => {
            let r = Rect::from_center_size(center, Vec2::new(s * 1.45, s * 1.22));
            painter.rect_stroke(r, Rounding::same(s * 0.25), stroke);
            painter.line_segment(
                [Pos2::new(r.left() + s * 0.50, r.top()), Pos2::new(r.left() + s * 0.50, r.bottom())],
                stroke,
            );
        }
        NavIcon::Refresh => {
            let pts: Vec<Pos2> = (0..=14)
                .map(|i| {
                    let a = -0.5 + 4.8 * (i as f32 / 14.0);
                    Pos2::new(center.x + a.cos() * s * 0.64, center.y + a.sin() * s * 0.64)
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
            let tip = Pos2::new(center.x + 0.87 * s * 0.64, center.y - 0.48 * s * 0.64);
            painter.line_segment([tip, tip + Vec2::new(-s * 0.34, 0.0)], stroke);
            painter.line_segment([tip, tip + Vec2::new(0.0, s * 0.34)], stroke);
        }
        NavIcon::Timer => {
            painter.circle_stroke(center + Vec2::new(0.0, s * 0.08), s * 0.68, stroke);
            painter.line_segment(
                [center + Vec2::new(0.0, -s * 0.25), center + Vec2::new(0.0, s * 0.08)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(0.0, s * 0.08), center + Vec2::new(s * 0.28, s * 0.24)],
                stroke,
            );
        }
        NavIcon::Lock => {
            let body = Rect::from_center_size(
                center + Vec2::new(0.0, s * 0.20),
                Vec2::new(s * 1.15, s * 0.86),
            );
            painter.rect_stroke(body, Rounding::same(s * 0.18), stroke);
            let pts: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let a = std::f32::consts::PI * (i as f32 / 10.0);
                    Pos2::new(
                        center.x - a.cos() * s * 0.34,
                        body.top() - a.sin() * s * 0.42,
                    )
                })
                .collect();
            painter.add(egui::Shape::line(pts, stroke));
        }
        NavIcon::Check => {
            let pts = vec![
                Pos2::new(center.x - s * 0.56, center.y + s * 0.02),
                Pos2::new(center.x - s * 0.16, center.y + s * 0.44),
                Pos2::new(center.x + s * 0.60, center.y - s * 0.44),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        NavIcon::Close => {
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.46, center.y - s * 0.46),
                    Pos2::new(center.x + s * 0.46, center.y + s * 0.46),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x + s * 0.46, center.y - s * 0.46),
                    Pos2::new(center.x - s * 0.46, center.y + s * 0.46),
                ],
                stroke,
            );
        }
        NavIcon::Copy => {
            let back = Rect::from_center_size(
                center + Vec2::new(-s * 0.16, -s * 0.16),
                Vec2::new(s * 0.90, s * 1.05),
            );
            let front = Rect::from_center_size(
                center + Vec2::new(s * 0.18, s * 0.18),
                Vec2::new(s * 0.90, s * 1.05),
            );
            painter.rect_stroke(back, Rounding::same(s * 0.16), stroke);
            painter.rect_stroke(front, Rounding::same(s * 0.16), stroke);
        }
        NavIcon::Edit => {
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.48, center.y + s * 0.48),
                    Pos2::new(center.x + s * 0.44, center.y - s * 0.44),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.62, center.y + s * 0.62),
                    Pos2::new(center.x + s * 0.62, center.y + s * 0.62),
                ],
                stroke,
            );
        }
        NavIcon::Trash => {
            let top_l = Pos2::new(center.x - s * 0.56, center.y - s * 0.36);
            let top_r = Pos2::new(center.x + s * 0.56, center.y - s * 0.36);
            painter.line_segment([top_l, top_r], stroke);
            let body = Rect::from_min_max(
                Pos2::new(center.x - s * 0.42, center.y - s * 0.28),
                Pos2::new(center.x + s * 0.42, center.y + s * 0.62),
            );
            painter.rect_stroke(body, Rounding::same(s * 0.12), stroke);
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.20, center.y - s * 0.54),
                    Pos2::new(center.x + s * 0.20, center.y - s * 0.54),
                ],
                stroke,
            );
        }
        NavIcon::Reply => {
            let pts = vec![
                Pos2::new(center.x - s * 0.20, center.y - s * 0.48),
                Pos2::new(center.x - s * 0.64, center.y - s * 0.08),
                Pos2::new(center.x - s * 0.20, center.y + s * 0.32),
            ];
            painter.add(egui::Shape::line(pts, stroke));
            let curve = vec![
                Pos2::new(center.x - s * 0.60, center.y - s * 0.08),
                Pos2::new(center.x + s * 0.28, center.y - s * 0.08),
                Pos2::new(center.x + s * 0.58, center.y + s * 0.22),
                Pos2::new(center.x + s * 0.58, center.y + s * 0.54),
            ];
            painter.add(egui::Shape::line(curve, stroke));
        }
        NavIcon::Warning => {
            let pts = vec![
                Pos2::new(center.x, center.y - s * 0.68),
                Pos2::new(center.x + s * 0.72, center.y + s * 0.58),
                Pos2::new(center.x - s * 0.72, center.y + s * 0.58),
            ];
            painter.add(egui::Shape::convex_polygon(pts, Color32::TRANSPARENT, stroke));
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - s * 0.20),
                    Pos2::new(center.x, center.y + s * 0.18),
                ],
                stroke,
            );
            painter.circle_filled(Pos2::new(center.x, center.y + s * 0.38), (s * 0.10).max(1.2), color);
        }
        NavIcon::Key => {
            painter.circle_stroke(center + Vec2::new(-s * 0.32, 0.0), s * 0.34, stroke);
            painter.line_segment(
                [center + Vec2::new(s * 0.02, 0.0), center + Vec2::new(s * 0.72, 0.0)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(s * 0.44, 0.0), center + Vec2::new(s * 0.44, s * 0.28)],
                stroke,
            );
            painter.line_segment(
                [center + Vec2::new(s * 0.68, 0.0), center + Vec2::new(s * 0.68, s * 0.22)],
                stroke,
            );
        }
        NavIcon::Plus => {
            painter.line_segment(
                [
                    Pos2::new(center.x - s * 0.54, center.y),
                    Pos2::new(center.x + s * 0.54, center.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(center.x, center.y - s * 0.54),
                    Pos2::new(center.x, center.y + s * 0.54),
                ],
                stroke,
            );
        }
    }
}

/// Borderless circular icon button (34x34) with refined hover/active states.
pub fn icon_circle_btn(
    ui: &mut egui::Ui,
    icon: NavIcon,
    active: bool,
    tooltip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(34.0), egui::Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter().circle_filled(rect.center(), 17.0, PANEL_HOVER);
    } else if active {
        ui.painter().circle_filled(rect.center(), 17.0, ACCENT_BG);
        ui.painter()
            .circle_stroke(rect.center(), 17.0, Stroke::new(1.0_f32, ACCENT.linear_multiply(0.45)));
    }
    let col = if active {
        ACCENT_HOVER
    } else if resp.hovered() {
        TEXT
    } else {
        MUTED
    };
    draw_vector_icon(&ui.painter(), rect.center(), 16.5, icon, col);
    resp.on_hover_text(crate::rtl::fa(tooltip))
}

/// Compact 26x26 circular icon button for inline hover actions (reply/edit/delete/close).
pub fn icon_mini_btn(
    ui: &mut egui::Ui,
    icon: NavIcon,
    color: Color32,
    tooltip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        ui.painter().circle_filled(rect.center(), 13.0, PANEL_HOVER);
    }
    let col = if resp.hovered() { color } else { MUTED };
    draw_vector_icon(&ui.painter(), rect.center(), 13.0, icon, col);
    resp.on_hover_text(crate::rtl::fa(tooltip))
}

/// Draws a crisp vector camera icon inside a circular badge.
pub fn draw_camera_badge(painter: &egui::Painter, center: Pos2, radius: f32, bg: Color32) {
    painter.circle_filled(center, radius + 2.0, BG);
    painter.circle_filled(center, radius, bg);

    let w = radius * 0.95;
    let h = radius * 0.64;
    let body = Rect::from_center_size(center + Vec2::new(0.0, radius * 0.08), Vec2::new(w, h));
    painter.rect_filled(body, Rounding::same(radius * 0.18), Color32::WHITE);
    let top = Rect::from_center_size(
        center + Vec2::new(0.0, -h * 0.45),
        Vec2::new(w * 0.44, h * 0.28),
    );
    painter.rect_filled(top, Rounding::same(radius * 0.10), Color32::WHITE);
    painter.circle_filled(body.center(), radius * 0.21, bg);
    painter.circle_filled(body.center(), radius * 0.09, Color32::WHITE);
}

/// Draws a user/contact avatar: renders circular photo if `avatar_uri` is valid,
/// otherwise renders a refined matte circle with crisp initial and subtle ring.
pub fn draw_avatar(
    ui: &mut egui::Ui,
    name: &str,
    seed: &str,
    avatar_uri: &str,
    size: f32,
    verified: bool,
) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    let c = resp.rect.center();
    let r = size * 0.5;

    if let Some(tex) = crate::avatar::texture_from_data_uri(ui.ctx(), avatar_uri) {
        let img_rect = Rect::from_center_size(c, Vec2::splat(size));
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        painter.image(tex.id(), img_rect, uv, Color32::WHITE);
        painter.circle_stroke(c, r, Stroke::new(1.0_f32, GLASS_HIGHLIGHT));
    } else {
        let (c1, _) = avatar_pair(seed);
        painter.circle_filled(c, r, c1);
        painter.circle_stroke(c, r, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 22)));
        let ch = name
            .trim()
            .chars()
            .next()
            .map(|x| x.to_uppercase().to_string())
            .unwrap_or_else(|| "?".into());
        painter.text(
            c,
            egui::Align2::CENTER_CENTER,
            ch,
            FontId::proportional(size * 0.41),
            Color32::WHITE,
        );
    }

    if verified {
        let b = c + Vec2::new(r * 0.70, r * 0.70);
        painter.circle_filled(b, size * 0.175, PANEL);
        painter.circle_filled(b, size * 0.12, OK);
    }
}

/// Draws a channel avatar with subtle ring and public/private indicator dot.
pub fn draw_channel_avatar(
    ui: &mut egui::Ui,
    name: &str,
    seed: &str,
    avatar_uri: &str,
    size: f32,
    is_public: bool,
    _is_mine: bool,
) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    let c = resp.rect.center();
    let r = size * 0.5;

    if let Some(tex) = crate::avatar::texture_from_data_uri(ui.ctx(), avatar_uri) {
        let img_rect = Rect::from_center_size(c, Vec2::splat(size));
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        painter.image(tex.id(), img_rect, uv, Color32::WHITE);
        painter.circle_stroke(c, r, Stroke::new(1.0_f32, GLASS_HIGHLIGHT));
    } else {
        let (c1, _) = avatar_pair(seed);
        painter.circle_filled(c, r, c1);
        painter.circle_stroke(c, r, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 22)));
        let ch = name
            .trim()
            .chars()
            .next()
            .map(|x| x.to_uppercase().to_string())
            .unwrap_or_else(|| "C".into());
        painter.text(
            c,
            egui::Align2::CENTER_CENTER,
            ch,
            FontId::proportional(size * 0.40),
            Color32::WHITE,
        );
    }

    let badge_pos = c + Vec2::new(r * 0.70, r * 0.70);
    painter.circle_filled(badge_pos, size * 0.175, PANEL);
    painter.circle_filled(badge_pos, size * 0.12, if is_public { ACCENT } else { MUTED });
}

/// Interactive circular profile photo with hover camera overlay & corner camera badge.
pub fn draw_photo_avatar_interactive(
    ui: &mut egui::Ui,
    avatar_uri: &str,
    size: f32,
    is_channel: bool,
) -> egui::Response {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::click());
    let c = resp.rect.center();
    let r = size * 0.5;
    let hovered = resp.hovered();

    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    if let Some(tex) = crate::avatar::texture_from_data_uri(ui.ctx(), avatar_uri) {
        let img_rect = Rect::from_center_size(c, Vec2::splat(size));
        let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
        painter.image(tex.id(), img_rect, uv, Color32::WHITE);
    } else {
        painter.circle_filled(c, r, PANEL_GLASS);
        if is_channel {
            draw_vector_icon(&painter, c, size * 0.44, NavIcon::Channels, TEXT_SOFT);
        } else {
            draw_vector_icon(&painter, c, size * 0.46, NavIcon::Contacts, TEXT_SOFT);
        }
    }
    painter.circle_stroke(c, r, Stroke::new(1.2_f32, if hovered { ACCENT } else { LINE }));

    if hovered {
        painter.circle_filled(c, r, Color32::from_rgba_unmultiplied(10, 14, 22, 150));
        draw_camera_badge(&painter, c, (size * 0.18).clamp(11.0, 18.0), ACCENT);
    }

    let badge_pos = c + Vec2::new(r * 0.68, r * 0.68);
    draw_camera_badge(&painter, badge_pos, (size * 0.16).clamp(9.0, 14.0), ACCENT);

    resp
}

/// Asymmetric tail rounding for message bubbles.
pub fn bubble_rounding(mine: bool) -> Rounding {
    if mine {
        Rounding {
            nw: 14.0,
            ne: 14.0,
            sw: 14.0,
            se: 4.0,
        }
    } else {
        Rounding {
            nw: 14.0,
            ne: 14.0,
            sw: 4.0,
            se: 14.0,
        }
    }
}

/// Draws a crisp vector QR code inside a rounded white card.
pub fn draw_qr_code(ui: &mut egui::Ui, data: &str, size: f32) {
    let Ok(code) = qrcode::QrCode::new(data.as_bytes()) else {
        ui.label(RichText::new(crate::rtl::fa("خطا در تولید کد QR")).size(12.0).color(DANGER));
        return;
    };
    let n = code.width();
    let colors = code.to_colors();
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    painter.rect_filled(resp.rect, Rounding::same(12.0), Color32::WHITE);
    painter.rect_stroke(resp.rect, Rounding::same(12.0), Stroke::new(1.0_f32, LINE));

    let quiet = 12.0_f32;
    let inner = (size - quiet * 2.0).max(20.0);
    let cell = inner / (n as f32);
    let origin = resp.rect.min + Vec2::splat(quiet);

    for y in 0..n {
        for x in 0..n {
            if matches!(colors[y * n + x], qrcode::Color::Dark) {
                let r = Rect::from_min_size(
                    Pos2::new(origin.x + (x as f32) * cell, origin.y + (y as f32) * cell),
                    Vec2::splat(cell + 0.35),
                );
                painter.rect_filled(r, Rounding::ZERO, Color32::from_rgb(14, 17, 24));
            }
        }
    }
}

/// GPU-accelerated procedural dark mesh wallpaper for the chat canvas.
pub fn draw_aurora_mesh_bg(painter: &egui::Painter, rect: Rect, variant: u8) {
    let (tl, tr, bl, br) = match variant % 3 {
        // 0: Midnight Obsidian (subtle cobalt + emerald depth)
        0 => (
            Color32::from_rgb(12, 16, 25),
            Color32::from_rgb(16, 23, 36),
            Color32::from_rgb(11, 14, 20),
            Color32::from_rgb(13, 21, 26),
        ),
        // 1: Deep Indigo
        1 => (
            Color32::from_rgb(11, 14, 23),
            Color32::from_rgb(18, 22, 40),
            Color32::from_rgb(13, 17, 26),
            Color32::from_rgb(16, 20, 34),
        ),
        // 2: Stealth Graphite
        _ => (
            Color32::from_rgb(14, 17, 22),
            Color32::from_rgb(18, 21, 28),
            Color32::from_rgb(12, 14, 19),
            Color32::from_rgb(16, 19, 25),
        ),
    };

    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.left_top(), tl);
    mesh.colored_vertex(rect.right_top(), tr);
    mesh.colored_vertex(rect.left_bottom(), bl);
    mesh.colored_vertex(rect.right_bottom(), br);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(1, 3, 2);
    painter.add(egui::Shape::mesh(mesh));

    // Subtle architectural dot grid for tactile depth
    let step = 30.0_f32;
    let dot_col = Color32::from_rgba_unmultiplied(255, 255, 255, 5);
    let mut y = rect.top() + 15.0;
    while y < rect.bottom() {
        let mut x = rect.left() + 15.0;
        while x < rect.right() {
            painter.circle_filled(Pos2::new(x, y), 0.9, dot_col);
            x += step;
        }
        y += step;
    }
}

/// Adds dimensional border & top specular glass highlight to message bubbles.
pub fn draw_bubble_depth(
    painter: &egui::Painter,
    rect: Rect,
    rounding: Rounding,
    mine: bool,
    is_deleted: bool,
    hovered: bool,
) {
    let border_col = if is_deleted {
        LINE_SOFT
    } else if mine {
        if hovered { ACCENT_HOVER } else { BUBBLE_OUT_BORDER }
    } else if hovered {
        LINE
    } else {
        BUBBLE_IN_BORDER
    };
    painter.rect_stroke(
        rect,
        rounding,
        Stroke::new(1.0_f32, border_col.linear_multiply(if hovered { 0.80 } else { 0.50 })),
    );
    let hl_l = Pos2::new(rect.left() + rounding.nw.max(6.0), rect.top() + 1.0);
    let hl_r = Pos2::new(rect.right() - rounding.ne.max(6.0), rect.top() + 1.0);
    if hl_r.x > hl_l.x {
        painter.line_segment([hl_l, hl_r], Stroke::new(1.0_f32, GLASS_HIGHLIGHT));
    }
}

/// Deterministic 5x5 symmetric geometric Identicon for Safety Numbers & Profiles.
pub fn draw_identicon(ui: &mut egui::Ui, seed: &str, size: f32) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    painter.rect_filled(resp.rect, Rounding::same(10.0), BG_ELEVATED);
    painter.rect_stroke(resp.rect, Rounding::same(10.0), Stroke::new(1.0_f32, LINE_SOFT));

    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }

    let pad = size * 0.16;
    let cell = (size - pad * 2.0) / 5.0;
    let origin = resp.rect.min + Vec2::splat(pad);
    let c1 = if (h & 1) == 0 { ACCENT } else { TEAL };
    let c2 = if (h & 2) == 0 { CYAN } else { OK };

    for row in 0..5 {
        for col in 0..3 {
            let bit = ((h >> ((row * 3 + col) % 60)) & 1) == 1;
            if bit {
                let col_fill = if (row + col) % 2 == 0 { c1 } else { c2 };
                for mirror_col in [col, 4 - col] {
                    let r = Rect::from_min_size(
                        Pos2::new(
                            origin.x + (mirror_col as f32) * cell + 1.0,
                            origin.y + (row as f32) * cell + 1.0,
                        ),
                        Vec2::splat((cell - 2.0).max(2.0)),
                    );
                    painter.rect_filled(r, Rounding::same(2.5), col_fill);
                }
            }
        }
    }
}
