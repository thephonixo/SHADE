use crate::theme::{ACCENT, ACCENT_BG, ACCENT_HOVER, LINE, TEAL};
use eframe::egui::{self, Color32, Pos2, Rect, Rounding, Stroke, Vec2};

#[derive(Clone, Copy)]
pub struct SmoothVal {
    pub val: f32,
    pub target: f32,
    pub speed: f32,
}

impl SmoothVal {
    pub fn new(initial: f32, speed: f32) -> Self {
        Self {
            val: initial,
            target: initial,
            speed,
        }
    }

    pub fn set(&mut self, target: f32) {
        self.target = target;
    }

    /// Advances value toward target. Returns true if still animating.
    pub fn step(&mut self, dt: f32) -> bool {
        let diff = self.target - self.val;
        if diff.abs() < 0.002 {
            self.val = self.target;
            false
        } else {
            let k = 1.0 - (-self.speed * dt.clamp(0.001, 0.05)).exp();
            self.val += diff * k;
            true
        }
    }
}

pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Sleek architectural shield-lock brand emblem for the Login & Welcome screens.
pub fn draw_login_emblem(ui: &mut egui::Ui, time_sec: f64, unlocking: bool) {
    let (resp, painter) = ui.allocate_painter(Vec2::new(78.0, 78.0), egui::Sense::hover());
    let c = resp.rect.center();
    let t = time_sec as f32;

    // Subtle concentric halo
    painter.circle_filled(
        c,
        38.0,
        Color32::from_rgba_unmultiplied(ACCENT.r(), ACCENT.g(), ACCENT.b(), 18),
    );
    painter.circle_filled(c, 32.0, ACCENT_BG);
    painter.circle_stroke(
        c,
        32.0,
        Stroke::new(
            1.2_f32,
            if unlocking {
                ACCENT.linear_multiply(0.6)
            } else {
                LINE
            },
        ),
    );

    if unlocking {
        let ang = t * 4.2;
        let pts: Vec<Pos2> = (0..=18)
            .map(|i| {
                let a = ang + 2.0 * (i as f32 / 18.0);
                Pos2::new(c.x + 32.0 * a.cos(), c.y + 32.0 * a.sin())
            })
            .collect();
        painter.add(egui::Shape::line(pts, Stroke::new(2.4_f32, ACCENT_HOVER)));
    }

    // Minimalist rounded padlock glyph
    let r = 13.5;
    let body = Rect::from_center_size(c + Vec2::new(0.0, 3.0), Vec2::new(r * 1.48, r * 1.06));
    painter.rect_filled(body, Rounding::same(4.0), ACCENT);

    let shackle_pts: Vec<Pos2> = (0..=12)
        .map(|i| {
            let a = std::f32::consts::PI * (i as f32 / 12.0);
            Pos2::new(
                c.x - a.cos() * (r * 0.42),
                c.y - 3.2 - a.sin() * (r * 0.46),
            )
        })
        .collect();
    painter.add(egui::Shape::line(
        shackle_pts,
        Stroke::new(2.2_f32, Color32::WHITE),
    ));
    painter.circle_filled(body.center() - Vec2::new(0.0, 0.8), 2.1, Color32::WHITE);
    painter.line_segment(
        [
            body.center() + Vec2::new(0.0, 0.6),
            body.center() + Vec2::new(0.0, 3.4),
        ],
        Stroke::new(1.8_f32, Color32::WHITE),
    );
    let _ = TEAL;
}

/// Compact crisp rotating arc spinner for loading/initializing states.
pub fn draw_loading_spinner(ui: &mut egui::Ui, size: f32, time_sec: f64, color: Color32) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    let c = resp.rect.center();
    let r = (size * 0.38).max(3.0);
    let stroke_w = (size * 0.13).clamp(1.4, 2.6);
    painter.circle_stroke(c, r, Stroke::new(stroke_w, color.linear_multiply(0.20)));
    let ang = time_sec as f32 * 5.0;
    let pts: Vec<Pos2> = (0..=10)
        .map(|i| {
            let a = ang + 1.9 * (i as f32 / 10.0);
            Pos2::new(c.x + r * a.cos(), c.y + r * a.sin())
        })
        .collect();
    painter.add(egui::Shape::line(pts, Stroke::new(stroke_w, color)));
}

/// 3 smooth bouncing dots for typing indicator.
pub fn draw_typing_dots(ui: &mut egui::Ui, time_sec: f64, color: Color32) {
    let (resp, painter) = ui.allocate_painter(Vec2::new(28.0, 12.0), egui::Sense::hover());
    let base = resp.rect.left_center();
    let t = time_sec as f32 * 5.2;
    for i in 0..3 {
        let phase = t - (i as f32) * 0.7;
        let y_off = (phase.sin().max(0.0)) * -3.2;
        let alpha = (130.0 + 125.0 * phase.sin().max(0.0)) as u8;
        let pos = Pos2::new(base.x + 5.0 + (i as f32) * 8.0, base.y + 1.5 + y_off);
        painter.circle_filled(
            pos,
            2.1,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha),
        );
    }
}

/// Status dot with optional subtle breathing halo.
pub fn draw_pulse_dot(ui: &mut egui::Ui, color: Color32, pulse: bool, time_sec: f64) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(14.0), egui::Sense::hover());
    let c = resp.rect.center();
    if pulse {
        let wave = ((time_sec as f32 * 2.0).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
        let r = 4.0 + wave * 2.6;
        let a = ((1.0 - wave) * 65.0) as u8;
        painter.circle_filled(
            c,
            r,
            Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a),
        );
    }
    painter.circle_filled(c, 3.4, color);
}

/// Calm, refined ambient P2P mesh constellation background for the Login screen.
pub fn draw_login_constellation(painter: &egui::Painter, rect: Rect, time_sec: f64) {
    let t = time_sec as f32;
    let w = rect.width().max(1.0);
    let h = rect.height().max(1.0);
    let c = rect.center();

    // Soft ambient radial glow behind card
    painter.circle_filled(
        c - Vec2::new(0.0, 24.0),
        330.0,
        Color32::from_rgba_unmultiplied(78, 144, 255, 10),
    );
    painter.circle_filled(
        c - Vec2::new(0.0, 24.0),
        195.0,
        Color32::from_rgba_unmultiplied(52, 206, 142, 7),
    );

    const N: usize = 14;
    let mut pts = [Pos2::ZERO; N];
    for i in 0..N {
        let fi = i as f32;
        let bx = ((fi * 0.618_034) % 1.0) * w;
        let by = ((fi * 0.381_966 + 0.17) % 1.0) * h;
        let dx = (t * (0.22 + (i % 4) as f32 * 0.05) + fi * 1.3).sin() * 20.0;
        let dy = (t * (0.18 + (i % 3) as f32 * 0.06) + fi * 2.1).cos() * 18.0;
        pts[i] = Pos2::new(rect.left() + bx + dx, rect.top() + by + dy);
    }

    let max_dist = 205.0_f32;
    for i in 0..N {
        for j in (i + 1)..N {
            let d = pts[i].distance(pts[j]);
            if d < max_dist {
                let a = ((1.0 - d / max_dist) * 24.0) as u8;
                painter.line_segment(
                    [pts[i], pts[j]],
                    Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(78, 144, 255, a)),
                );
            }
        }
        let col = if i % 3 == 0 {
            Color32::from_rgba_unmultiplied(52, 206, 142, 48)
        } else {
            Color32::from_rgba_unmultiplied(78, 144, 255, 48)
        };
        painter.circle_filled(pts[i], 2.0, col);
    }
}
