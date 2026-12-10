use eframe::egui::{
    self, pos2, vec2, Align2, Color32, CornerRadius, FontId, Frame, Margin, Pos2, Rect, Response,
    RichText, Sense, Shape, Stroke, Ui,
};

use super::theme::Palette;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavIcon {
    Home,
    Scan,
    Shield,
    Quarantine,
    Reports,
    Update,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwatchKind {
    Dark,
    Light,
    System,
}

/// Standart kart çerçevesi.
pub fn card<R>(ui: &mut Ui, pal: Palette, add: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(pal.bg_card)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(16))
        .show(ui, add)
        .inner
}

pub fn primary_button(ui: &mut Ui, label: &str, pal: Palette) -> Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(13.0)
            .strong()
            .color(Color32::WHITE),
    )
    .fill(pal.accent)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(7))
    .min_size(vec2(0.0, 34.0));
    ui.add(btn)
}

pub fn secondary_button(ui: &mut Ui, label: &str, pal: Palette) -> Response {
    let btn = egui::Button::new(RichText::new(label).size(12.5).color(pal.text_primary))
        .fill(pal.bg_elevated)
        .stroke(Stroke::new(1.0_f32, pal.border))
        .corner_radius(CornerRadius::same(7))
        .min_size(vec2(0.0, 32.0));
    ui.add(btn)
}

pub fn danger_button(ui: &mut Ui, label: &str, pal: Palette) -> Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.5)
            .strong()
            .color(Color32::WHITE),
    )
    .fill(pal.danger)
    .stroke(Stroke::NONE)
    .corner_radius(CornerRadius::same(7))
    .min_size(vec2(0.0, 32.0));
    ui.add(btn)
}

/// Akıcı pill Toggle Switch.
pub fn toggle_switch(ui: &mut Ui, on: &mut bool, pal: Palette) -> Response {
    let desired = vec2(44.0, 24.0);
    let (rect, mut resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool_responsive(resp.id, *on);
        let radius = rect.height() * 0.5;
        let bg = if *on { pal.accent } else { pal.switch_off };
        ui.painter().rect_filled(rect, radius, bg);
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = pos2(circle_x, rect.center().y);
        ui.painter()
            .circle_filled(center, radius - 3.0, Color32::WHITE);
    }
    resp
}

/// Keskin geometrik kalkan amblemi.
pub fn draw_shield_emblem(
    ui: &mut Ui,
    size: f32,
    halo_bg: Color32,
    halo_border: Color32,
    shield_fill: Color32,
    ok_check: bool,
) {
    let (rect, _) = ui.allocate_exact_size(vec2(size, size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();

    p.circle(c, size * 0.48, halo_bg, Stroke::new(1.5_f32, halo_border));

    let s = size * 0.56;
    let pts = vec![
        pos2(c.x, c.y - s * 0.48),
        pos2(c.x + s * 0.40, c.y - s * 0.32),
        pos2(c.x + s * 0.36, c.y + s * 0.14),
        pos2(c.x, c.y + s * 0.48),
        pos2(c.x - s * 0.36, c.y + s * 0.14),
        pos2(c.x - s * 0.40, c.y - s * 0.32),
    ];
    p.add(Shape::convex_polygon(pts, shield_fill, Stroke::NONE));

    let stroke = Stroke::new((size * 0.045).max(2.0), Color32::WHITE);
    if ok_check {
        let a = pos2(c.x - s * 0.17, c.y + s * 0.02);
        let b = pos2(c.x - s * 0.04, c.y + s * 0.16);
        let d = pos2(c.x + s * 0.20, c.y - s * 0.14);
        p.line_segment([a, b], stroke);
        p.line_segment([b, d], stroke);
    } else {
        p.line_segment(
            [pos2(c.x, c.y - s * 0.20), pos2(c.x, c.y + s * 0.07)],
            stroke,
        );
        p.circle_filled(pos2(c.x, c.y + s * 0.20), (size * 0.032).max(2.0), Color32::WHITE);
    }
}

/// Sol menü navigasyon öğesi (yeşil sol çizgi + keskin vektör ikon + isteğe bağlı rozet).
pub fn nav_item(
    ui: &mut Ui,
    icon: NavIcon,
    label: &str,
    badge: usize,
    selected: bool,
    pal: Palette,
) -> Response {
    let desired = vec2(ui.available_width(), 40.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());

    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let bg = if selected {
            pal.accent_soft
        } else if hovered {
            pal.bg_elevated
        } else {
            Color32::TRANSPARENT
        };
        let fg = if selected {
            pal.accent
        } else if hovered {
            pal.text_primary
        } else {
            pal.text_secondary
        };

        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(8), bg);

        if selected {
            let bar = Rect::from_min_size(
                pos2(rect.left() + 2.0, rect.center().y - 10.0),
                vec2(3.5, 20.0),
            );
            p.rect_filled(bar, CornerRadius::same(2), pal.accent);
        }

        // Vektör ikon çizimi
        let icon_center = pos2(rect.left() + 24.0, rect.center().y);
        paint_nav_icon(p, icon, icon_center, fg);

        p.text(
            pos2(rect.left() + 42.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(13.5),
            fg,
        );

        if badge > 0 {
            let b_rect = Rect::from_center_size(pos2(rect.right() - 22.0, rect.center().y), vec2(26.0, 18.0));
            p.rect_filled(b_rect, CornerRadius::same(9), pal.danger_soft);
            p.text(
                b_rect.center(),
                Align2::CENTER_CENTER,
                badge.to_string(),
                FontId::proportional(11.0),
                pal.danger,
            );
        }
    }
    resp
}

fn paint_nav_icon(p: &egui::Painter, icon: NavIcon, c: Pos2, color: Color32) {
    let st = Stroke::new(1.6_f32, color);
    match icon {
        NavIcon::Home => {
            p.line_segment([pos2(c.x - 7.0, c.y), pos2(c.x, c.y - 6.5)], st);
            p.line_segment([pos2(c.x, c.y - 6.5), pos2(c.x + 7.0, c.y)], st);
            p.rect_stroke(
                Rect::from_min_max(pos2(c.x - 5.0, c.y), pos2(c.x + 5.0, c.y + 6.5)),
                CornerRadius::ZERO,
                st,
                egui::StrokeKind::Middle,
            );
        }
        NavIcon::Scan => {
            p.circle_stroke(pos2(c.x - 1.5, c.y - 1.5), 5.0, st);
            p.line_segment([pos2(c.x + 2.2, c.y + 2.2), pos2(c.x + 6.5, c.y + 6.5)], st);
        }
        NavIcon::Shield => {
            let pts = vec![
                pos2(c.x, c.y - 7.0),
                pos2(c.x + 6.0, c.y - 4.5),
                pos2(c.x + 5.3, c.y + 2.0),
                pos2(c.x, c.y + 7.0),
                pos2(c.x - 5.3, c.y + 2.0),
                pos2(c.x - 6.0, c.y - 4.5),
            ];
            p.add(Shape::closed_line(pts, st));
        }
        NavIcon::Quarantine => {
            p.rect_stroke(
                Rect::from_center_size(c, vec2(12.0, 11.0)),
                CornerRadius::same(2),
                st,
                egui::StrokeKind::Middle,
            );
            p.line_segment([pos2(c.x - 6.0, c.y - 2.0), pos2(c.x + 6.0, c.y - 2.0)], st);
            p.line_segment([pos2(c.x - 2.0, c.y + 1.5), pos2(c.x + 2.0, c.y + 1.5)], st);
        }
        NavIcon::Reports => {
            p.rect_stroke(
                Rect::from_center_size(c, vec2(11.0, 13.0)),
                CornerRadius::same(2),
                st,
                egui::StrokeKind::Middle,
            );
            p.line_segment([pos2(c.x - 3.0, c.y - 2.5), pos2(c.x + 3.0, c.y - 2.5)], st);
            p.line_segment([pos2(c.x - 3.0, c.y + 1.0), pos2(c.x + 3.0, c.y + 1.0)], st);
            p.line_segment([pos2(c.x - 3.0, c.y + 4.0), pos2(c.x + 1.0, c.y + 4.0)], st);
        }
        NavIcon::Update => {
            p.circle_stroke(c, 5.5, st);
            p.line_segment([pos2(c.x + 3.0, c.y - 5.0), pos2(c.x + 6.0, c.y - 2.0)], st);
            p.line_segment([pos2(c.x - 3.0, c.y + 5.0), pos2(c.x - 6.0, c.y + 2.0)], st);
        }
        NavIcon::Settings => {
            p.circle_stroke(c, 5.8, st);
            p.circle_stroke(c, 2.3, st);
        }
    }
}

/// Tema seçim kartı (Siyah / Beyaz / Sistem önizleme kutulu).
pub fn theme_swatch_card(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    selected: bool,
    kind: SwatchKind,
    pal: Palette,
) -> Response {
    let desired = vec2(ui.available_width(), 108.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());

    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = if selected { pal.accent_soft } else { pal.bg_elevated };
        let border = if selected {
            Stroke::new(1.8_f32, pal.accent)
        } else if resp.hovered() {
            Stroke::new(1.2_f32, pal.border_strong)
        } else {
            Stroke::new(1.0_f32, pal.border)
        };
        p.rect(rect, CornerRadius::same(9), bg, border, egui::StrokeKind::Inside);

        // Mini arayüz önizlemesi
        let prev = Rect::from_min_size(rect.min + vec2(12.0, 11.0), vec2(rect.width() - 24.0, 42.0));
        match kind {
            SwatchKind::Dark => {
                p.rect(
                    prev,
                    CornerRadius::same(6),
                    Color32::from_rgb(13, 16, 21),
                    Stroke::new(1.0_f32, Color32::from_rgb(45, 55, 72)),
                    egui::StrokeKind::Inside,
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(5.0, 5.0), vec2(14.0, 32.0)),
                    CornerRadius::same(3),
                    Color32::from_rgb(23, 28, 36),
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(25.0, 10.0), vec2(52.0, 7.0)),
                    CornerRadius::same(3),
                    Color32::from_rgb(0, 184, 148),
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(25.0, 22.0), vec2(74.0, 5.0)),
                    CornerRadius::same(2),
                    Color32::from_rgb(45, 55, 72),
                );
            }
            SwatchKind::Light => {
                p.rect(
                    prev,
                    CornerRadius::same(6),
                    Color32::from_rgb(243, 245, 248),
                    Stroke::new(1.0_f32, Color32::from_rgb(203, 213, 225)),
                    egui::StrokeKind::Inside,
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(5.0, 5.0), vec2(14.0, 32.0)),
                    CornerRadius::same(3),
                    Color32::WHITE,
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(25.0, 10.0), vec2(52.0, 7.0)),
                    CornerRadius::same(3),
                    Color32::from_rgb(0, 168, 142),
                );
                p.rect_filled(
                    Rect::from_min_size(prev.min + vec2(25.0, 22.0), vec2(74.0, 5.0)),
                    CornerRadius::same(2),
                    Color32::from_rgb(203, 213, 225),
                );
            }
            SwatchKind::System => {
                let half = prev.width() * 0.5;
                p.rect_filled(
                    Rect::from_min_size(prev.min, vec2(half, prev.height())),
                    CornerRadius::same(6),
                    Color32::from_rgb(13, 16, 21),
                );
                p.rect_filled(
                    Rect::from_min_size(pos2(prev.min.x + half, prev.min.y), vec2(half, prev.height())),
                    CornerRadius::same(6),
                    Color32::from_rgb(243, 245, 248),
                );
                p.rect_stroke(
                    prev,
                    CornerRadius::same(6),
                    Stroke::new(1.0_f32, Color32::from_rgb(100, 116, 139)),
                    egui::StrokeKind::Inside,
                );
                p.rect_filled(
                    Rect::from_center_size(prev.center(), vec2(46.0, 7.0)),
                    CornerRadius::same(3),
                    Color32::from_rgb(0, 184, 148),
                );
            }
        }

        p.text(
            pos2(rect.left() + 12.0, rect.top() + 66.0),
            Align2::LEFT_CENTER,
            title,
            FontId::proportional(13.5),
            pal.text_primary,
        );
        p.text(
            pos2(rect.left() + 12.0, rect.top() + 86.0),
            Align2::LEFT_CENTER,
            subtitle,
            FontId::proportional(11.5),
            pal.text_muted,
        );
    }

    resp
}

pub fn pill_badge(ui: &mut Ui, text: &str, bg: Color32, fg: Color32) {
    Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(fg));
        });
}

pub fn progress_bar(ui: &mut Ui, frac: f32, pal: Palette) {
    let desired = vec2(ui.available_width(), 8.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(4), pal.bg_elevated);
        let fill_w = (rect.width() * frac.clamp(0.0, 1.0)).max(6.0);
        let ind = Rect::from_min_size(rect.min, vec2(fill_w.min(rect.width()), rect.height()));
        p.rect_filled(ind, CornerRadius::same(4), pal.accent);
    }
}

pub const LOGO_64_RGBA: &[u8] = include_bytes!("../../assets/rekoav_64.rgba");
pub const LOGO_32_RGBA: &[u8] = include_bytes!("../../assets/rekoav_32.rgba");

/// 32x32 RGBA zümrüt kalkan ikonu (yedek üretici).
pub fn generate_shield_rgba(size: u32, r_col: u8, g_col: u8, b_col: u8) -> Vec<u8> {
    let mut buf = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 + 0.5) / s;
            let ny = (y as f32 + 0.5) / s;
            let dx = (nx - 0.5).abs();
            let inside = if ny < 0.10 || ny > 0.94 {
                false
            } else if ny < 0.24 {
                dx <= 0.36 * ((ny - 0.08) / 0.16).min(1.0) + 0.04
            } else if ny < 0.60 {
                dx <= 0.38 - (ny - 0.24) * 0.08
            } else {
                dx <= (0.35 * (1.0 - (ny - 0.60) / 0.34)).max(0.0)
            };

            if inside {
                // İç tik çizgisi
                let on_leg1 = nx >= 0.29 && nx <= 0.46 && ((ny - (nx + 0.20)).abs() < 0.065);
                let on_leg2 = nx >= 0.44 && nx <= 0.72 && ((ny - (1.08 - nx)).abs() < 0.065);
                let idx = ((y * size + x) * 4) as usize;
                if on_leg1 || on_leg2 {
                    buf[idx] = 255;
                    buf[idx + 1] = 255;
                    buf[idx + 2] = 255;
                    buf[idx + 3] = 255;
                } else {
                    buf[idx] = r_col;
                    buf[idx + 1] = g_col;
                    buf[idx + 2] = b_col;
                    buf[idx + 3] = 255;
                }
            }
        }
    }
    buf
}
