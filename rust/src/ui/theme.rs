use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, Stroke, Visuals};
use std::fs;
use std::sync::Arc;

use crate::infra::settings::AppTheme;
use crate::integration::is_system_light_theme;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub is_dark: bool,
    pub bg_canvas: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_elevated: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_soft: Color32,
    pub accent_border: Color32,
    pub warning: Color32,
    pub warning_soft: Color32,
    pub warning_border: Color32,
    pub danger: Color32,
    pub danger_hover: Color32,
    pub danger_soft: Color32,
    pub danger_border: Color32,
    pub hero_protected_bg: Color32,
    pub hero_warning_bg: Color32,
    pub hero_danger_bg: Color32,
    pub switch_off: Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            bg_canvas: Color32::from_rgb(13, 16, 21),
            bg_sidebar: Color32::from_rgb(18, 22, 29),
            bg_card: Color32::from_rgb(23, 28, 36),
            bg_elevated: Color32::from_rgb(31, 38, 50),
            border: Color32::from_rgb(39, 48, 64),
            border_strong: Color32::from_rgb(56, 69, 92),
            text_primary: Color32::from_rgb(241, 245, 249),
            text_secondary: Color32::from_rgb(148, 163, 184),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(0, 184, 148),
            accent_hover: Color32::from_rgb(0, 212, 170),
            accent_soft: Color32::from_rgb(18, 48, 43),
            accent_border: Color32::from_rgb(29, 87, 76),
            warning: Color32::from_rgb(245, 158, 11),
            warning_soft: Color32::from_rgb(46, 35, 16),
            warning_border: Color32::from_rgb(97, 71, 24),
            danger: Color32::from_rgb(239, 68, 68),
            danger_hover: Color32::from_rgb(248, 113, 113),
            danger_soft: Color32::from_rgb(50, 21, 26),
            danger_border: Color32::from_rgb(107, 35, 45),
            hero_protected_bg: Color32::from_rgb(16, 36, 33),
            hero_warning_bg: Color32::from_rgb(38, 30, 16),
            hero_danger_bg: Color32::from_rgb(43, 19, 24),
            switch_off: Color32::from_rgb(51, 65, 85),
        }
    }

    pub fn light() -> Self {
        Self {
            is_dark: false,
            bg_canvas: Color32::from_rgb(243, 245, 248),
            bg_sidebar: Color32::from_rgb(255, 255, 255),
            bg_card: Color32::from_rgb(255, 255, 255),
            bg_elevated: Color32::from_rgb(237, 241, 246),
            border: Color32::from_rgb(220, 227, 236),
            border_strong: Color32::from_rgb(195, 206, 219),
            text_primary: Color32::from_rgb(15, 23, 42),
            text_secondary: Color32::from_rgb(71, 85, 105),
            text_muted: Color32::from_rgb(100, 116, 139),
            accent: Color32::from_rgb(0, 168, 142),
            accent_hover: Color32::from_rgb(0, 145, 122),
            accent_soft: Color32::from_rgb(228, 247, 243),
            accent_border: Color32::from_rgb(158, 226, 212),
            warning: Color32::from_rgb(217, 119, 6),
            warning_soft: Color32::from_rgb(254, 243, 199),
            warning_border: Color32::from_rgb(243, 201, 105),
            danger: Color32::from_rgb(220, 38, 38),
            danger_hover: Color32::from_rgb(185, 28, 28),
            danger_soft: Color32::from_rgb(254, 226, 226),
            danger_border: Color32::from_rgb(248, 180, 180),
            hero_protected_bg: Color32::from_rgb(233, 249, 245),
            hero_warning_bg: Color32::from_rgb(255, 248, 231),
            hero_danger_bg: Color32::from_rgb(254, 242, 242),
            switch_off: Color32::from_rgb(203, 213, 225),
        }
    }

    pub fn for_theme(theme: AppTheme) -> Self {
        let light = match theme {
            AppTheme::Light => true,
            AppTheme::Dark => false,
            AppTheme::System => is_system_light_theme(),
        };
        if light {
            Self::light()
        } else {
            Self::dark()
        }
    }
}

pub fn install_windows_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    // Windows yerel Segoe UI (tam Türkçe ğ,ü,ş,ı,İ,ö,ç desteği!)
    for candidate in [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
    ] {
        if let Ok(bytes) = fs::read(candidate) {
            fonts
                .font_data
                .insert("segoe_ui".into(), Arc::new(FontData::from_owned(bytes)));
            fonts
                .families
                .entry(FontFamily::Proportional)
                .or_default()
                .insert(0, "segoe_ui".into());
            break;
        }
    }

    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\segoeuib.ttf") {
        fonts
            .font_data
            .insert("segoe_ui_bold".into(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .insert(FontFamily::Name("bold".into()), vec!["segoe_ui_bold".into()]);
    }

    if let Ok(bytes) = fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".into(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".into());
    }

    ctx.set_fonts(fonts);
}

pub fn apply_palette(ctx: &egui::Context, pal: Palette) {
    let mut visuals = if pal.is_dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = pal.bg_canvas;
    visuals.window_fill = pal.bg_card;
    visuals.extreme_bg_color = pal.bg_elevated;
    visuals.faint_bg_color = pal.bg_elevated;
    visuals.override_text_color = Some(pal.text_primary);
    visuals.selection.bg_fill = pal.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);

    visuals.widgets.noninteractive.bg_fill = pal.bg_card;
    visuals.widgets.noninteractive.weak_bg_fill = pal.bg_elevated;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);

    visuals.widgets.inactive.bg_fill = pal.bg_elevated;
    visuals.widgets.inactive.weak_bg_fill = pal.bg_elevated;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);

    visuals.widgets.hovered.bg_fill = pal.bg_elevated;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);

    visuals.widgets.active.bg_fill = pal.accent_soft;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.accent);

    visuals.window_stroke = Stroke::new(1.0_f32, pal.border_strong);

    let mut style = (*ctx.style()).clone();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    style.spacing.scroll.bar_width = 7.0;
    ctx.set_style(style);
}
