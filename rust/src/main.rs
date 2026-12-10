#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{IconData, ViewportBuilder};
use std::env;
use std::path::PathBuf;
use std::sync::Arc;

use reko_av::service::RekoService;
use reko_av::ui::{widgets, RekoApp};

fn main() -> eframe::Result<()> {
    let args: Vec<String> = env::args().collect();
    let initial_scan = parse_scan_arg(&args);
    let start_minimized = args.iter().any(|a| a.eq_ignore_ascii_case("--minimized"));

    let service = RekoService::new();
    service.initialize(true);

    let icon_rgba = widgets::LOGO_64_RGBA.to_vec();
    let mut viewport = ViewportBuilder::default()
        .with_title("RekoAV — Güvenlik Merkezi")
        .with_inner_size([1120.0, 730.0])
        .with_min_inner_size([920.0, 620.0])
        .with_drag_and_drop(true)
        .with_icon(Arc::new(IconData {
            rgba: icon_rgba,
            width: 64,
            height: 64,
        }));

    if start_minimized {
        viewport = viewport.with_visible(false);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let svc_for_ui = service.clone();
    let res = eframe::run_native(
        "RekoAV",
        options,
        Box::new(move |cc| Ok(Box::new(RekoApp::new(cc, svc_for_ui, initial_scan)))),
    );

    service.shutdown();
    res
}

fn parse_scan_arg(args: &[String]) -> Option<PathBuf> {
    for i in 0..args.len().saturating_sub(1) {
        if args[i].eq_ignore_ascii_case("--scan") {
            return Some(PathBuf::from(&args[i + 1]));
        }
    }
    None
}
