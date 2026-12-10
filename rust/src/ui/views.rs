use eframe::egui::{
    self, vec2, Color32, ComboBox, CornerRadius, Frame, Margin, RichText, Stroke, Ui,
};

use crate::engine::database::format_num;
use crate::engine::scanner::ScanType;
use crate::infra::activity::{ActivityLog, EventKind};
use crate::infra::native::{force_delete_file, ForceDeleteOutcome};
use crate::infra::paths::AppPaths;
use crate::infra::settings::{AppLanguage, AppTheme, HeuristicLevel, SettingsStore, ThreatAction};
use crate::integration;
use crate::models::DetectionSource;

use super::i18n::{self, scan_type_label};
use super::widgets::{
    card, danger_button, draw_shield_emblem, pill_badge, primary_button, progress_bar,
    secondary_button, theme_swatch_card, toggle_switch, SwatchKind,
};
use super::{event_badge_color, format_bytes, LogFilter, Page, RekoApp, ReportTab};

// ==================== 1. ANA SAYFA (TARAMA MERKEZİ DAHİL) ====================

pub fn render_home(app: &mut RekoApp, ui: &mut Ui) {
    let pal = app.palette;
    let lang = app.settings.language;
    let tr = i18n::t(lang);
    let rt_on = app.service.file_shield.is_running();
    let beh_on =
        app.service.behavior_monitor.is_running() && app.service.ransomware_guard.is_running();
    let has_threats = !app.detected_threats.is_empty();

    let (hero_bg, hero_border, halo_bg, shield_col, ok_icon, title, sub) = if has_threats {
        (
            pal.hero_danger_bg,
            pal.danger_border,
            pal.danger_soft,
            pal.danger,
            false,
            format!("{} {}", app.detected_threats.len(), tr.hero_threats_suffix),
            tr.hero_threats_sub.to_string(),
        )
    } else if !rt_on || !beh_on {
        (
            pal.hero_warning_bg,
            pal.warning_border,
            pal.warning_soft,
            pal.warning,
            false,
            tr.hero_partial_title.to_string(),
            tr.hero_partial_sub.to_string(),
        )
    } else {
        (
            pal.hero_protected_bg,
            pal.accent_border,
            pal.accent_soft,
            pal.accent,
            true,
            tr.hero_protected_title.to_string(),
            format!(
                "{} {} {}",
                tr.hero_protected_sub_prefix,
                format_num(app.db_summary.total_signatures),
                tr.hero_protected_sub_suffix
            ),
        )
    };

    // Durum Hero Banner
    Frame::new()
        .fill(hero_bg)
        .stroke(Stroke::new(1.0_f32, hero_border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(22, 20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                draw_shield_emblem(ui, 72.0, halo_bg, hero_border, shield_col, ok_icon);
                ui.add_space(14.0);

                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(title)
                            .size(22.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.add_space(3.0);
                    ui.label(RichText::new(sub).size(13.0).color(pal.text_secondary));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        pill_badge(
                            ui,
                            &format!(
                                "{} {} + {} {}",
                                format_num(app.db_summary.total_signatures),
                                tr.word_signatures,
                                app.service.rules.rule_count() + app.service.yara.rule_count(),
                                tr.word_rules
                            ),
                            pal.bg_card,
                            pal.text_secondary,
                        );
                        let last_txt = app
                            .settings
                            .last_scan
                            .map(|t| format!("{} {}", tr.last_scan_prefix, t.format("%d.%m.%Y %H:%M")))
                            .unwrap_or_else(|| tr.last_scan_never.into());
                        pill_badge(ui, &last_txt, pal.bg_card, pal.text_secondary);
                    });
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_enabled_ui(!app.is_scanning, |ui| {
                        ui.vertical(|ui| {
                            if primary_button(ui, tr.btn_quick_scan_start, pal).clicked() {
                                app.start_scan(ScanType::Quick, None);
                            }
                            ui.add_space(6.0);
                            if secondary_button(ui, tr.btn_custom_file_scan, pal).clicked() {
                                if let Some(files) =
                                    rfd::FileDialog::new().set_title(tr.dlg_pick_files).pick_files()
                                {
                                    app.start_scan(ScanType::Custom, Some(files));
                                }
                            }
                        });
                    });
                });
            });
        });

    // Canlı Tarama İlerleme Kartı (aktif veya yeni bitmiş tarama varsa)
    if let Some(ref p) = app.scan_progress {
        ui.add_space(14.0);
        card(ui, pal, |ui| {
            ui.set_width(ui.available_width());
            let st_lbl = scan_type_label(lang, p.scan_type);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    let header = if p.is_completed {
                        if p.was_cancelled {
                            format!("{st_lbl} {}", tr.scan_stopped)
                        } else if p.threats_found == 0 {
                            format!("{st_lbl} {}", tr.scan_done_clean)
                        } else {
                            format!("{st_lbl} — {} {}", p.threats_found, tr.scan_done_threats)
                        }
                    } else if app.service.scanner.is_paused() {
                        format!("{st_lbl} {}", tr.scan_paused)
                    } else {
                        format!("{st_lbl} {}", tr.scan_running)
                    };
                    ui.label(RichText::new(header).size(15.5).strong());
                    let secs = p.elapsed.as_secs_f64().max(0.1);
                    let rate = p.scanned_files as f64 / secs;
                    ui.label(
                        RichText::new(format!(
                            "{} {} ({:.0}{}) · {} {} · {} {} · {:02}:{:02}",
                            format_num(p.scanned_files),
                            tr.scan_files_word,
                            rate,
                            tr.scan_per_sec,
                            format_num(p.skipped_files),
                            tr.scan_skipped_word,
                            p.threats_found,
                            tr.scan_threat_word,
                            p.elapsed.as_secs() / 60,
                            p.elapsed.as_secs() % 60
                        ))
                        .size(12.0)
                        .color(pal.text_secondary),
                    );
                });

                if app.is_scanning {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if danger_button(ui, tr.btn_stop, pal).clicked() {
                            app.service.scanner.cancel();
                        }
                        let pause_lbl = if app.service.scanner.is_paused() {
                            tr.btn_resume
                        } else {
                            tr.btn_pause
                        };
                        if secondary_button(ui, pause_lbl, pal).clicked() {
                            if app.service.scanner.is_paused() {
                                app.service.scanner.resume();
                            } else {
                                app.service.scanner.pause();
                            }
                        }
                    });
                }
            });

            ui.add_space(10.0);
            let frac = if p.is_completed {
                1.0
            } else if p.total_estimated > 0 {
                ((p.scanned_files + p.skipped_files) as f32 / p.total_estimated as f32)
                    .clamp(0.02, 0.99)
            } else {
                ((p.elapsed.as_secs_f32() * 0.35) % 1.0).max(0.15)
            };
            progress_bar(ui, frac, pal);
            ui.add_space(6.0);
            ui.label(
                RichText::new(&p.current_file)
                    .monospace()
                    .size(11.5)
                    .color(pal.text_muted),
            );
        });
    }

    // Tespit Edilen Tehditler (doğrudan Ana Sayfa'da)
    render_detected_threats_block(app, ui);

    ui.add_space(14.0);

    // 2x2 Koruma Kartları
    let col_w = ((ui.available_width() - 14.0) / 2.0).max(260.0);

    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(col_w, 152.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                card(ui, pal, |ui| {
                    ui.set_min_size(vec2(col_w - 34.0, 120.0));
                    ui.label(RichText::new(tr.card_scan_title).size(15.0).strong());
                    ui.label(
                        RichText::new(tr.card_scan_sub)
                            .size(12.0)
                            .color(pal.text_secondary),
                    );
                    ui.add_space(10.0);
                    ui.add_enabled_ui(!app.is_scanning, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if secondary_button(ui, tr.btn_quick, pal).clicked() {
                                app.start_scan(ScanType::Quick, None);
                            }
                            if secondary_button(ui, tr.btn_full_scan, pal).clicked() {
                                app.start_scan(ScanType::Full, None);
                            }
                            if secondary_button(ui, tr.btn_pick_folder, pal).clicked() {
                                if let Some(dir) = rfd::FileDialog::new()
                                    .set_title(tr.dlg_pick_folder)
                                    .pick_folder()
                                {
                                    app.start_scan(ScanType::Custom, Some(vec![dir]));
                                }
                            }
                            if secondary_button(ui, tr.btn_mem_startup, pal).clicked() {
                                app.start_scan(ScanType::MemoryAndStartup, None);
                            }
                        });
                    });
                });
            },
        );

        ui.add_space(4.0);

        ui.allocate_ui_with_layout(
            vec2(col_w, 152.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                card(ui, pal, |ui| {
                    ui.set_min_size(vec2(col_w - 34.0, 120.0));
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(tr.card_rt_title).size(15.0).strong());
                            ui.add_space(2.0);
                            ui.horizontal(|ui| {
                                let status_lbl = match (lang, rt_on) {
                                    (AppLanguage::Turkish, true) => "Etkin",
                                    (AppLanguage::Turkish, false) => "Kapalı",
                                    (AppLanguage::English, true) => "Active",
                                    (AppLanguage::English, false) => "Off",
                                    (AppLanguage::Russian, true) => "Активна",
                                    (AppLanguage::Russian, false) => "Выкл",
                                };
                                pill_badge(
                                    ui,
                                    status_lbl,
                                    if rt_on { pal.accent_soft } else { pal.warning_soft },
                                    if rt_on { pal.accent } else { pal.warning },
                                );
                                ui.label(
                                    RichText::new(if rt_on { tr.card_rt_on } else { tr.card_rt_off })
                                        .size(12.0)
                                        .color(pal.text_secondary),
                                );
                            });
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mut on = app.settings.real_time_protection;
                            if toggle_switch(ui, &mut on, pal).changed() {
                                app.settings.real_time_protection = on;
                                SettingsStore::update(|s| s.real_time_protection = on);
                                app.service.apply_protection_settings();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(tr.card_rt_desc)
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "{} {} {} {}",
                            app.service.file_shield.scanned_count(),
                            tr.card_rt_stats_mid,
                            app.service.file_shield.watched_count(),
                            tr.card_rt_stats_end
                        ))
                        .size(11.5)
                        .color(pal.text_secondary),
                    );
                });
            },
        );
    });

    ui.add_space(10.0);

    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            vec2(col_w, 146.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                card(ui, pal, |ui| {
                    ui.set_min_size(vec2(col_w - 34.0, 114.0));
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(tr.card_beh_title).size(15.0).strong());
                            ui.add_space(2.0);
                            ui.horizontal(|ui| {
                                let status_lbl = match (lang, beh_on) {
                                    (AppLanguage::Turkish, true) => "Etkin",
                                    (AppLanguage::Turkish, false) => "Kapalı",
                                    (AppLanguage::English, true) => "Active",
                                    (AppLanguage::English, false) => "Off",
                                    (AppLanguage::Russian, true) => "Активна",
                                    (AppLanguage::Russian, false) => "Выкл",
                                };
                                pill_badge(
                                    ui,
                                    status_lbl,
                                    if beh_on { pal.accent_soft } else { pal.warning_soft },
                                    if beh_on { pal.accent } else { pal.warning },
                                );
                                ui.label(
                                    RichText::new(if beh_on {
                                        tr.card_beh_on
                                    } else {
                                        tr.card_beh_off
                                    })
                                    .size(12.0)
                                    .color(pal.text_secondary),
                                );
                            });
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let mut on =
                                app.settings.behavior_monitor || app.settings.ransomware_guard;
                            if toggle_switch(ui, &mut on, pal).changed() {
                                app.settings.behavior_monitor = on;
                                app.settings.ransomware_guard = on;
                                SettingsStore::update(|s| {
                                    s.behavior_monitor = on;
                                    s.ransomware_guard = on;
                                });
                                app.service.apply_protection_settings();
                            }
                        });
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(tr.card_beh_desc)
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                    ui.add_space(6.0);
                    if secondary_button(ui, tr.btn_manage_protection, pal).clicked() {
                        app.page = Page::Protection;
                        app.trigger_winsec_refresh();
                    }
                });
            },
        );

        ui.add_space(4.0);

        ui.allocate_ui_with_layout(
            vec2(col_w, 146.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                card(ui, pal, |ui| {
                    ui.set_min_size(vec2(col_w - 34.0, 114.0));
                    ui.label(RichText::new(tr.card_db_title).size(15.0).strong());
                    ui.label(
                        RichText::new(format!(
                            "{} {} {} {}",
                            format_num(app.db_summary.total_signatures),
                            tr.card_db_quarantine_prefix,
                            app.quarantine_items.len(),
                            tr.card_db_quarantine_suffix
                        ))
                        .size(12.0)
                        .color(pal.text_secondary),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if secondary_button(ui, tr.btn_update_now, pal).clicked() {
                            app.start_database_update();
                        }
                        if secondary_button(ui, tr.btn_open_quarantine, pal).clicked() {
                            app.page = Page::Quarantine;
                            app.refresh_lists();
                        }
                    });
                });
            },
        );
    });

    ui.add_space(14.0);

    // Son Etkinlikler
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr.card_recent_title).size(15.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if secondary_button(ui, tr.btn_view_all_reports, pal).clicked() {
                    app.page = Page::Reports;
                    app.refresh_lists();
                }
            });
        });
        ui.add_space(6.0);

        if app.activities.is_empty() {
            ui.label(
                RichText::new(tr.recent_empty)
                    .size(12.5)
                    .color(pal.text_muted),
            );
        } else {
            for entry in app.activities.iter().rev().take(6) {
                ui.separator();
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(r.center(), 4.0, event_badge_color(entry.kind, pal));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(&entry.title)
                                .size(13.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.label(
                            RichText::new(&entry.details)
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(entry.time.format("%d.%m %H:%M:%S").to_string())
                                .size(11.5)
                                .color(pal.text_muted),
                        );
                    });
                });
            }
        }
    });
}

fn render_detected_threats_block(app: &mut RekoApp, ui: &mut Ui) {
    if app.detected_threats.is_empty() {
        return;
    }
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);

    ui.add_space(14.0);
    let mut to_quarantine: Option<usize> = None;
    let mut to_delete: Option<usize> = None;
    let mut to_trust: Option<usize> = None;
    let mut quarantine_all = false;
    let mut delete_all = false;

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} ({})",
                    tr.detected_threats_title,
                    app.detected_threats.len()
                ))
                .size(15.5)
                .strong()
                .color(pal.danger),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, tr.btn_quarantine_all, pal).clicked() {
                    quarantine_all = true;
                }
                if danger_button(ui, tr.btn_delete_all, pal).clicked() {
                    delete_all = true;
                }
            });
        });
        ui.add_space(10.0);

        for (idx, item) in app.detected_threats.iter().enumerate() {
            Frame::new()
                .fill(pal.bg_elevated)
                .stroke(Stroke::new(1.0_f32, pal.danger_border))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let (tname, sev, eng, reasons) = match &item.threat {
                        Some(t) => (
                            t.name.as_str(),
                            t.severity_text(),
                            t.engine_text(),
                            t.reasons.join(" · "),
                        ),
                        None => (tr.fallback_malware, tr.fallback_high, "RekoAV", String::new()),
                    };

                    ui.horizontal(|ui| {
                        pill_badge(ui, &sev.to_uppercase(), pal.danger_soft, pal.danger);
                        ui.label(
                            RichText::new(tname)
                                .size(13.5)
                                .strong()
                                .color(pal.text_primary),
                        );
                        ui.label(RichText::new(eng).size(11.5).color(pal.accent));
                    });
                    ui.label(
                        RichText::new(&item.path)
                            .monospace()
                            .size(11.5)
                            .color(pal.text_secondary),
                    );
                    if !reasons.is_empty() {
                        ui.label(RichText::new(reasons).size(11.5).color(pal.text_muted));
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary_button(ui, tr.btn_quarantine, pal).clicked() {
                            to_quarantine = Some(idx);
                        }
                        if danger_button(ui, tr.btn_delete_perm, pal).clicked() {
                            to_delete = Some(idx);
                        }
                        if secondary_button(ui, tr.btn_trust, pal).clicked() {
                            to_trust = Some(idx);
                        }
                    });
                });
            ui.add_space(6.0);
        }
    });

    if quarantine_all {
        let mut kept = Vec::new();
        let mut moved = 0usize;
        for item in app.detected_threats.drain(..) {
            if app
                .service
                .quarantine
                .quarantine_file(&item, DetectionSource::OnDemandScan)
                .is_ok()
            {
                moved += 1;
            } else {
                kept.push(item);
            }
        }
        app.detected_threats = kept;
        app.refresh_lists();
        app.set_banner(format!("{moved} — {}", tr.msg_quarantined));
    } else if delete_all {
        let mut kept = Vec::new();
        let mut deleted = 0usize;
        let mut scheduled = 0usize;
        let mut needs_admin_any = false;
        for item in app.detected_threats.drain(..) {
            let p = std::path::Path::new(&item.path);
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let tname = item
                .threat
                .as_ref()
                .map(|t| t.name.clone())
                .unwrap_or_default();
            match force_delete_file(p) {
                ForceDeleteOutcome::Deleted => {
                    ActivityLog::add(
                        EventKind::Quarantine,
                        format!("Kalıcı Silindi: {fname}"),
                        tname.clone(),
                        Some(item.path.clone()),
                        Some(tname),
                    );
                    deleted += 1;
                }
                ForceDeleteOutcome::ScheduledOnReboot(_) => {
                    ActivityLog::add(
                        EventKind::Quarantine,
                        format!("Yeniden Başlatmada Silinecek: {fname}"),
                        format!("{tname} (dosya kullanımda)"),
                        Some(item.path.clone()),
                        Some(tname),
                    );
                    scheduled += 1;
                }
                ForceDeleteOutcome::Failed {
                    reason,
                    needs_admin,
                } => {
                    needs_admin_any |= needs_admin;
                    ActivityLog::add(
                        EventKind::Error,
                        format!("Silinemedi: {fname}"),
                        reason,
                        Some(item.path.clone()),
                        Some(tname),
                    );
                    kept.push(item);
                }
            }
        }
        let failed = kept.len();
        app.detected_threats = kept;
        app.refresh_lists();
        if failed == 0 && scheduled == 0 {
            app.set_banner(format!("{} {deleted}", tr.msg_deleted_perm));
        } else if failed == 0 {
            app.set_banner(format!(
                "{} {deleted} ({scheduled} {})",
                tr.msg_deleted_perm, tr.msg_scheduled_reboot
            ));
        } else if needs_admin_any {
            app.set_banner(format!(
                "{}: {failed} — {}",
                tr.msg_delete_failed, tr.msg_delete_admin
            ));
        } else {
            app.set_banner(format!("{}: {failed}", tr.msg_delete_failed));
        }
    } else if let Some(i) = to_quarantine {
        let item = app.detected_threats[i].clone();
        match app
            .service
            .quarantine
            .quarantine_file(&item, DetectionSource::OnDemandScan)
        {
            Ok(_) => {
                app.detected_threats.remove(i);
                app.refresh_lists();
                app.set_banner(tr.msg_quarantined);
            }
            Err(e) => app.set_banner(format!("{} {e}", tr.msg_quar_err)),
        }
    } else if let Some(i) = to_delete {
        let item = app.detected_threats[i].clone();
        let p = std::path::Path::new(&item.path);
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let tname = item
            .threat
            .as_ref()
            .map(|t| t.name.clone())
            .unwrap_or_default();
        match force_delete_file(p) {
            ForceDeleteOutcome::Deleted => {
                ActivityLog::add(
                    EventKind::Quarantine,
                    format!("Kalıcı Silindi: {fname}"),
                    tname.clone(),
                    Some(item.path.clone()),
                    Some(tname),
                );
                app.detected_threats.remove(i);
                app.refresh_lists();
                app.set_banner(format!("{} {fname}", tr.msg_deleted_perm));
            }
            ForceDeleteOutcome::ScheduledOnReboot(_) => {
                ActivityLog::add(
                    EventKind::Quarantine,
                    format!("Yeniden Başlatmada Silinecek: {fname}"),
                    format!("{tname} (dosya kilitli olduğu için yeniden başlatmada silinecek)"),
                    Some(item.path.clone()),
                    Some(tname),
                );
                app.detected_threats.remove(i);
                app.refresh_lists();
                app.set_banner(format!("{fname} {}", tr.msg_scheduled_reboot));
            }
            ForceDeleteOutcome::Failed {
                reason,
                needs_admin,
            } => {
                ActivityLog::add(
                    EventKind::Error,
                    format!("Silinemedi: {fname}"),
                    reason.clone(),
                    Some(item.path.clone()),
                    Some(tname),
                );
                app.refresh_lists();
                if needs_admin {
                    app.set_banner(format!(
                        "{} ({fname}): {} ({reason})",
                        tr.msg_delete_failed, tr.msg_delete_admin
                    ));
                } else {
                    app.set_banner(format!("{} ({fname}): {reason}", tr.msg_delete_failed));
                }
            }
        }
    } else if let Some(i) = to_trust {
        let item = app.detected_threats.remove(i);
        SettingsStore::update(|s| {
            if let Some(ref h) = item.sha256 {
                s.trusted_hashes.push(h.clone());
            }
            if !s
                .exclusions
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&item.path))
            {
                s.exclusions.push(item.path.clone());
            }
        });
        app.refresh_lists();
        app.set_banner(tr.msg_trusted);
    }
}

// ==================== 2. KORUMA ====================

pub fn render_protection(app: &mut RekoApp, ui: &mut Ui) {
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);
    ui.label(RichText::new(tr.prot_title).size(22.0).strong());
    ui.label(
        RichText::new(tr.prot_sub)
            .size(13.0)
            .color(pal.text_secondary),
    );
    ui.add_space(14.0);

    let mut changed = false;

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_rt_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_rt_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.real_time_protection, pal).changed() {
                    changed = true;
                }
            });
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_beh_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_beh_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.behavior_monitor, pal).changed() {
                    changed = true;
                }
            });
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_ran_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_ran_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.ransomware_guard, pal).changed() {
                    changed = true;
                }
            });
        });
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr.prot_ran_kill)
                    .size(12.5)
                    .color(pal.text_secondary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.kill_ransomware_suspects, pal).changed() {
                    changed = true;
                }
            });
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_net_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_net_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.network_guard, pal).changed() {
                    changed = true;
                }
            });
        });
        ui.add_space(6.0);
        ui.separator();
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} ({} C2 IP)",
                    tr.prot_net_kill,
                    format_num(app.cloud_stats.feodo_c2_ips as u64)
                ))
                .size(12.5)
                .color(pal.text_secondary),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.kill_c2_processes, pal).changed() {
                    changed = true;
                }
            });
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_yara_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_yara_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.yara_engine, pal).changed() {
                    changed = true;
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            pill_badge(
                ui,
                &format!("{} {}", app.service.yara.rule_count(), tr.word_rules),
                pal.accent_soft,
                pal.accent,
            );
            if secondary_button(ui, tr.btn_open_yara_dir, pal).clicked() {
                integration::open_folder_in_explorer(&AppPaths::get().yara_rules_dir);
            }
            if secondary_button(ui, tr.btn_reload_yara, pal).clicked() {
                app.service.yara.reload();
                app.set_banner(format!(
                    "YARA-X: {} {} ({} .yar)",
                    app.service.yara.rule_count(),
                    tr.word_rules,
                    app.service.yara.custom_file_count()
                ));
            }
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_cloud_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_cloud_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.cloud_intel, pal).changed() {
                    changed = true;
                }
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            pill_badge(
                ui,
                &format!(
                    "MalwareBazaar: {} SHA-256",
                    format_num(app.cloud_stats.malwarebazaar_hashes as u64)
                ),
                pal.bg_elevated,
                pal.text_secondary,
            );
            pill_badge(
                ui,
                &format!(
                    "Feodo C2: {} IP",
                    format_num(app.cloud_stats.feodo_c2_ips as u64)
                ),
                pal.bg_elevated,
                pal.text_secondary,
            );
        });
    });
    ui.add_space(10.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.prot_heur_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.prot_heur_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = |h: HeuristicLevel| match h {
                    HeuristicLevel::Off => tr.heur_off,
                    HeuristicLevel::Low => tr.heur_low,
                    HeuristicLevel::Medium => tr.heur_med,
                    HeuristicLevel::High => tr.heur_high,
                };
                ComboBox::from_id_salt("heur_combo")
                    .selected_text(lbl(app.settings.heuristics))
                    .width(195.0)
                    .show_ui(ui, |ui| {
                        for opt in [
                            HeuristicLevel::Off,
                            HeuristicLevel::Low,
                            HeuristicLevel::Medium,
                            HeuristicLevel::High,
                        ] {
                            if ui
                                .selectable_value(&mut app.settings.heuristics, opt, lbl(opt))
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
            });
        });
    });

    if changed {
        let snap = app.settings.clone();
        SettingsStore::update(|s| {
            s.real_time_protection = snap.real_time_protection;
            s.behavior_monitor = snap.behavior_monitor;
            s.ransomware_guard = snap.ransomware_guard;
            s.kill_ransomware_suspects = snap.kill_ransomware_suspects;
            s.network_guard = snap.network_guard;
            s.kill_c2_processes = snap.kill_c2_processes;
            s.yara_engine = snap.yara_engine;
            s.cloud_intel = snap.cloud_intel;
            s.heuristics = snap.heuristics;
        });
        app.service.apply_protection_settings();
    }

    ui.add_space(14.0);

    // Windows Güvenliği / Defender Paneli
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr.prot_winsec_title).size(15.0).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, tr.btn_open_winsec, pal).clicked() {
                    integration::open_windows_defender_settings();
                }
                if secondary_button(ui, tr.btn_refresh, pal).clicked() {
                    app.trigger_winsec_refresh();
                }
            });
        });
        ui.add_space(6.0);
        let line = app
            .win_sec
            .as_ref()
            .map(|w| w.summary_line.as_str())
            .unwrap_or(tr.checking);
        ui.label(RichText::new(line).size(13.0).color(pal.text_primary));
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr.prot_winsec_note)
                .size(12.0)
                .color(pal.text_muted),
        );
    });
}

// ==================== 3. KARANTİNA ====================

pub fn render_quarantine(app: &mut RekoApp, ui: &mut Ui) {
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(tr.quar_title).size(22.0).strong());
            ui.label(
                RichText::new(tr.quar_sub)
                    .size(13.0)
                    .color(pal.text_secondary),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add_enabled_ui(!app.quarantine_items.is_empty(), |ui| {
                if danger_button(ui, tr.btn_delete_all, pal).clicked() {
                    let n = app.service.quarantine.clear_all();
                    app.refresh_lists();
                    app.set_banner(format!("{n} — {}", tr.msg_quar_deleted));
                }
            });
        });
    });
    ui.add_space(14.0);

    if app.quarantine_items.is_empty() {
        card(ui, pal, |ui| {
            ui.set_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.add_space(16.0);
                draw_shield_emblem(ui, 56.0, pal.accent_soft, pal.accent_border, pal.accent, true);
                ui.add_space(10.0);
                ui.label(RichText::new(tr.quar_empty_title).size(16.0).strong());
                ui.label(
                    RichText::new(tr.quar_empty_sub)
                        .size(12.5)
                        .color(pal.text_secondary),
                );
                ui.add_space(16.0);
            });
        });
        return;
    }

    let mut restore_id: Option<String> = None;
    let mut delete_id: Option<String> = None;

    for item in &app.quarantine_items {
        card(ui, pal, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(&item.file_name).size(14.5).strong());
                pill_badge(ui, &item.threat_name, pal.danger_soft, pal.danger);
            });
            ui.label(
                RichText::new(&item.original_path)
                    .monospace()
                    .size(11.5)
                    .color(pal.text_secondary),
            );
            ui.label(
                RichText::new(format!(
                    "{} · {} · {}",
                    item.engine,
                    format_bytes(item.original_size),
                    item.quarantined_at.format("%d.%m.%Y %H:%M")
                ))
                .size(11.5)
                .color(pal.text_muted),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if secondary_button(ui, tr.btn_restore_trust, pal).clicked() {
                    restore_id = Some(item.id.clone());
                }
                if danger_button(ui, tr.btn_delete_perm, pal).clicked() {
                    delete_id = Some(item.id.clone());
                }
            });
        });
        ui.add_space(8.0);
    }

    if let Some(id) = restore_id {
        match app.service.quarantine.restore(&id, true) {
            Ok(p) => {
                app.refresh_lists();
                app.set_banner(format!("{} {}", tr.msg_restore_ok, p.display()));
            }
            Err(e) => app.set_banner(format!("{} {e}", tr.msg_restore_err)),
        }
    } else if let Some(id) = delete_id {
        let _ = app.service.quarantine.delete_permanently(&id);
        app.refresh_lists();
        app.set_banner(tr.msg_quar_deleted);
    }
}

// ==================== 4. RAPORLAR & BAŞLANGIÇ ====================

pub fn render_reports(app: &mut RekoApp, ui: &mut Ui) {
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(tr.rep_title).size(22.0).strong());
            ui.label(
                RichText::new(tr.rep_sub)
                    .size(13.0)
                    .color(pal.text_secondary),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if filter_chip(ui, tr.tab_startup, app.report_tab == ReportTab::StartupAudit, pal)
                .clicked()
            {
                app.report_tab = ReportTab::StartupAudit;
                if app.startup_entries.is_empty() {
                    app.trigger_startup_audit();
                }
            }
            if filter_chip(ui, tr.tab_activity, app.report_tab == ReportTab::ActivityLog, pal)
                .clicked()
            {
                app.report_tab = ReportTab::ActivityLog;
                app.refresh_lists();
            }
        });
    });
    ui.add_space(12.0);

    match app.report_tab {
        ReportTab::ActivityLog => {
            ui.horizontal(|ui| {
                for (lbl, f) in [
                    (tr.filt_all, LogFilter::All),
                    (tr.filt_detection, LogFilter::Detection),
                    (tr.filt_scan, LogFilter::Scan),
                    (tr.filt_protection, LogFilter::Protection),
                    (tr.filt_quarantine, LogFilter::Quarantine),
                    (tr.filt_update, LogFilter::Update),
                ] {
                    if filter_chip(ui, lbl, app.log_filter == f, pal).clicked() {
                        app.log_filter = f;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if secondary_button(ui, tr.btn_clear_log, pal).clicked() {
                        ActivityLog::clear();
                        app.activities.clear();
                    }
                });
            });
            ui.add_space(10.0);

            card(ui, pal, |ui| {
                ui.set_width(ui.available_width());
                let filtered: Vec<_> = app
                    .activities
                    .iter()
                    .rev()
                    .filter(|e| match app.log_filter {
                        LogFilter::All => true,
                        LogFilter::Detection => e.kind == EventKind::Detection,
                        LogFilter::Scan => e.kind == EventKind::Scan,
                        LogFilter::Protection => e.kind == EventKind::Protection,
                        LogFilter::Quarantine => e.kind == EventKind::Quarantine,
                        LogFilter::Update => e.kind == EventKind::Update,
                    })
                    .take(150)
                    .collect();

                if filtered.is_empty() {
                    ui.label(
                        RichText::new(tr.rep_empty_filter)
                            .size(12.5)
                            .color(pal.text_muted),
                    );
                } else {
                    for (i, entry) in filtered.iter().enumerate() {
                        if i > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            let (r, _) =
                                ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                            ui.painter().circle_filled(
                                r.center(),
                                4.0,
                                event_badge_color(entry.kind, pal),
                            );
                            ui.vertical(|ui| {
                                ui.label(RichText::new(&entry.title).size(13.0).strong());
                                ui.label(
                                    RichText::new(&entry.details)
                                        .size(12.0)
                                        .color(pal.text_secondary),
                                );
                                if let Some(ref p) = entry.path {
                                    ui.label(
                                        RichText::new(p)
                                            .monospace()
                                            .size(11.0)
                                            .color(pal.text_muted),
                                    );
                                }
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                                ui.label(
                                    RichText::new(entry.time.format("%d.%m %H:%M:%S").to_string())
                                        .size(11.5)
                                        .color(pal.text_muted),
                                );
                            });
                        });
                    }
                }
            });
        }
        ReportTab::StartupAudit => {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr.startup_desc)
                        .size(12.5)
                        .color(pal.text_secondary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if primary_button(ui, tr.btn_scan_startup, pal).clicked() {
                        app.start_scan(ScanType::MemoryAndStartup, None);
                    }
                    if secondary_button(ui, tr.btn_refresh, pal).clicked() {
                        app.trigger_startup_audit();
                    }
                });
            });
            ui.add_space(10.0);

            card(ui, pal, |ui| {
                ui.set_width(ui.available_width());
                if app.startup_loading {
                    ui.label(RichText::new(tr.startup_loading).color(pal.text_secondary));
                } else if app.startup_entries.is_empty() {
                    ui.label(RichText::new(tr.startup_empty).color(pal.text_muted));
                } else {
                    for (i, item) in app.startup_entries.iter().enumerate() {
                        if i > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&item.name).size(13.5).strong());
                                    pill_badge(ui, &item.location, pal.bg_elevated, pal.text_muted);
                                });
                                ui.label(
                                    RichText::new(&item.command)
                                        .monospace()
                                        .size(11.0)
                                        .color(pal.text_secondary),
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if item.is_signed {
                                    let lbl = format!(
                                        "{} ({})",
                                        tr.badge_signed,
                                        item.publisher.as_deref().unwrap_or(tr.badge_verified)
                                    );
                                    pill_badge(ui, &lbl, pal.accent_soft, pal.accent);
                                } else {
                                    pill_badge(
                                        ui,
                                        tr.badge_unsigned,
                                        pal.warning_soft,
                                        pal.warning,
                                    );
                                }
                            });
                        });
                    }
                }
            });
        }
    }
}

// ==================== 5. VERİTABANI GÜNCELLEME ====================

pub fn render_update(app: &mut RekoApp, ui: &mut Ui) {
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);
    ui.label(RichText::new(tr.db_title).size(22.0).strong());
    ui.label(
        RichText::new(tr.db_sub)
            .size(13.0)
            .color(pal.text_secondary),
    );
    ui.add_space(14.0);

    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        format_num(app.db_summary.total_signatures),
                        tr.db_active_sigs
                    ))
                    .size(20.0)
                    .strong()
                    .color(pal.accent),
                );
                let last_upd = app
                    .settings
                    .last_update
                    .map(|t| t.format("%d.%m.%Y %H:%M").to_string())
                    .unwrap_or_else(|| tr.db_bundled.into());
                let build_dt = app
                    .db_summary
                    .latest_build_utc
                    .map(|t| {
                        t.with_timezone(&chrono::Local)
                            .format("%d.%m.%Y %H:%M")
                            .to_string()
                    })
                    .unwrap_or_else(|| "-".into());
                ui.label(
                    RichText::new(format!(
                        "{} {last_upd} · {} {build_dt}",
                        tr.db_last_check, tr.db_date
                    ))
                    .size(12.5)
                    .color(pal.text_secondary),
                );
                let st = app.service.clam.status();
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} {} {} (v{})",
                        tr.db_engine_prefix,
                        st.engine_version.as_deref().unwrap_or(&st.message),
                        tr.db_rules_prefix,
                        app.service.rules.rule_count(),
                        tr.word_rule,
                        app.service.rules.version()
                    ))
                    .size(12.0)
                    .color(pal.text_muted),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled_ui(!app.is_updating, |ui| {
                    let lbl = if app.is_updating {
                        tr.btn_updating
                    } else {
                        tr.btn_update_now
                    };
                    if primary_button(ui, lbl, pal).clicked() {
                        app.start_database_update();
                    }
                });
            });
        });
    });

    ui.add_space(12.0);

    // Modül kartları
    ui.horizontal_wrapped(|ui| {
        for f in &app.db_summary.files {
            card(ui, pal, |ui| {
                ui.set_min_width(195.0);
                ui.label(RichText::new(&f.file_name).size(13.5).strong());
                ui.label(
                    RichText::new(format!("{} {}", format_num(f.signatures), tr.word_signatures))
                        .size(12.5)
                        .strong()
                        .color(pal.accent),
                );
                ui.label(
                    RichText::new(format!(
                        "{} v{} · {}",
                        tr.db_version_prefix,
                        f.version,
                        f.build_time_utc
                            .map(|t| t
                                .with_timezone(&chrono::Local)
                                .format("%d.%m.%Y")
                                .to_string())
                            .unwrap_or_else(|| "-".into())
                    ))
                    .size(11.5)
                    .color(pal.text_muted),
                );
            });
        }
        card(ui, pal, |ui| {
            ui.set_min_width(195.0);
            ui.label(RichText::new("reko-rules.json").size(13.5).strong());
            ui.label(
                RichText::new(format!("{} {}", app.service.rules.rule_count(), tr.word_rule))
                    .size(12.5)
                    .strong()
                    .color(pal.accent),
            );
            ui.label(
                RichText::new(format!(
                    "{} {} · Patterns + PE",
                    tr.db_version_prefix,
                    app.service.rules.version()
                ))
                .size(11.5)
                .color(pal.text_muted),
            );
        });
        card(ui, pal, |ui| {
            ui.set_min_width(195.0);
            ui.label(RichText::new("YARA-X Engine").size(13.5).strong());
            ui.label(
                RichText::new(format!("{} {}", app.service.yara.rule_count(), tr.word_rule))
                    .size(12.5)
                    .strong()
                    .color(pal.accent),
            );
            ui.label(
                RichText::new(format!(
                    "reko-yara.yar + {} custom",
                    app.service.yara.custom_file_count()
                ))
                .size(11.5)
                .color(pal.text_muted),
            );
        });
        card(ui, pal, |ui| {
            ui.set_min_width(195.0);
            ui.label(RichText::new("abuse.ch Cloud Feeds").size(13.5).strong());
            ui.label(
                RichText::new(format!(
                    "{} SHA-256 · {} C2 IP",
                    format_num(app.cloud_stats.malwarebazaar_hashes as u64),
                    format_num(app.cloud_stats.feodo_c2_ips as u64)
                ))
                .size(12.5)
                .strong()
                .color(pal.accent),
            );
            let sync_dt = app
                .cloud_stats
                .last_feed_sync
                .map(|t| t.format("%d.%m.%Y %H:%M").to_string())
                .unwrap_or_else(|| "-".into());
            ui.label(
                RichText::new(format!("MalwareBazaar & Feodo · {sync_dt}"))
                    .size(11.5)
                    .color(pal.text_muted),
            );
        });
    });

    ui.add_space(12.0);

    // Canlı konsol çıktısı
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.db_log_title).size(14.0).strong());
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(200.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut app.update_console)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .interactive(false),
                );
            });
    });
}

// ==================== 6. AYARLAR ====================

pub fn render_settings(app: &mut RekoApp, ui: &mut Ui, ctx: &egui::Context) {
    let pal = app.palette;
    let tr = i18n::t(app.settings.language);
    ui.label(RichText::new(tr.set_title).size(22.0).strong());
    ui.label(
        RichText::new(tr.set_sub)
            .size(13.0)
            .color(pal.text_secondary),
    );
    ui.add_space(14.0);

    // DİL SEÇİMİ (TÜRKÇE / ENGLISH / РУССКИЙ)
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.set_lang_title).size(15.5).strong());
        ui.label(
            RichText::new(tr.set_lang_sub)
                .size(12.0)
                .color(pal.text_secondary),
        );
        ui.add_space(10.0);

        ui.horizontal(|ui| {
            for (lang_opt, label, code) in [
                (AppLanguage::Turkish, "Türkçe", "TR"),
                (AppLanguage::English, "English", "EN"),
                (AppLanguage::Russian, "Русский", "RU"),
            ] {
                let active = app.settings.language == lang_opt;
                let btn = egui::Button::new(
                    RichText::new(format!("{code}  ·  {label}"))
                        .size(13.0)
                        .strong()
                        .color(if active {
                            Color32::WHITE
                        } else {
                            pal.text_primary
                        }),
                )
                .fill(if active { pal.accent } else { pal.bg_elevated })
                .stroke(Stroke::new(
                    if active { 1.5_f32 } else { 1.0_f32 },
                    if active { pal.accent } else { pal.border },
                ))
                .corner_radius(CornerRadius::same(8))
                .min_size(vec2(138.0, 36.0));
                if ui.add(btn).clicked() && !active {
                    app.apply_language_now(lang_opt);
                }
            }
        });
    });

    ui.add_space(12.0);

    // GÖRÜNÜM VE TEMA (SİYAH / BEYAZ / SİSTEM)
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.set_theme_title).size(15.5).strong());
        ui.label(
            RichText::new(tr.set_theme_sub)
                .size(12.0)
                .color(pal.text_secondary),
        );
        ui.add_space(12.0);

        let w = ((ui.available_width() - 20.0) / 3.0).max(160.0);
        ui.horizontal(|ui| {
            ui.allocate_ui_with_layout(
                vec2(w, 108.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    if theme_swatch_card(
                        ui,
                        tr.theme_dark_title,
                        tr.theme_dark_sub,
                        app.settings.theme == AppTheme::Dark,
                        SwatchKind::Dark,
                        pal,
                    )
                    .clicked()
                    {
                        app.apply_theme_now(ctx, AppTheme::Dark);
                    }
                },
            );
            ui.allocate_ui_with_layout(
                vec2(w, 108.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    if theme_swatch_card(
                        ui,
                        tr.theme_light_title,
                        tr.theme_light_sub,
                        app.settings.theme == AppTheme::Light,
                        SwatchKind::Light,
                        pal,
                    )
                    .clicked()
                    {
                        app.apply_theme_now(ctx, AppTheme::Light);
                    }
                },
            );
            ui.allocate_ui_with_layout(
                vec2(w, 108.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    if theme_swatch_card(
                        ui,
                        tr.theme_sys_title,
                        tr.theme_sys_sub,
                        app.settings.theme == AppTheme::System,
                        SwatchKind::System,
                        pal,
                    )
                    .clicked()
                    {
                        app.apply_theme_now(ctx, AppTheme::System);
                    }
                },
            );
        });
    });

    ui.add_space(12.0);

    // TEHDİT & MOTOR AYARLARI
    let mut dirty = false;
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.set_engine_title).size(15.5).strong());
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.set_auto_action_title).size(13.5));
                ui.label(
                    RichText::new(tr.set_auto_action_sub)
                        .size(11.5)
                        .color(pal.text_muted),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let lbl = |a: ThreatAction| match a {
                    ThreatAction::Quarantine => tr.action_quarantine,
                    ThreatAction::Ask => tr.action_ask,
                    ThreatAction::ReportOnly => tr.action_report,
                };
                ComboBox::from_id_salt("auto_action_combo")
                    .selected_text(lbl(app.settings.auto_action))
                    .width(210.0)
                    .show_ui(ui, |ui| {
                        for opt in [
                            ThreatAction::Quarantine,
                            ThreatAction::Ask,
                            ThreatAction::ReportOnly,
                        ] {
                            if ui
                                .selectable_value(&mut app.settings.auto_action, opt, lbl(opt))
                                .changed()
                            {
                                dirty = true;
                            }
                        }
                    });
            });
        });

        ui.separator();
        dirty |= setting_toggle_row(
            ui,
            tr.set_archives_title,
            tr.set_archives_sub,
            &mut app.settings.scan_archives,
            pal,
        );
        dirty |= setting_toggle_row(
            ui,
            tr.set_pua_title,
            tr.set_pua_sub,
            &mut app.settings.detect_pua,
            pal,
        );

        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.set_cache_title).size(13.5));
                ui.label(
                    RichText::new(tr.set_cache_sub)
                        .size(11.5)
                        .color(pal.text_muted),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if toggle_switch(ui, &mut app.settings.use_scan_cache, pal).changed() {
                    dirty = true;
                }
                if secondary_button(ui, tr.btn_clear_cache, pal).clicked() {
                    app.service.cache.clear();
                    app.set_banner(tr.msg_cache_cleared);
                }
            });
        });
    });

    ui.add_space(12.0);

    // WİNDOWS ENTEGRASYONU
    let mut win_dirty = false;
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.set_win_title).size(15.5).strong());
        ui.add_space(8.0);

        if setting_toggle_row(
            ui,
            tr.set_startup_title,
            tr.set_startup_sub,
            &mut app.settings.start_with_windows,
            pal,
        ) {
            dirty = true;
            win_dirty = true;
        }
        if setting_toggle_row(
            ui,
            tr.set_ctx_title,
            tr.set_ctx_sub,
            &mut app.settings.context_menu,
            pal,
        ) {
            dirty = true;
            win_dirty = true;
        }
        dirty |= setting_toggle_row(
            ui,
            tr.set_tray_title,
            tr.set_tray_sub,
            &mut app.settings.minimize_to_tray,
            pal,
        );
        dirty |= setting_toggle_row(
            ui,
            tr.set_notif_title,
            tr.set_notif_sub,
            &mut app.settings.notifications,
            pal,
        );
    });

    if dirty {
        let snap = app.settings.clone();
        SettingsStore::update(|s| *s = snap);
        if win_dirty {
            app.service.apply_windows_integration();
        }
    }

    ui.add_space(12.0);

    // HARİÇ TUTULANLAR
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(tr.set_excl_title).size(15.5).strong());
        ui.label(
            RichText::new(tr.set_excl_sub)
                .size(12.0)
                .color(pal.text_secondary),
        );
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut app.exclusion_input)
                    .hint_text(tr.set_excl_hint)
                    .desired_width((ui.available_width() - 210.0).max(160.0)),
            );
            if secondary_button(ui, tr.btn_pick_folder, pal).clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    app.exclusion_input = dir.to_string_lossy().to_string();
                }
            }
            if primary_button(ui, tr.btn_add, pal).clicked() {
                let val = app.exclusion_input.trim().to_string();
                if !val.is_empty() {
                    SettingsStore::update(|s| {
                        if !s.exclusions.iter().any(|x| x.eq_ignore_ascii_case(&val)) {
                            s.exclusions.push(val.clone());
                        }
                    });
                    app.settings = SettingsStore::snapshot();
                    app.exclusion_input.clear();
                }
            }
        });

        if !app.settings.exclusions.is_empty() {
            ui.add_space(8.0);
            let mut remove_val: Option<String> = None;
            for ex in &app.settings.exclusions {
                Frame::new()
                    .fill(pal.bg_elevated)
                    .corner_radius(CornerRadius::same(6))
                    .inner_margin(Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(ex).monospace().size(12.0));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if secondary_button(ui, tr.btn_remove, pal).clicked() {
                                        remove_val = Some(ex.clone());
                                    }
                                },
                            );
                        });
                    });
            }
            if let Some(rm) = remove_val {
                SettingsStore::update(|s| s.exclusions.retain(|x| !x.eq_ignore_ascii_case(&rm)));
                app.settings = SettingsStore::snapshot();
            }
        }
    });

    ui.add_space(12.0);

    // VIRUSTOTAL BULUT HASH SORGUSU (DPAPI)
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr.set_vt_title).size(15.5).strong());
            if app.vt_has_key {
                pill_badge(ui, tr.vt_key_saved, pal.accent_soft, pal.accent);
            }
        });
        ui.label(
            RichText::new(tr.set_vt_sub)
                .size(12.0)
                .color(pal.text_secondary),
        );
        ui.add_space(8.0);

        if setting_toggle_row(
            ui,
            tr.set_vt_toggle,
            tr.set_vt_toggle_sub,
            &mut app.settings.virustotal_enabled,
            pal,
        ) {
            let on = app.settings.virustotal_enabled;
            SettingsStore::update(|s| s.virustotal_enabled = on);
        }

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut app.vt_key_input)
                    .password(true)
                    .hint_text(tr.set_vt_hint)
                    .desired_width((ui.available_width() - 320.0).max(160.0)),
            );
            if primary_button(ui, tr.btn_save_key, pal).clicked() {
                let k = app.vt_key_input.trim().to_string();
                if !k.is_empty() && SettingsStore::save_vt_api_key(&k) {
                    app.vt_has_key = true;
                    app.vt_key_input.clear();
                    app.settings.virustotal_enabled = true;
                    SettingsStore::update(|s| s.virustotal_enabled = true);
                    app.set_banner(tr.vt_key_saved);
                }
            }
            ui.add_enabled_ui(!app.vt_testing, |ui| {
                if secondary_button(ui, tr.btn_test_vt, pal).clicked() {
                    let key_to_test = if !app.vt_key_input.trim().is_empty() {
                        Some(app.vt_key_input.trim().to_string())
                    } else {
                        SettingsStore::load_vt_api_key()
                    };
                    if let Some(k) = key_to_test {
                        app.trigger_vt_key_test(k);
                    } else {
                        app.set_banner("VirusTotal hatası: Önce API anahtarı girin.");
                    }
                }
            });
            if app.vt_has_key && danger_button(ui, tr.btn_clear_key, pal).clicked() {
                let _ = SettingsStore::save_vt_api_key("");
                app.vt_has_key = false;
                app.settings.virustotal_enabled = false;
                SettingsStore::update(|s| s.virustotal_enabled = false);
            }
        });
    });

    ui.add_space(12.0);

    // GÜVENLİ EICAR TESTİ
    card(ui, pal, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr.set_eicar_title).size(15.0).strong());
                ui.label(
                    RichText::new(tr.set_eicar_sub)
                        .size(12.0)
                        .color(pal.text_secondary),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if secondary_button(ui, tr.btn_run_eicar, pal).clicked() {
                    app.run_eicar_self_test();
                }
            });
        });
    });
}

fn setting_toggle_row(
    ui: &mut Ui,
    title: &str,
    sub: &str,
    value: &mut bool,
    pal: super::theme::Palette,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(13.5));
            ui.label(RichText::new(sub).size(11.5).color(pal.text_muted));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if toggle_switch(ui, value, pal).changed() {
                changed = true;
            }
        });
    });
    ui.add_space(6.0);
    changed
}

fn filter_chip(
    ui: &mut Ui,
    label: &str,
    active: bool,
    pal: super::theme::Palette,
) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(12.0)
            .color(if active {
                Color32::WHITE
            } else {
                pal.text_secondary
            }),
    )
    .fill(if active { pal.accent } else { pal.bg_elevated })
    .stroke(Stroke::new(
        1.0_f32,
        if active { pal.accent } else { pal.border },
    ))
    .corner_radius(CornerRadius::same(14))
    .min_size(vec2(0.0, 28.0));
    ui.add(btn)
}
