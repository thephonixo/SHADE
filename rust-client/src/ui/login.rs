use crate::{
    anim::{draw_loading_spinner, draw_login_constellation, draw_login_emblem},
    api::{ApiBridge, ApiCmd},
    state::AppState,
    theme::{
        callout_frame, danger_btn, field_label, ghost_btn, glass_frame, modal_frame, pill_badge, primary_btn_full, BG, DANGER,
        DANGER_BG, GLASS_HIGHLIGHT, LINE, MUTED, MUTED_DIM, OK, OK_BG, PANEL_GLASS, TEXT, TEXT_SOFT,
        WARN, WARN_BG,
    },
};
use eframe::egui::{self, Pos2, RichText, Rounding, Stroke, Vec2};
use std::time::Instant;

pub fn render(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    // Top-right persistent language switcher on Login / Register screen
    egui::Area::new(egui::Id::new("shade_login_lang_switcher"))
        .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-20.0, 18.0))
        .show(ctx, |ui| {
            crate::i18n::lang_switcher(ui, &mut st.lang);
        });
    let time_sec = ctx.input(|i| i.time);

    egui::CentralPanel::default()
        .frame(egui::Frame::none().fill(BG))
        .show(ctx, |ui| {
            let rect = ui.max_rect();
            draw_login_constellation(ui.painter(), rect, time_sec);
            let avail_h = ui.available_height();

            ui.vertical_centered(|ui| {
                ui.add_space((avail_h * 0.14).max(28.0));

                let card_resp = modal_frame()
                    .rounding(Rounding::same(18.0))
                    .inner_margin(egui::Margin::symmetric(32.0, 30.0))
                    .show(ui, |ui| {
                        ui.set_width(376.0);
                        ui.vertical_centered(|ui| {
                            draw_login_emblem(ui, time_sec, st.unlocking);
                            ui.add_space(12.0);

                            ui.label(
                                RichText::new("S.H.A.D.E")
                                    .size(24.0)
                                    .strong()
                                    .color(TEXT),
                            );
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(crate::i18n::tr_fa(st.lang, "پیام‌رسان خصوصی با رمزنگاری سرتاسری", "Private end-to-end encrypted messenger"))
                                    .size(12.5)
                                    .color(MUTED),
                            );
                            ui.add_space(14.0);

                            if st.backend_ready {
                                let label = if st.is_new {
                                    crate::i18n::tr(st.lang, "آماده ساخت حساب جدید", "Ready to create a new account")
                                } else {
                                    crate::i18n::tr(st.lang, "هسته محلی آماده ورود", "Local engine ready")
                                };
                                pill_badge(ui, label, OK, OK_BG);
                            } else {
                                ui.horizontal(|ui| {
                                    draw_loading_spinner(ui, 15.0, time_sec, WARN);
                                    pill_badge(ui, crate::i18n::tr(st.lang, "در حال راه‌اندازی هسته…", "Starting local engine…"), WARN, WARN_BG);
                                });
                            }

                            ui.add_space(22.0);

                            ui.horizontal(|ui| {
                                field_label(
                                    ui,
                                    if st.is_new {
                                        crate::i18n::tr(st.lang, "تعیین رمز عبور حساب", "Set account password")
                                    } else {
                                        crate::i18n::tr(st.lang, "رمز عبور", "Password")
                                    },
                                );
                            });
                            ui.horizontal(|ui| {
                                let pw_edit = egui::TextEdit::singleline(&mut st.pw)
                                    .password(!st.show_pw)
                                    .desired_width(308.0)
                                    .hint_text(crate::i18n::tr_fa(
                                        st.lang,
                                        if st.is_new {
                                            "یک رمز عبور قوی انتخاب کنید…"
                                        } else {
                                            "رمز عبور حساب خود را وارد کنید…"
                                        },
                                        if st.is_new {
                                            "Choose a strong password…"
                                        } else {
                                            "Enter your password…"
                                        },
                                    ));
                                let r = ui.add_sized(Vec2::new(308.0, 38.0), pw_edit);
                                if r.changed() {
                                    st.last_activity = Instant::now();
                                }
                                ui.add_space(6.0);
                                let eye_lbl = if st.show_pw { crate::i18n::tr(st.lang, "مخفی", "Hide") } else { crate::i18n::tr(st.lang, "نمایش", "Show") };
                                let eye_btn = ui.add_sized(
                                    Vec2::new(62.0, 38.0),
                                    egui::Button::new(
                                        RichText::new(if st.lang == crate::i18n::Lang::Fa { crate::rtl::fa(eye_lbl) } else { eye_lbl.to_string() })
                                            .size(11.5)
                                            .color(TEXT_SOFT),
                                    )
                                    .fill(PANEL_GLASS)
                                    .stroke(Stroke::new(1.0_f32, LINE))
                                    .rounding(Rounding::same(9.0)),
                                );
                                if eye_btn.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if eye_btn.clicked() {
                                    st.show_pw = !st.show_pw;
                                }
                            });

                            ui.add_space(12.0);

                            if st.need_tracker || st.show_tracker_opt {
                                ui.horizontal(|ui| {
                                    field_label(
                                        ui,
                                        if st.need_tracker {
                                            crate::i18n::tr(st.lang, "کد ترکر (الزامی برای اولین اجرا)", "Tracker code (required for first run)")
                                        } else {
                                            crate::i18n::tr(st.lang, "کد ترکر (اختیاری)", "Tracker code (optional)")
                                        },
                                    );
                                });
                                ui.add_sized(
                                    Vec2::new(376.0, 36.0),
                                    egui::TextEdit::singleline(&mut st.tracker)
                                        .hint_text("HOST:PORT#KEY"),
                                );
                                ui.add_space(14.0);
                            } else {
                                let tr_link = ui.add(
                                    egui::Button::new(
                                        RichText::new(crate::i18n::tr_fa(st.lang, "تنظیم کد ترکر سفارشی", "Configure custom tracker code"))
                                            .size(11.8)
                                            .color(MUTED),
                                    )
                                    .frame(false),
                                );
                                if tr_link.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if tr_link.clicked() {
                                    st.show_tracker_opt = true;
                                }
                                ui.add_space(12.0);
                            }

                            let cooldown_secs = st
                                .unlock_cooldown_until
                                .and_then(|u| u.checked_duration_since(Instant::now()))
                                .map(|d| d.as_secs() + 1)
                                .unwrap_or(0);
                            let in_cooldown = cooldown_secs > 0;

                            let btn_label = if st.unlocking {
                                crate::i18n::tr(st.lang, "در حال رمزگشایی و اتصال…", "Decrypting & connecting…").to_string()
                            } else if in_cooldown {
                                match st.lang {
                                    crate::i18n::Lang::Fa => format!("صبر کنید ({cooldown_secs} ثانیه)"),
                                    crate::i18n::Lang::En => format!("Please wait ({cooldown_secs}s)"),
                                }
                            } else if st.is_new {
                                crate::i18n::tr(st.lang, "ساخت حساب و ورود", "Create Account & Sign In").to_string()
                            } else {
                                crate::i18n::tr(st.lang, "ورود به حساب", "Unlock").to_string()
                            };

                            let can_try = st.backend_ready && !st.unlocking && !in_cooldown;
                            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter))
                                && !st.pw.is_empty()
                                && !st.show_login_wipe_confirm;
                            let clicked = ui
                                .add_enabled_ui(can_try, |ui| {
                                    primary_btn_full(ui, &btn_label).clicked()
                                })
                                .inner;

                            if (clicked || enter) && can_try {
                                st.unlocking = true;
                                st.last_activity = Instant::now();
                                api.send(ApiCmd::Unlock {
                                    password: st.pw.clone(),
                                    tracker: st.tracker.clone(),
                                });
                            }

                            if st.failed_unlock_attempts > 0 {
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(match st.lang {
                                        crate::i18n::Lang::Fa => crate::rtl::fa(&format!(
                                            "تلاش ناموفق متوالی: {}",
                                            st.failed_unlock_attempts
                                        )),
                                        crate::i18n::Lang::En => format!(
                                            "Consecutive failed attempts: {}",
                                            st.failed_unlock_attempts
                                        ),
                                    })
                                    .size(11.2)
                                    .color(if in_cooldown { DANGER } else { WARN }),
                                );
                            }

                            if !st.is_new {
                                ui.add_space(10.0);
                                let wipe_link = ui.add(
                                    egui::Button::new(
                                        RichText::new(crate::i18n::tr_fa(st.lang, "پاک‌سازی امن داده‌ها", "Securely wipe local data"))
                                            .size(11.2)
                                            .color(DANGER),
                                    )
                                    .frame(false),
                                );
                                if wipe_link.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if wipe_link.clicked() {
                                    st.show_login_wipe_confirm = true;
                                }
                            }

                            if let Some(t) = &st.toast {
                                if t.is_err {
                                    ui.add_space(14.0);
                                    callout_frame(DANGER, DANGER_BG).show(ui, |ui| {
                                        ui.set_width(ui.available_width());
                                        ui.label(
                                            RichText::new(crate::rtl::fa(&t.msg))
                                                .color(DANGER)
                                                .size(12.2),
                                        );
                                    });
                                }
                            }

                            ui.add_space(18.0);
                            ui.label(
                                RichText::new(crate::i18n::tr_fa(
                                    st.lang,
                                    "رمزنگاری سرتاسری محلی · بدون ذخیره رمز عبور",
                                    "Local end-to-end encryption · Password is never stored",
                                ))
                                .size(11.0)
                                .color(MUTED_DIM),
                            );
                        });
                    });

                let r = card_resp.response.rect;
                ui.painter().line_segment(
                    [
                        Pos2::new(r.left() + 26.0, r.top() + 1.0),
                        Pos2::new(r.right() - 26.0, r.top() + 1.0),
                    ],
                    Stroke::new(1.0_f32, GLASS_HIGHLIGHT),
                );
            });
        });

    // Confirmation modal for Safe Wipe on lock/login screen
    if st.show_login_wipe_confirm {
        egui::Window::new(crate::i18n::tr_fa(st.lang, "تأیید پاک‌سازی امن داده‌ها", "Confirm Secure Data Wipe"))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame().rounding(Rounding::same(18.0)).inner_margin(egui::Margin::same(20.0)))
            .show(ctx, |ui| {
                ui.set_width(340.0);
                ui.label(
                    RichText::new(crate::i18n::tr_fa(
                        st.lang,
                        "آیا مطمئن هستید؟ کلیدها و تاریخچه محلی رمزنگاری‌شده برای همیشه حذف می‌شوند و برنامه بسته خواهد شد.",
                        "Are you sure? Your local keys and encrypted history will be permanently deleted and the app will close.",
                    ))
                    .size(12.5)
                    .color(TEXT_SOFT),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if danger_btn(ui, crate::i18n::tr(st.lang, "بله، پاک‌سازی کامل", "Yes, wipe everything")).clicked() {
                        st.show_login_wipe_confirm = false;
                        api.send(ApiCmd::SafeWipe);
                    }
                    if ghost_btn(ui, crate::i18n::tr(st.lang, "انصراف", "Cancel")).clicked() {
                        st.show_login_wipe_confirm = false;
                    }
                });
            });
    }
    // Compact Encrypted Backup Restore (.shdbak) on login screen
    egui::Area::new(egui::Id::new("shade_login_restore_area"))
        .anchor(egui::Align2::CENTER_BOTTOM, Vec2::new(0.0, -24.0))
        .show(ctx, |ui| {
            glass_frame().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(crate::i18n::tr_fa(st.lang, "بازیابی از بکاپ (.shdbak):", "Restore from backup (.shdbak):"))
                            .size(11.5)
                            .color(MUTED),
                    );
                    ui.add_sized(
                        [150.0, 26.0],
                        egui::TextEdit::singleline(&mut st.restore_pw_input)
                            .password(true)
                            .hint_text(crate::i18n::tr_fa(st.lang, "رمز بکاپ", "Backup password")),
                    );
                    if ghost_btn(ui, crate::i18n::tr(st.lang, "انتخاب فایل بکاپ", "Choose backup file")).clicked() {
                        if st.restore_pw_input.len() < 4 {
                            st.notify(crate::i18n::tr(st.lang, "ابتدا رمز بکاپ را وارد کنید", "Enter the backup password first"), true);
                        } else if let Some(src) = rfd::FileDialog::new().pick_file() {
                            api.send(ApiCmd::RestoreBackup {
                                password: st.restore_pw_input.clone(),
                                path: src,
                            });
                        }
                    }
                });
            });
        });
}
