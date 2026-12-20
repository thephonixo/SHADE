use crate::{
    anim::draw_pulse_dot,
    state::{AppState, Page},
    theme::{
        draw_avatar, draw_vector_icon, glass_divider, icon_circle_btn, pill_badge, NavIcon,
        ACCENT, ACCENT_BG, BG_ELEVATED, LINE_SOFT, MUTED, MUTED_DIM, OK, PANEL, PANEL_HOVER,
        TEAL, TEAL_BG, TEXT, TEXT_SOFT, WARN,
    },
};
use eframe::egui::{self, Align, Color32, Layout, RichText, Rounding, Stroke, Vec2};

pub fn render(ctx: &egui::Context, st: &mut AppState) {
    let time_sec = ctx.input(|i| i.time);
    let total_unread: u64 = st.chats.iter().map(|c| c["unread"].as_u64().unwrap_or(0)).sum();
    let online = st.me["tracker_ok"].as_bool().unwrap_or(false);
    let relay = st.me["nat_relay"].as_bool().unwrap_or(false);

    let width = 68.0 + (212.0 - 68.0) * st.sidebar_anim.val;
    let slim = st.sidebar_anim.val < 0.45;
    let pad_x = if slim { 8.0 } else { 12.0 };

    egui::SidePanel::left("shade_sidebar")
        .exact_width(width)
        .resizable(false)
        .frame(
            egui::Frame::none()
                .fill(PANEL)
                .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                .inner_margin(egui::Margin::symmetric(pad_x, 14.0)),
        )
        .show(ctx, |ui| {
            // Brand header + Slim/Expanded toggle
            if slim {
                ui.vertical_centered(|ui| {
                    if icon_circle_btn(
                        ui,
                        NavIcon::SidebarToggle,
                        !st.sidebar_collapsed,
                        crate::i18n::tr(st.lang, "باز کردن منو", "Expand menu"),
                    )
                    .clicked()
                    {
                        st.sidebar_collapsed = !st.sidebar_collapsed;
                        st.sidebar_anim.set(if st.sidebar_collapsed { 0.0 } else { 1.0 });
                    }
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("S.H.A.D.E").size(14.5).strong().color(TEXT));
                    ui.add_space(4.0);
                    pill_badge(ui, "E2EE", TEAL, TEAL_BG);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icon_circle_btn(
                            ui,
                            NavIcon::SidebarToggle,
                            !st.sidebar_collapsed,
                            crate::i18n::tr(st.lang, "جمع کردن منو", "Collapse menu"),
                        )
                        .clicked()
                        {
                            st.sidebar_collapsed = !st.sidebar_collapsed;
                            st.sidebar_anim.set(if st.sidebar_collapsed { 0.0 } else { 1.0 });
                        }
                    });
                });
            }

            ui.add_space(10.0);
            glass_divider(ui);
            ui.add_space(12.0);

            // Top: Centered User Circular Photo + Name
            let name = if !st.profile_name.trim().is_empty() {
                st.profile_name.trim().to_string()
            } else {
                st.me
                    .get("profile")
                    .and_then(|p| p.get("n"))
                    .and_then(|n| n.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(crate::i18n::tr(st.lang, "کاربر", "User"))
                    .to_string()
            };
            let avatar_uri = if !st.profile_avatar_uri.is_empty() {
                st.profile_avatar_uri.clone()
            } else {
                st.me
                    .get("profile")
                    .and_then(|p| p.get("a"))
                    .and_then(|a| a.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            let my_id = st.me["id"].as_str().unwrap_or("me").to_string();
            let av_size = if slim { 40.0 } else { 52.0 };

            ui.vertical_centered(|ui| {
                let av_id = ui.make_persistent_id("rail_profile_avatar");
                let (av_rect, _) =
                    ui.allocate_exact_size(Vec2::splat(av_size), egui::Sense::hover());
                let av_resp = ui.interact(av_rect, av_id, egui::Sense::click());
                if av_resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(av_rect));
                draw_avatar(&mut child_ui, &name, &my_id, &avatar_uri, av_size, online);

                if av_resp.hovered() || st.page == Page::Profile {
                    ui.painter().circle_stroke(
                        av_rect.center(),
                        av_size * 0.5 + 2.2,
                        Stroke::new(1.8_f32, ACCENT),
                    );
                }
                if av_resp.clicked() {
                    st.switch_page(Page::Profile);
                }

                if !slim {
                    ui.add_space(6.0);
                    let name_btn = ui.add(
                        egui::Button::new(
                            RichText::new(crate::rtl::fa(&name))
                                .size(13.0)
                                .strong()
                                .color(if st.page == Page::Profile {
                                    ACCENT
                                } else {
                                    TEXT
                                }),
                        )
                        .frame(false),
                    );
                    if name_btn.hovered() {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if name_btn.clicked() {
                        st.switch_page(Page::Profile);
                    }
                } else {
                    let hover_txt = match st.lang {
                        crate::i18n::Lang::Fa => crate::rtl::fa(&format!("پروفایل: {name}")),
                        crate::i18n::Lang::En => format!("Profile: {name}"),
                    };
                    av_resp.on_hover_text(hover_txt);
                }
            });

            ui.add_space(14.0);

            if !slim {
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    ui.label(
                        RichText::new(crate::i18n::tr_fa(st.lang, "ارتباطات", "Messaging"))
                            .size(10.5)
                            .color(MUTED_DIM),
                    );
                });
                ui.add_space(2.0);
            }

            for (p, icon, label, badge) in [
                (Page::Chats, NavIcon::Chats, crate::i18n::tr(st.lang, "گفتگوها", "Chats"), total_unread),
                (Page::Contacts, NavIcon::Contacts, crate::i18n::tr(st.lang, "مخاطبین", "Contacts"), 0),
                (Page::Groups, NavIcon::Groups, crate::i18n::tr(st.lang, "گروه‌ها", "Groups"), 0),
                (Page::Channels, NavIcon::Channels, crate::i18n::tr(st.lang, "کانال‌ها", "Channels"), 0),
            ] {
                nav_pill(ui, st, p, icon, label, badge, slim);
            }

            ui.add_space(8.0);
            glass_divider(ui);
            ui.add_space(8.0);

            if !slim {
                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                    ui.label(
                        RichText::new(crate::i18n::tr_fa(st.lang, "سیستم و امنیت", "System & Security"))
                            .size(10.5)
                            .color(MUTED_DIM),
                    );
                });
                ui.add_space(2.0);
            }

            for (p, icon, label) in [
                (Page::Network, NavIcon::Network, crate::i18n::tr(st.lang, "شبکه و ترکرها", "Network & Trackers")),
                (Page::Security, NavIcon::Security, crate::i18n::tr(st.lang, "امنیت و حریم خصوصی", "Security & Privacy")),
                (Page::Settings, NavIcon::Settings, crate::i18n::tr(st.lang, "تنظیمات", "Settings")),
            ] {
                nav_pill(ui, st, p, icon, label, 0, slim);
            }

            // Bottom subtle network status footer
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                ui.add_space(2.0);
                let dot_col = if online {
                    OK
                } else if relay {
                    WARN
                } else {
                    MUTED
                };
                let status_str = if online {
                    crate::i18n::tr(st.lang, "متصل به شبکه", "Connected")
                } else if relay {
                    crate::i18n::tr(st.lang, "متصل از طریق رله", "Connected via relay")
                } else {
                    crate::i18n::tr(st.lang, "در حال اتصال…", "Connecting…")
                };
                if slim {
                    ui.vertical_centered(|ui| {
                        draw_pulse_dot(ui, dot_col, online, time_sec);
                    })
                    .response
                    .on_hover_text(crate::rtl::fa(status_str));
                } else {
                    egui::Frame::none()
                        .fill(BG_ELEVATED)
                        .rounding(Rounding::same(10.0))
                        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                        .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                draw_pulse_dot(ui, dot_col, online, time_sec);
                                ui.label(
                                    RichText::new(crate::rtl::fa(status_str))
                                        .size(11.0)
                                        .color(if online { TEXT_SOFT } else { MUTED }),
                                );
                            });
                        });
                }
            });
        });

    let _ = PANEL;
}

fn nav_pill(
    ui: &mut egui::Ui,
    st: &mut AppState,
    page: Page,
    icon: NavIcon,
    label: &str,
    badge: u64,
    slim: bool,
) {
    let selected = st.page == page;
    let id = ui.make_persistent_id(("nav", page as u8));
    let h = if slim { 42.0 } else { 38.0 };
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), egui::Sense::hover());
    let resp = ui.interact(rect, id, egui::Sense::click());

    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let bg = if selected {
        ACCENT_BG
    } else if resp.hovered() {
        PANEL_HOVER
    } else {
        Color32::TRANSPARENT
    };

    ui.painter().rect_filled(rect, Rounding::same(10.0), bg);
    if selected {
        ui.painter().rect_stroke(
            rect,
            Rounding::same(10.0),
            Stroke::new(1.0_f32, ACCENT.linear_multiply(0.32)),
        );
        let bar = egui::Rect::from_min_size(
            egui::pos2(rect.left() + 2.0, rect.top() + 8.0),
            Vec2::new(3.0, rect.height() - 16.0),
        );
        ui.painter().rect_filled(bar, Rounding::same(2.0), ACCENT);
    }

    let icon_col = if selected {
        ACCENT
    } else if resp.hovered() {
        TEXT
    } else {
        MUTED
    };
    let text_col = if selected { Color32::WHITE } else { TEXT_SOFT };

    if slim {
        draw_vector_icon(
            &ui.painter(),
            rect.center(),
            18.5,
            icon,
            icon_col,
        );
        if badge > 0 {
            let b_txt = if badge > 99 { "99+".to_string() } else { badge.to_string() };
            let b_w = if badge > 9 { 21.0 } else { 16.0 };
            let b_rect = egui::Rect::from_center_size(
                egui::pos2(rect.right() - 10.0, rect.top() + 10.0),
                Vec2::new(b_w, 15.0),
            );
            ui.painter().rect_filled(b_rect, Rounding::same(99.0), ACCENT);
            ui.painter().text(
                b_rect.center(),
                egui::Align2::CENTER_CENTER,
                b_txt,
                egui::FontId::proportional(9.0),
                Color32::WHITE,
            );
        }
        if resp.clicked() {
            st.switch_page(page);
        }
        resp.on_hover_text(crate::rtl::fa(label));
    } else {
        draw_vector_icon(
            &ui.painter(),
            egui::pos2(rect.right() - 20.0, rect.center().y),
            16.5,
            icon,
            icon_col,
        );
        ui.painter().text(
            egui::pos2(rect.right() - 38.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            crate::rtl::fa(label),
            egui::FontId::proportional(12.5),
            text_col,
        );

        if badge > 0 {
            let b_txt = if badge > 99 { "99+".to_string() } else { badge.to_string() };
            let b_w = if badge > 9 { 24.0 } else { 19.0 };
            let b_rect = egui::Rect::from_center_size(
                egui::pos2(rect.left() + 20.0, rect.center().y),
                Vec2::new(b_w, 17.0),
            );
            ui.painter().rect_filled(
                b_rect,
                Rounding::same(99.0),
                if selected {
                    Color32::from_rgba_unmultiplied(255, 255, 255, 55)
                } else {
                    ACCENT
                },
            );
            ui.painter().text(
                b_rect.center(),
                egui::Align2::CENTER_CENTER,
                b_txt,
                egui::FontId::proportional(9.5),
                Color32::WHITE,
            );
        }

        if resp.clicked() {
            st.switch_page(page);
        }
    }

    ui.add_space(3.0);
}
