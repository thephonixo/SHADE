use crate::{
    anim::{draw_login_emblem, draw_typing_dots},
    api::{ApiBridge, ApiCmd},
    state::{AppState, ChatFilter, GalleryTab, Page},
    theme::{
        avatar_pair, bubble_rounding, callout_frame, card_frame, danger_btn, draw_aurora_mesh_bg,
        draw_avatar, draw_bubble_depth, draw_channel_avatar, draw_qr_code, draw_vector_icon,
        empty_state, ghost_btn, glass_frame, hero_banner, icon_circle_btn, icon_mini_btn,
        modal_frame, pill_badge, primary_btn, NavIcon,
        ACCENT, ACCENT_BG, ACCENT_DIM, ACCENT_HOVER, BG, BG_ELEVATED, BUBBLE_IN, BUBBLE_IN_BORDER, BUBBLE_OUT,
        BUBBLE_OUT_BORDER, BUBBLE_OUT_META, CYAN, CYAN_BG, DANGER, DANGER_BG, GOLD, GOLD_BG,
        LINE, LINE_SOFT, MUTED, OK, OK_BG, PANEL, PANEL_GLASS, PANEL_HOVER, TEAL, TEAL_BG, TEXT,
        TEXT_SOFT, WARN, WARN_BG,
    },
};
use eframe::egui::{self, Align, Color32, Layout, RichText, Rounding, Sense, Stroke, Vec2};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub fn render(ctx: &egui::Context, ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    let time_sec = ctx.input(|i| i.time);

    // Handle drag-and-drop file upload onto active chat
    if !st.selected.is_empty() {
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        if hovering {
            let sr = ctx.screen_rect();
            let p = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("shade_drop_overlay"),
            ));
            p.rect_filled(sr.shrink(14.0), Rounding::same(18.0), Color32::from_rgba_premultiplied(28, 22, 52, 165));
            p.rect_stroke(sr.shrink(14.0), Rounding::same(18.0), Stroke::new(2.0_f32, ACCENT));
            let lbl = crate::i18n::tr(st.lang, "فایل را برای ارسال رمزنگاری‌شده رها کنید", "Drop file to encrypt & send");
            p.text(sr.center(), egui::Align2::CENTER_CENTER, crate::rtl::fa_raw(lbl), egui::FontId::proportional(20.0), TEXT);
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for df in dropped.iter().take(5) {
            if let Some(path) = &df.path {
                api.send(ApiCmd::UploadFile {
                    chat: st.selected.clone(),
                    path: path.clone(),
                    view_once: false,
                });
                st.notify(crate::i18n::tr(st.lang, "در حال رمزنگاری و ارسال فایل…", "Encrypting & sending file…"), false);
            }
        }
    }

    // Live Path Visualizer (anonymized route strip; zero raw IDs or IPs)
    if !st.last_route_hops.is_empty() && !st.selected.is_empty() {
        let pulse = ((time_sec * 3.0).sin() * 0.5 + 0.5) as f32;
        egui::TopBottomPanel::bottom("shade_route_strip")
            .exact_height(22.0)
            .frame(egui::Frame::none().fill(Color32::from_rgba_premultiplied(18, 22, 32, 220)).inner_margin(egui::Margin::symmetric(12.0, 2.0)))
            .show_inside(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::i18n::tr_fa(st.lang, "مسیر:", "Route:")).size(10.5).color(MUTED));
                    let total = st.last_route_hops.len();
                    for (i, (label, ok)) in st.last_route_hops.iter().enumerate() {
                        let col = if !ok {
                            DANGER
                        } else if total <= 2 {
                            OK
                        } else {
                            Color32::from_rgb(168, 128, 255)
                        };
                        let disp = match label.as_str() {
                            "You" => crate::i18n::tr_fa(st.lang, "شما", "You"),
                            "Tracker" => crate::i18n::tr_fa(st.lang, "ترکر", "Tracker"),
                            other => other.to_string(),
                        };
                        ui.label(RichText::new(disp).size(10.5).color(col).strong());
                        if i + 1 < total {
                            let dot = if pulse > 0.5 { " ──●──▶ " } else { " ──○──▶ " };
                            ui.label(RichText::new(dot).size(10.0).color(col.linear_multiply(0.8)));
                        }
                    }
                    if st.lan_only_mode {
                        ui.add_space(8.0);
                        ui.label(RichText::new(crate::i18n::tr_fa(st.lang, "فقط LAN", "LAN Only")).size(10.0).color(TEAL).strong());
                    }
                });
            });
    }

    // In-chat Media Gallery modal
    if st.show_gallery && !st.selected.is_empty() {
        render_gallery_modal(ctx, st, api);
    }

    // Per-Chat Security Inspector modal (QR Safety Number + Custom TTL + Notification Privacy)
    if st.show_chat_sec_inspector && !st.selected.is_empty() {
        render_chat_sec_inspector_modal(ctx, st, api);
    }

    // Forward message chat picker modal
    if st.show_forward_modal && !st.selected_mids.is_empty() {
        render_forward_modal(ctx, st, api);
    }

    // Upload modal if open
    if st.show_upload_modal {
        egui::Window::new(crate::rtl::fa("ارسال فایل رمزنگاری‌شده"))
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame().inner_margin(egui::Margin::same(18.0)))
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .show(ctx, |ui| {
                ui.set_width(400.0);
                ui.label(
                    RichText::new(crate::rtl::fa("فایل را از سیستم انتخاب کنید یا روی پنجره بکشید و رها کنید:"))
                        .size(12.5)
                        .color(MUTED),
                );
                ui.add_space(8.0);

                ui.horizontal(|ui| {
                    if primary_btn(ui, "انتخاب فایل از سیستم…").clicked() {
                        if let Some(picked) = rfd::FileDialog::new()
                            .set_title("انتخاب فایل برای ارسال رمزنگاری‌شده")
                            .pick_file()
                        {
                            st.upload_path_buf = picked.to_string_lossy().to_string();
                        }
                    }
                });
                ui.add_space(6.0);

                ui.add_sized(
                    Vec2::new(380.0, 32.0),
                    egui::TextEdit::singleline(&mut st.upload_path_buf)
                        .hint_text(r"C:\path\to\file.pdf"),
                );

                let trimmed = st.upload_path_buf.trim().trim_matches('"');
                if !trimmed.is_empty() {
                    let pb = std::path::PathBuf::from(trimmed);
                    if let Ok(meta) = std::fs::metadata(&pb) {
                        let fname = pb.file_name().and_then(|n| n.to_str()).unwrap_or("file");
                        let sz = meta.len();
                        let sz_str = if sz < 1024 {
                            format!("{sz} B")
                        } else if sz < 1024 * 1024 {
                            format!("{:.1} KB", sz as f64 / 1024.0)
                        } else {
                            format!("{:.2} MB", sz as f64 / (1024.0 * 1024.0))
                        };
                        ui.add_space(6.0);
                        glass_frame().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                pill_badge(ui, &sz_str, ACCENT, ACCENT_BG);
                                ui.label(RichText::new(crate::rtl::fa(fname)).strong().size(12.5).color(TEXT));
                            });
                        });
                    }
                }

                ui.add_space(6.0);
                ui.checkbox(
                    &mut st.view_once_next,
                    crate::rtl::fa("ارسال به‌صورت یک‌بار نمایش (View-Once)"),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if primary_btn(ui, "ارسال فایل").clicked()
                        && !st.upload_path_buf.trim().is_empty()
                        && !st.selected.is_empty()
                    {
                        let p = std::path::PathBuf::from(st.upload_path_buf.trim().trim_matches('"'));
                        let vo = st.view_once_next;
                        if vo {
                            if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                                st.view_once_names.insert(crate::core::node::safe_name(fname));
                            }
                            st.view_once_next = false;
                        }
                        api.send(ApiCmd::UploadFile {
                            chat: st.selected.clone(),
                            path: p,
                            view_once: vo,
                        });
                        st.upload_path_buf.clear();
                        st.show_upload_modal = false;
                        st.notify("در حال ارسال فایل…", false);
                    }
                    if ghost_btn(ui, "انصراف").clicked() {
                        st.view_once_next = false;
                        st.show_upload_modal = false;
                    }
                });
            });
    }

    let total_w = ui.available_width();
    let list_w = 308.0_f32.min(total_w * 0.34);
    let insp_w = 290.0 * st.inspector_anim.val;
    let gap = 0.0;
    let center_w = (total_w - list_w - if insp_w > 2.0 { insp_w } else { 0.0 }).max(300.0);

    ui.spacing_mut().item_spacing.x = 0.0;
    ui.horizontal_top(|ui| {
        // ── 1. Left Chat List (Signal / Telegram Flush Pane) ─────────────────
        ui.allocate_ui_with_layout(
            Vec2::new(list_w, ui.available_height()),
            Layout::top_down(Align::LEFT),
            |ui| {
                ui.set_clip_rect(ui.max_rect());
                ui.set_max_width(list_w);
                egui::Frame::none()
                    .fill(PANEL)
                    .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                    .inner_margin(egui::Margin::symmetric(10.0, 12.0))
                    .show(ui, |ui| {
                        ui.set_height(ui.available_height());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(crate::i18n::tr_fa(st.lang, "گفتگوها", "Chats")).strong().size(15.5).color(TEXT));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if icon_circle_btn(ui, NavIcon::Refresh, false, crate::i18n::tr(st.lang, "به‌روزرسانی", "Refresh"))
                                    .clicked()
                                {
                                    api.send(ApiCmd::RefreshAll {
                                        selected_chat: st.selected.clone(),
                                    });
                                }
                            });
                        });
                        ui.add_space(8.0);

                        // Non-blocking notice when no tracker is configured yet
                        if st.trackers.is_empty() {
                            callout_frame(WARN, WARN_BG).show(ui, |ui| {
                                ui.label(
                                    RichText::new(crate::rtl::fa(
                                        crate::i18n::tr(st.lang, "هنوز هیچ ترکری تنظیم نشده است. برای ارسال و دریافت پیام، کد ترکر را در بخش شبکه و ترکرها وارد کنید.", "No tracker configured yet. Add a tracker code in Network & Trackers to send and receive messages.")
                                    ))
                                    .size(11.3)
                                    .color(TEXT),
                                );
                                ui.add_space(4.0);
                                if primary_btn(ui, crate::i18n::tr(st.lang, "رفتن به بخش ترکرها", "Go to Trackers")).clicked() {
                                    st.page = Page::Network;
                                }
                            });
                            ui.add_space(8.0);
                        }

                        // Pill Search Input with vector icon & clear button
                        egui::Frame::none()
                            .fill(BG_ELEVATED)
                            .rounding(Rounding::same(18.0))
                            .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                            .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                    draw_vector_icon(&ui.painter(), ic_r.center(), 13.5, NavIcon::Search, MUTED);
                                    let has_q = !st.chat_query.is_empty();
                                    let w = (ui.available_width() - if has_q { 28.0 } else { 0.0 }).max(40.0);
                                    ui.add_sized(
                                        Vec2::new(w, 22.0),
                                        egui::TextEdit::singleline(&mut st.chat_query)
                                            .frame(false)
                                            .hint_text(crate::i18n::tr_fa(st.lang, "جستجو در گفتگوها…", "Search chats…")),
                                    );
                                    if has_q && icon_mini_btn(ui, NavIcon::Close, TEXT, crate::i18n::tr(st.lang, "پاک کردن جستجو", "Clear search")).clicked() {
                                        st.chat_query.clear();
                                    }
                                });
                            });
                        ui.add_space(8.0);

                        // Telegram-style underline filter tabs
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let filters = [
                                (ChatFilter::All, crate::i18n::tr(st.lang, "همه", "All")),
                                (ChatFilter::Direct, crate::i18n::tr(st.lang, "شخصی", "Direct")),
                                (ChatFilter::Groups, crate::i18n::tr(st.lang, "گروه", "Groups")),
                                (ChatFilter::Channels, crate::i18n::tr(st.lang, "کانال", "Channels")),
                                (ChatFilter::Invites, crate::i18n::tr(st.lang, "دعوت", "Invites")),
                            ];
                            for (f, lbl) in filters {
                                let active = st.chat_filter == f;
                                let r = ui.add(
                                    egui::Button::new(
                                        RichText::new(crate::rtl::fa(lbl))
                                            .size(12.0)
                                            .strong()
                                            .color(if active { ACCENT } else { MUTED }),
                                    )
                                    .frame(false),
                                );
                                if r.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if active {
                                    let b = r.rect;
                                    ui.painter().line_segment(
                                        [
                                            egui::pos2(b.left() + 4.0, b.bottom() + 1.0),
                                            egui::pos2(b.right() - 4.0, b.bottom() + 1.0),
                                        ],
                                        Stroke::new(2.2_f32, ACCENT),
                                    );
                                }
                                if r.clicked() {
                                    st.chat_filter = f;
                                }
                            }
                        });
                        ui.add_space(8.0);

                        let q = st.chat_query.trim().to_lowercase();
                        let chats: Vec<Value> = st
                            .chats
                            .iter()
                            .filter(|c| {
                                let kind = c["kind"].as_str().unwrap_or("c");
                                let ok_filter = match st.chat_filter {
                                    ChatFilter::All => true,
                                    ChatFilter::Direct => kind == "c",
                                    ChatFilter::Groups => kind == "g",
                                    ChatFilter::Channels => kind == "ch",
                                    ChatFilter::Invites => kind == "inv",
                                };
                                if !ok_filter {
                                    return false;
                                }
                                if q.is_empty() {
                                    return true;
                                }
                                let name = c["name"].as_str().unwrap_or("").to_lowercase();
                                let last = c["last"].as_str().unwrap_or("").to_lowercase();
                                name.contains(&q) || last.contains(&q)
                            })
                            .cloned()
                            .collect();

                        egui::ScrollArea::vertical()
                            .id_salt("chat_list_scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                if chats.is_empty() {
                                    ui.add_space(36.0);
                                    empty_state(
                                        ui,
                                        NavIcon::Chats,
                                        "گفتگویی یافت نشد",
                                        Some("فیلتر یا عبارت جستجو را تغییر دهید"),
                                    );
                                }
                                for c in chats {
                                    let id = c["id"].as_str().unwrap_or("").to_string();
                                    let kind = c["kind"].as_str().unwrap_or("c");
                                    let name = safe_display_label(c["name"].as_str(), c["kind"].as_str().unwrap_or("direct"));
                                    let last = c["last"].as_str().unwrap_or("").to_string();
                                    let unread = c["unread"].as_u64().unwrap_or(0);
                                    let verified = c["verified"].as_bool().unwrap_or(false);
                                    let typing = c["typing"].as_bool().unwrap_or(false);
                                    let ts = c["ts"].as_i64().unwrap_or(0);
                                    let sel = st.selected == id;

                                    let row_id = ui.make_persistent_id(("chat_row", &id));
                                    let next_rect = egui::Rect::from_min_size(
                                        ui.cursor().min,
                                        Vec2::new(ui.available_width(), 60.0),
                                    );
                                    let is_hovered = ui.rect_contains_pointer(next_rect);
                                    let _ = row_id;
                                    let bg = if sel {
                                        ACCENT_BG
                                    } else if is_hovered {
                                        PANEL_HOVER
                                    } else {
                                        Color32::TRANSPARENT
                                    };
                                    let row_stroke = if sel {
                                        Stroke::new(1.0_f32, ACCENT.linear_multiply(0.35))
                                    } else {
                                        Stroke::NONE
                                    };

                                    let row_pad_y = if st.compact_mode { 5.0 } else { 9.0 };
                                    let av_sz = if st.compact_mode { 36.0 } else { 44.0 };
                                    let frame_resp = egui::Frame::none()
                                        .fill(bg)
                                        .rounding(Rounding::same(12.0))
                                        .stroke(row_stroke)
                                        .inner_margin(egui::Margin::symmetric(10.0, row_pad_y))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width());
                                            ui.horizontal(|ui| {
                                                let av = c["avatar"].as_str().unwrap_or("");
                                                if kind == "ch" {
                                                    draw_channel_avatar(
                                                        ui,
                                                        &name,
                                                        &id,
                                                        av,
                                                        av_sz,
                                                        c["pub"].as_bool().unwrap_or(false),
                                                        c["mine"].as_bool().unwrap_or(false),
                                                    );
                                                } else {
                                                    draw_avatar(ui, &name, &id, av, av_sz, verified);
                                                }
                                                ui.add_space(10.0);
                                                let text_col_w = (ui.available_width() - 4.0).max(80.0);
                                                ui.allocate_ui_with_layout(
                                                    Vec2::new(text_col_w, av_sz),
                                                    Layout::top_down(Align::LEFT),
                                                    |ui| {
                                                    ui.set_max_width(text_col_w);
                                                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0;
                                                        let title_col = if sel { Color32::WHITE } else { TEXT };
                                                        let time_col = if sel { TEXT_SOFT } else { MUTED };
                                                        let has_badge = matches!(kind, "inv" | "g" | "ch");
                                                        let title_cap = (text_col_w - if has_badge { 92.0 } else { 44.0 }).max(48.0);
                                                        let short_name = truncate_chars(&name, 16);
                                                        ui.add_sized(
                                                            [title_cap.min(short_name.chars().count() as f32 * 8.5 + 10.0), 19.0],
                                                            egui::Label::new(
                                                                RichText::new(crate::rtl::fa(&short_name))
                                                                    .strong()
                                                                    .size(13.3)
                                                                    .color(title_col),
                                                            )
                                                            .truncate(),
                                                        )
                                                        .on_hover_text(crate::rtl::fa(&name));
                                                        if kind == "inv" {
                                                            pill_badge(ui, crate::i18n::tr(st.lang, "دعوت", "Invite"), WARN, WARN_BG);
                                                        } else if kind == "g" {
                                                            pill_badge(ui, crate::i18n::tr(st.lang, "گروه", "Group"), CYAN, CYAN_BG);
                                                        } else if kind == "ch" {
                                                            pill_badge(ui, crate::i18n::tr(st.lang, "کانال", "Channel"), TEAL, TEAL_BG);
                                                        }
                                                        ui.with_layout(
                                                            Layout::right_to_left(Align::Center),
                                                            |ui| {
                                                                if ts > 0 {
                                                                    ui.label(
                                                                        RichText::new(fmt_time(ts))
                                                                            .size(10.5)
                                                                            .color(time_col),
                                                                    );
                                                                }
                                                            },
                                                        );
                                                    });

                                                    ui.horizontal(|ui| {
                                                        if typing {
                                                            draw_typing_dots(ui, time_sec, TEAL);
                                                            ui.label(
                                                                RichText::new(crate::i18n::tr_fa(st.lang, "در حال نوشتن…", "typing…"))
                                                                    .size(11.5)
                                                                    .color(TEAL),
                                                            );
                                                        } else {
                                                            let preview: String =
                                                                last.chars().take(28).collect();
                                                            let ell = if last.chars().count() > 28 {
                                                                "…"
                                                            } else {
                                                                ""
                                                            };
                                                            let prev_col = if sel { TEXT_SOFT } else { MUTED };
                                                            ui.add(
                                                                egui::Label::new(
                                                                    RichText::new(crate::rtl::fa(&format!("{preview}{ell}")))
                                                                        .size(11.5)
                                                                        .color(prev_col),
                                                                )
                                                                .truncate(),
                                                            );
                                                        }
                                                        ui.with_layout(
                                                            Layout::right_to_left(Align::Center),
                                                            |ui| {
                                                                if unread > 0 {
                                                                    pill_badge(
                                                                        ui,
                                                                        &unread.to_string(),
                                                                        Color32::WHITE,
                                                                        ACCENT,
                                                                    );
                                                                }
                                                            },
                                                        );
                                                    });
                                                    },
                                                );
                                            });
                                        });

                                    if sel {
                                        let r = frame_resp.response.rect;
                                        let bar = egui::Rect::from_min_size(
                                            egui::pos2(r.left() + 2.0, r.top() + 9.0),
                                            Vec2::new(3.0, (r.height() - 18.0).max(8.0)),
                                        );
                                        ui.painter().rect_filled(bar, Rounding::same(2.0), ACCENT);
                                    }
                                    let click_resp = frame_resp.response.interact(Sense::click());
                                    if click_resp.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if click_resp.clicked() {
                                        if let Some(rec) = st.voice_rec.take() {
                                            rec.cancel();
                                        }
                                        st.selected = id.clone();
                                        st.reply_to = None;
                                        st.editing_mid = None;
                                        st.safety_number = None;
                                        st.search_hits.clear();
                                        st.multi_select = false;
                                        st.selected_mids.clear();
                                        st.show_gallery = false;
                                        st.show_forward_modal = false;
                                        st.visible_msg_limit = 80;
                                        st.rename_buf = name.clone();
                                        st.last_activity = Instant::now();
                                        api.send(ApiCmd::RefreshMessages { chat: id.clone() });
                                        if st.send_read_receipts {
                                            api.send(ApiCmd::MarkRead { chat: id, upto: 0 });
                                        }
                                    }
                                    ui.add_space(if st.compact_mode { 2.0 } else { 5.0 });
                                }
                            });
                    });
            },
        );

        ui.add_space(gap);

        // ── 2. Center Conversation ───────────────────────────────────────────
        ui.allocate_ui_with_layout(
            Vec2::new(center_w, ui.available_height()),
            Layout::top_down(Align::LEFT),
            |ui| {
                ui.set_clip_rect(ui.max_rect());
                ui.set_max_width(center_w);
                if st.selected.is_empty() {
                    egui::Frame::none()
                        .fill(BG)
                        .inner_margin(egui::Margin::same(0.0))
                        .show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            ui.vertical_centered(|ui| {
                                ui.add_space((ui.available_height() * 0.26).max(40.0));
                                card_frame()
                                    .rounding(Rounding::same(18.0))
                                    .inner_margin(egui::Margin::symmetric(32.0, 26.0))
                                    .show(ui, |ui| {
                                        ui.set_max_width(400.0);
                                        ui.vertical_centered(|ui| {
                                            draw_login_emblem(ui, time_sec, false);
                                            ui.add_space(10.0);
                                            pill_badge(ui, "رمزنگاری سرتاسری · E2EE", TEAL, TEAL_BG);
                                            ui.add_space(8.0);
                                            ui.label(
                                                RichText::new("S.H.A.D.E")
                                                    .size(23.0)
                                                    .strong()
                                                    .color(TEXT),
                                            );
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new(crate::rtl::fa("یک گفتگو را از فهرست انتخاب کنید یا یک ارتباط امن تازه بسازید"))
                                                    .size(13.0)
                                                    .color(MUTED),
                                            );
                                            ui.add_space(16.0);
                                            ui.horizontal(|ui| {
                                                if primary_btn(ui, "افزودن مخاطب").clicked() {
                                                    st.switch_page(Page::Contacts);
                                                }
                                                if ghost_btn(ui, "ساخت گروه").clicked() {
                                                    st.switch_page(Page::Groups);
                                                }
                                                if ghost_btn(ui, "کانال‌ها").clicked() {
                                                    st.switch_page(Page::Channels);
                                                }
                                            });
                                        });
                                    });
                            });
                        });
                    return;
                }

                let chat_meta = st.current_chat().cloned().unwrap_or(json!({}));
                let kind = chat_meta["kind"].as_str().unwrap_or("c");
                let title = safe_display_label(chat_meta["name"].as_str(), chat_meta["kind"].as_str().unwrap_or("direct"));
                let verified = chat_meta["verified"].as_bool().unwrap_or(false);
                let blocked = chat_meta["blocked"].as_bool().unwrap_or(false);
                let typing = chat_meta["typing"].as_bool().unwrap_or(false);

                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::same(0.0))
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        draw_aurora_mesh_bg(ui.painter(), ui.max_rect(), st.chat_wallpaper);

                        // Flush Signal / Telegram Chat Header
                        egui::Frame::none()
                            .fill(PANEL)
                            .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                            .inner_margin(egui::Margin::symmetric(16.0, 10.0))
                            .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let head_av = chat_meta["avatar"].as_str().unwrap_or("");
                            let av_pos = ui.cursor().min;
                            if kind == "ch" {
                                draw_channel_avatar(
                                    ui,
                                    &title,
                                    &st.selected,
                                    head_av,
                                    42.0,
                                    chat_meta["pub"].as_bool().unwrap_or(false),
                                    chat_meta["mine"].as_bool().unwrap_or(false),
                                );
                            } else {
                                draw_avatar(ui, &title, &st.selected, head_av, 42.0, verified);
                            }
                            let av_resp = ui.interact(
                                egui::Rect::from_min_size(av_pos, Vec2::splat(42.0)),
                                ui.make_persistent_id("chat_head_av"),
                                Sense::click(),
                            );
                            if av_resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            if av_resp.clicked() {
                                if !head_av.is_empty() {
                                    st.lightbox_avatar = Some((title.clone(), head_av.to_string()));
                                } else {
                                    st.show_inspector = !st.show_inspector;
                                    st.inspector_anim.set(if st.show_inspector { 1.0 } else { 0.0 });
                                }
                            }
                            ui.add_space(12.0);
                            let right_reserve = if kind == "ch" { 368.0 } else { 256.0 };
                            let header_text_w = (ui.available_width() - right_reserve).max(120.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(header_text_w, 44.0),
                                Layout::top_down(Align::LEFT),
                                |ui| {
                                    ui.set_max_width(header_text_w);
                                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 3.0);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        let title_max = (header_text_w - 110.0).max(80.0);
                                        let title_lbl = ui.add_sized(
                                            [title_max.min(title.chars().count() as f32 * 9.5 + 16.0), 21.0],
                                            egui::Label::new(
                                                RichText::new(crate::rtl::fa(&truncate_chars(&title, 28)))
                                                    .strong()
                                                    .size(15.5)
                                                    .color(TEXT),
                                            )
                                            .truncate(),
                                        );
                                        title_lbl.on_hover_text(crate::rtl::fa(&title));
                                        if verified {
                                            pill_badge(ui, "تأییدشده", TEAL, TEAL_BG);
                                        }
                                        if blocked {
                                            pill_badge(ui, "مسدود", DANGER, DANGER_BG);
                                        }
                                        if chat_meta["chain_bad"].as_bool().unwrap_or(false) {
                                            pill_badge(ui, "هشدار زنجیره!", DANGER, DANGER_BG);
                                        }
                                    });
                                    if typing {
                                        ui.horizontal(|ui| {
                                            draw_typing_dots(ui, time_sec, TEAL);
                                            ui.label(
                                                RichText::new(crate::rtl::fa("در حال نوشتن…"))
                                                    .size(11.5)
                                                    .color(TEAL),
                                            );
                                        });
                                    } else {
                                        let sub = match kind {
                                            "g" => {
                                                let n = chat_meta["members"]
                                                    .as_array()
                                                    .map(|a| a.len())
                                                    .unwrap_or(0);
                                                format!("گروه رمزنگاری‌شده · {n} عضو")
                                            }
                                            "ch" => {
                                                let h = chat_meta["handle"].as_str().unwrap_or("");
                                                let rot = chat_meta["rot"].as_u64().unwrap_or(0);
                                                format!("کانال #{h} · چرخش کلید: {rot}")
                                            }
                                            "inv" => "دعوت‌نامه گروه".into(),
                                            _ => "گفتگوی خصوصی E2EE".into(),
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::rtl::fa(&sub))
                                                    .size(11.5)
                                                    .color(MUTED),
                                            )
                                            .truncate(),
                                        );
                                    }
                                },
                            );

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if kind == "ch" && ghost_btn(ui, "مدیریت کانال").clicked() {
                                    let cid = st.selected.clone();
                                    st.open_channel_profile(&cid);
                                }
                                if icon_circle_btn(ui, NavIcon::Info, st.show_inspector, "جزئیات گفتگو").clicked() {
                                    st.show_inspector = !st.show_inspector;
                                    st.inspector_anim
                                        .set(if st.show_inspector { 1.0 } else { 0.0 });
                                    if st.show_inspector && kind == "c" && st.safety_number.is_none()
                                    {
                                        api.send(ApiCmd::GetSafety {
                                            chat: st.selected.clone(),
                                        });
                                    }
                                }
                                if icon_circle_btn(ui, NavIcon::Search, st.show_search, "جستجو در پیام‌ها").clicked() {
                                    st.show_search = !st.show_search;
                                    st.search_anim.set(if st.show_search { 1.0 } else { 0.0 });
                                }
                                if icon_circle_btn(ui, NavIcon::Palette, false, "تغییر پس‌زمینه چت").clicked() {
                                    st.chat_wallpaper = (st.chat_wallpaper + 1) % 3;
                                }
                                if ghost_btn(ui, "امنیت").clicked() {
                                    st.show_chat_sec_inspector = !st.show_chat_sec_inspector;
                                    if st.show_chat_sec_inspector && st.safety_number.is_none() {
                                        api.send(ApiCmd::GetSafety {
                                            chat: st.selected.clone(),
                                        });
                                    }
                                }
                                if ghost_btn(ui, "گالری").clicked() {
                                    st.show_gallery = !st.show_gallery;
                                }
                                let sel_lbl = if st.multi_select { "لغو انتخاب" } else { "انتخاب" };
                                if ghost_btn(ui, sel_lbl).clicked() {
                                    st.multi_select = !st.multi_select;
                                    if !st.multi_select {
                                        st.selected_mids.clear();
                                    }
                                }
                            });
                        });
                        });

                        // Collapsible Search Bar
                        if st.search_anim.val > 0.05 {
                            ui.add_space(8.0);
                            glass_frame().show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let s_resp = ui.add_sized(
                                        Vec2::new(ui.available_width() - 90.0, 30.0),
                                        egui::TextEdit::singleline(&mut st.search_query)
                                            .hint_text(crate::rtl::fa("جستجو در تاریخچه پیام‌ها (حداقل ۲ حرف)…")),
                                    );
                                    if st.focus_search {
                                        s_resp.request_focus();
                                        st.focus_search = false;
                                    }
                                    if primary_btn(ui, "بگرد").clicked()
                                        && st.search_query.trim().chars().count() >= 2
                                    {
                                        api.send(ApiCmd::SearchChat {
                                            chat: st.selected.clone(),
                                            query: st.search_query.clone(),
                                        });
                                    }
                                });
                                if !st.search_hits.is_empty() {
                                    ui.add_space(6.0);
                                    egui::ScrollArea::vertical()
                                        .id_salt("search_hits")
                                        .max_height(110.0)
                                        .show(ui, |ui| {
                                            for h in st.search_hits.clone() {
                                                let from = h["from"].as_str().unwrap_or("");
                                                let txt = h["text"].as_str().unwrap_or("");
                                                let hit_mid = h["id"].as_str().unwrap_or("").to_string();
                                                let btn = ui.add(
                                                    egui::Button::new(
                                                        RichText::new(crate::rtl::fa(&format!("{from}: {txt}")))
                                                            .size(12.0)
                                                            .color(TEXT_SOFT),
                                                    )
                                                    .frame(false),
                                                );
                                                if btn.hovered() {
                                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                                }
                                                if btn.clicked() && !hit_mid.is_empty() {
                                                    st.jump_to_mid = Some(hit_mid.clone());
                                                    st.highlight_mid = Some((hit_mid, Instant::now()));
                                                }
                                            }
                                        });
                                }
                            });
                        }

                        // Group invite banner
                        if kind == "inv" {
                            ui.add_space(10.0);
                            callout_frame(ACCENT, ACCENT_BG).show(ui, |ui| {
                                let admin = chat_meta["admin"].as_str().unwrap_or("ناشناس");
                                ui.label(
                                    RichText::new(crate::rtl::fa(&format!(
                                        "شما توسط «{admin}» به این گروه دعوت شده‌اید."
                                    )))
                                    .size(13.2)
                                    .color(TEXT),
                                );
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if primary_btn(ui, crate::i18n::tr(st.lang, "قبول و عضویت", "Accept & Join")).clicked() {
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/invite_accept".into(),
                                            body: json!({ "chat": st.selected }),
                                            refresh_chat: "".into(),
                                            tag: "invite_accept".into(),
                                        });
                                    }
                                    if danger_btn(ui, crate::i18n::tr(st.lang, "رد دعوت", "Decline")).clicked() {
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/invite_decline".into(),
                                            body: json!({ "chat": st.selected }),
                                            refresh_chat: "".into(),
                                            tag: "invite_decline".into(),
                                        });
                                    }
                                });
                            });
                            return;
                        }

                        // Pinned message banner (local per chat — no channel comment threads)
                        if let Some(pin_mid) = st.pinned_mids.get(&st.selected).cloned() {
                            if let Some(pm) = st.messages.iter().find(|m| m["id"].as_str() == Some(&pin_mid)) {
                                let ptxt = pm["text"].as_str().filter(|s| !s.is_empty()).unwrap_or("پیام سنجاق‌شده");
                                let pprev = truncate_chars(ptxt, 54);
                                egui::Frame::none()
                                    .fill(PANEL_GLASS)
                                    .stroke(Stroke::new(1.0_f32, ACCENT.linear_multiply(0.35)))
                                    .inner_margin(egui::Margin::symmetric(14.0, 6.0))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            pill_badge(ui, "سنجاق‌شده", ACCENT, ACCENT_BG);
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(crate::rtl::fa(&pprev))
                                                        .size(12.0)
                                                        .color(TEXT_SOFT),
                                                )
                                                .truncate(),
                                            );
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if icon_mini_btn(ui, NavIcon::Close, MUTED, "برداشتن سنجاق").clicked() {
                                                    st.pinned_mids.remove(&st.selected);
                                                }
                                                if ghost_btn(ui, "پرش").clicked() {
                                                    st.jump_to_mid = Some(pin_mid.clone());
                                                    st.highlight_mid = Some((pin_mid, Instant::now()));
                                                }
                                            });
                                        });
                                    });
                            }
                        }

                        // Multi-select bulk action bar
                        if st.multi_select {
                            let cnt = st.selected_mids.len();
                            egui::Frame::none()
                                .fill(ACCENT_BG)
                                .stroke(Stroke::new(1.0_f32, ACCENT.linear_multiply(0.45)))
                                .inner_margin(egui::Margin::symmetric(14.0, 6.0))
                                .show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        pill_badge(ui, &format!("{cnt} پیام انتخاب‌شده"), Color32::WHITE, ACCENT);
                                        if ghost_btn(ui, "کپی").clicked() && cnt > 0 {
                                            let joined: Vec<String> = st
                                                .messages
                                                .iter()
                                                .filter(|m| {
                                                    m["id"]
                                                        .as_str()
                                                        .map(|id| st.selected_mids.contains(id))
                                                        .unwrap_or(false)
                                                })
                                                .filter_map(|m| m["text"].as_str().filter(|t| !t.is_empty()))
                                                .map(|t| t.to_string())
                                                .collect();
                                            if !joined.is_empty() {
                                                ctx.copy_text(joined.join("\n"));
                                                st.notify("متن پیام‌های انتخاب‌شده کپی شد", false);
                                            }
                                        }
                                        if primary_btn(ui, "فوروارد").clicked() && cnt > 0 {
                                            st.show_forward_modal = true;
                                        }
                                        if danger_btn(ui, "حذف").clicked() && cnt > 0 {
                                            let to_del: Vec<String> = st
                                                .messages
                                                .iter()
                                                .filter(|m| {
                                                    let is_mine = m["dir"].as_str() == Some("out");
                                                    let mid_ok = m["id"]
                                                        .as_str()
                                                        .map(|id| st.selected_mids.contains(id))
                                                        .unwrap_or(false);
                                                    is_mine && mid_ok
                                                })
                                                .filter_map(|m| m["id"].as_str().map(|s| s.to_string()))
                                                .collect();
                                            let del_count = to_del.len();
                                            for mid in to_del {
                                                api.send(ApiCmd::Post {
                                                    endpoint: "/api/del".into(),
                                                    body: json!({ "chat": st.selected, "mid": mid }),
                                                    refresh_chat: st.selected.clone(),
                                                    tag: "del".into(),
                                                });
                                            }
                                            st.multi_select = false;
                                            st.selected_mids.clear();
                                            if del_count > 0 {
                                                st.notify(format!("{del_count} پیام حذف شد"), false);
                                            } else {
                                                st.notify("فقط پیام‌های ارسالی خودتان قابل حذف است", true);
                                            }
                                        }
                                        if ghost_btn(ui, "لغو").clicked() {
                                            st.multi_select = false;
                                            st.selected_mids.clear();
                                        }
                                    });
                                });
                        }

                        // Messages ScrollArea
                        let composer_reserve = if st.reply_to.is_some() || st.editing_mid.is_some()
                        {
                            104.0
                        } else {
                            68.0
                        };
                        let msg_h = (ui.available_height() - composer_reserve).max(140.0);



                        if st.chat_wallpaper == 2 {
                            let wp_rect = egui::Rect::from_min_size(
                                ui.cursor().min,
                                Vec2::new(ui.available_width(), msg_h),
                            );
                            let p = ui.painter_at(wp_rect);
                            let dot_col = Color32::from_rgba_unmultiplied(150, 165, 190, 9);
                            let mut y = wp_rect.top() + 14.0;
                            let mut row = 0;
                            while y < wp_rect.bottom() {
                                let mut x = wp_rect.left() + if row % 2 == 0 { 14.0 } else { 28.0 };
                                while x < wp_rect.right() {
                                    p.circle_filled(egui::pos2(x, y), 1.2_f32, dot_col);
                                    x += 28.0;
                                }
                                y += 28.0;
                                row += 1;
                            }
                        }

                        egui::ScrollArea::vertical()
                            .id_salt("msg_scroll")
                            .stick_to_bottom(true)
                            .max_height(msg_h)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.add_space(10.0);
                                ui.vertical_centered(|ui| {
                                    ui.label(
                                        RichText::new(crate::rtl::fa("پیام‌ها با رمزنگاری سرتاسری محافظت می‌شوند"))
                                            .size(11.5)
                                            .color(MUTED),
                                    );
                                });
                                let key_changed = chat_meta["chain_bad"].as_bool().unwrap_or(false)
                                    || chat_meta["key_changed"].as_bool().unwrap_or(false);
                                if key_changed && !st.dismissed_key_alerts.contains(&st.selected) {
                                    ui.add_space(6.0);
                                    egui::Frame::none()
                                        .fill(WARN_BG)
                                        .rounding(Rounding::same(12.0))
                                        .stroke(Stroke::new(1.0_f32, WARN))
                                        .inner_margin(egui::Margin::symmetric(14.0, 9.0))
                                        .show(ui, |ui| {
                                            ui.vertical_centered(|ui| {
                                                ui.label(
                                                    RichText::new(crate::rtl::fa("هشدار امنیتی: کلید عمومی یا زنجیره رمزنگاری این مخاطب تغییر کرده است"))
                                                        .size(12.0)
                                                        .strong()
                                                        .color(WARN),
                                                );
                                                ui.add_space(6.0);
                                                ui.horizontal(|ui| {
                                                    if ghost_btn(ui, "تأیید مجدد کلید").clicked() {
                                                        st.show_inspector = true;
                                                        st.inspector_anim.set(1.0);
                                                        api.send(ApiCmd::GetSafety {
                                                            chat: st.selected.clone(),
                                                        });
                                                    }
                                                    if ghost_btn(ui, "متوجه شدم").clicked() {
                                                        st.dismissed_key_alerts.insert(st.selected.clone());
                                                    }
                                                });
                                            });
                                        });
                                }
                                ui.add_space(8.0);
                                let msgs = st.messages.clone();
                                if msgs.is_empty() {
                                    ui.add_space(56.0);
                                    empty_state(
                                        ui,
                                        NavIcon::Lock,
                                        "هنوز پیامی ارسال نشده است",
                                        Some("اولین پیام رمزنگاری‌شده خود را بنویسید"),
                                    );
                                }
                                let msg_area_w = ui.available_width().max(260.0);
                                let total_msgs = msgs.len();
                                let skip_count = total_msgs.saturating_sub(st.visible_msg_limit);
                                let visible_msgs = &msgs[skip_count..];
                                egui::Frame::none()
                                    .inner_margin(egui::Margin::symmetric(16.0, 4.0))
                                    .show(ui, |ui| {
                                        let list_inner_w = (msg_area_w - 32.0).max(220.0);
                                        ui.set_max_width(list_inner_w);
                                        if skip_count > 0 {
                                            ui.vertical_centered(|ui| {
                                                if ghost_btn(
                                                    ui,
                                                    &format!("نمایش پیام‌های قبلی ({skip_count} باقی‌مانده)"),
                                                )
                                                .clicked()
                                                {
                                                    st.visible_msg_limit = st.visible_msg_limit.saturating_add(80);
                                                }
                                            });
                                            ui.add_space(8.0);
                                        }
                                        for (idx, m) in visible_msgs.iter().enumerate() {
                                            let dir = m["dir"].as_str().unwrap_or("in");
                                            let from = m["from"].as_str().unwrap_or("");
                                            let k = m["kind"].as_str().unwrap_or("msg");
                                            let prev_same = idx > 0 && k != "deleted" && {
                                                let pm = &visible_msgs[idx - 1];
                                                pm["kind"].as_str().unwrap_or("msg") != "deleted"
                                                    && pm["dir"].as_str().unwrap_or("in") == dir
                                                    && pm["from"].as_str().unwrap_or("") == from
                                            };
                                            let next_same = idx + 1 < visible_msgs.len() && k != "deleted" && {
                                                let nm = &visible_msgs[idx + 1];
                                                nm["kind"].as_str().unwrap_or("msg") != "deleted"
                                                    && nm["dir"].as_str().unwrap_or("in") == dir
                                                    && nm["from"].as_str().unwrap_or("") == from
                                            };
                                            render_message_bubble(ui, st, api, m, kind, prev_same, next_same, list_inner_w);
                                        }
                                    });
                            });

                        ui.add_space(6.0);

                        // Reply / Edit banner
                        if let Some((_, prev)) = &st.reply_to.clone() {
                            egui::Frame::none()
                                .fill(ACCENT_BG)
                                .rounding(Rounding::same(10.0))
                                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(crate::rtl::fa(&format!("پاسخ به: {prev}")))
                                                .size(12.0)
                                                .color(TEXT_SOFT),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if icon_mini_btn(ui, NavIcon::Close, TEXT, "لغو پاسخ").clicked() {
                                                    st.reply_to = None;
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(4.0);
                        } else if st.editing_mid.is_some() {
                            egui::Frame::none()
                                .fill(WARN_BG)
                                .rounding(Rounding::same(10.0))
                                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(crate::rtl::fa("در حال ویرایش پیام"))
                                                .size(12.0)
                                                .strong()
                                                .color(WARN),
                                        );
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if icon_mini_btn(ui, NavIcon::Close, WARN, "لغو ویرایش").clicked() {
                                                    st.editing_mid = None;
                                                    st.draft.clear();
                                                }
                                            },
                                        );
                                    });
                                });
                            ui.add_space(4.0);
                        }

                        // Floating Glass Pill Composer Bar
                        egui::Frame::none()
                            .fill(Color32::TRANSPARENT)
                            .inner_margin(egui::Margin::symmetric(16.0, 10.0))
                            .show(ui, |ui| {
                        // Auto-finalize if max recording duration (5m) reached
                        let auto_finalize = st
                            .voice_rec
                            .as_ref()
                            .map(|r| r.is_auto_stopped())
                            .unwrap_or(false);
                        if auto_finalize {
                            if let Some(rec) = st.voice_rec.take() {
                                match rec.stop_and_save() {
                                    Ok((path, dur)) => {
                                        api.send(ApiCmd::UploadFile {
                                            chat: st.selected.clone(),
                                            path,
                                            view_once: false,
                                        });
                                        st.notify(format!("ارسال پیام صوتی ({dur} ثانیه)…"), false);
                                    }
                                    Err(e) => st.notify(e, true),
                                }
                            }
                        }

                        egui::Frame::none()
                            .fill(PANEL_GLASS)
                            .rounding(Rounding::same(24.0))
                            .stroke(Stroke::new(
                                1.0_f32,
                                if st.voice_rec.is_some() {
                                    DANGER.linear_multiply(0.55)
                                } else {
                                    LINE
                                },
                            ))
                            .inner_margin(egui::Margin::symmetric(12.0, 7.0))
                            .show(ui, |ui| {
                        if let Some(rec_ref) = st.voice_rec.as_ref() {
                            let elapsed = rec_ref.elapsed_secs();
                            let timer_txt = format!("{}:{:02}", elapsed / 60, elapsed % 60);
                            let levels = rec_ref.recent_levels();
                            let pulse = ((ui.input(|i| i.time) * 4.2).sin() * 0.5 + 0.5) as f32;
                            let mut do_cancel = false;
                            let mut do_send = false;
                            ui.horizontal(|ui| {
                                let (dot_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                ui.painter().circle_filled(
                                    dot_r.center(),
                                    4.5 + pulse * 1.4,
                                    DANGER.linear_multiply(0.45 + pulse * 0.55),
                                );
                                ui.label(
                                    RichText::new(timer_txt)
                                        .size(13.0)
                                        .strong()
                                        .color(TEXT),
                                );
                                ui.add_space(6.0);

                                let avail_wave = (ui.available_width() - 150.0).max(80.0);
                                let (wave_rect, _) = ui.allocate_exact_size(
                                    Vec2::new(avail_wave, 26.0),
                                    Sense::hover(),
                                );
                                let count = levels.len().max(1);
                                let bar_gap = 2.0_f32;
                                let bar_w =
                                    ((wave_rect.width() - bar_gap * (count as f32 - 1.0)) / count as f32)
                                        .clamp(2.0, 4.5);
                                let mid_y = wave_rect.center().y;
                                for (idx, &lv) in levels.iter().enumerate() {
                                    let x = wave_rect.left() + idx as f32 * (bar_w + bar_gap);
                                    let h = (lv * 22.0).clamp(3.0, 22.0);
                                    let br = egui::Rect::from_min_size(
                                        egui::Pos2::new(x, mid_y - h * 0.5),
                                        Vec2::new(bar_w, h),
                                    );
                                    let col = if idx + 4 >= count {
                                        Color32::from_rgb(56, 204, 132)
                                    } else {
                                        ACCENT.linear_multiply(0.75)
                                    };
                                    ui.painter().rect_filled(br, Rounding::same(2.0), col);
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let (send_r, send_resp) =
                                        ui.allocate_exact_size(Vec2::splat(34.0), Sense::click());
                                    if send_resp.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    ui.painter().circle_filled(
                                        send_r.center(),
                                        17.0,
                                        if send_resp.hovered() {
                                            Color32::from_rgb(46, 184, 118)
                                        } else {
                                            Color32::from_rgb(36, 162, 102)
                                        },
                                    );
                                    draw_vector_icon(
                                        ui.painter(),
                                        send_r.center(),
                                        16.0,
                                        NavIcon::Send,
                                        Color32::WHITE,
                                    );
                                    if send_resp
                                        .on_hover_text(crate::rtl::fa("توقف و ارسال پیام صوتی"))
                                        .clicked()
                                    {
                                        do_send = true;
                                    }

                                    ui.add_space(6.0);
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new(crate::rtl::fa("لغو"))
                                                    .size(12.0)
                                                    .strong()
                                                    .color(DANGER),
                                            )
                                            .fill(DANGER.linear_multiply(0.14))
                                            .stroke(Stroke::new(1.0_f32, DANGER.linear_multiply(0.35)))
                                            .rounding(Rounding::same(99.0))
                                            .min_size(Vec2::new(56.0, 30.0)),
                                        )
                                        .clicked()
                                    {
                                        do_cancel = true;
                                    }
                                });
                            });
                            if do_cancel {
                                if let Some(rec) = st.voice_rec.take() {
                                    rec.cancel();
                                }
                                st.notify("ضبط پیام صوتی لغو شد", false);
                            } else if do_send {
                                if let Some(rec) = st.voice_rec.take() {
                                    match rec.stop_and_save() {
                                        Ok((path, dur)) => {
                                            api.send(ApiCmd::UploadFile {
                                                chat: st.selected.clone(),
                                                path,
                                                view_once: false,
                                            });
                                            st.notify(
                                                format!("در حال ارسال پیام صوتی ({dur} ثانیه)…"),
                                                false,
                                            );
                                        }
                                        Err(e) => st.notify(e, true),
                                    }
                                }
                            }
                        } else {
                        ui.horizontal(|ui| {
                            if icon_circle_btn(
                                ui,
                                NavIcon::Attach,
                                false,
                                "ارسال فایل (انتخاب از سیستم یا کشیدن و رها کردن)",
                            )
                            .clicked()
                            {
                                if let Some(picked) = rfd::FileDialog::new()
                                    .set_title("انتخاب فایل برای ارسال رمزنگاری‌شده")
                                    .pick_file()
                                {
                                    st.upload_path_buf = picked.to_string_lossy().to_string();
                                }
                                st.show_upload_modal = true;
                            }

                            let (mic_r, mic_resp) =
                                ui.allocate_exact_size(Vec2::splat(34.0), Sense::click());
                            if mic_resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            ui.painter().circle_filled(
                                mic_r.center(),
                                17.0,
                                if mic_resp.hovered() { PANEL_HOVER } else { PANEL_GLASS },
                            );
                            ui.painter().circle_stroke(
                                mic_r.center(),
                                17.0,
                                Stroke::new(1.0_f32, LINE_SOFT),
                            );
                            draw_mic_icon(ui.painter(), mic_r.center(), TEXT_SOFT);
                            let mic_resp = mic_resp.on_hover_text(crate::rtl::fa(
                                "ضبط زنده پیام صوتی با میکروفون",
                            ));
                            if mic_resp.clicked() {
                                match crate::voice::VoiceRecorder::start() {
                                    Ok(rec) => {
                                        st.voice_rec = Some(rec);
                                        st.last_activity = Instant::now();
                                    }
                                    Err(e) => {
                                        st.notify(e, true);
                                    }
                                }
                            }

                            let ttl_clicked = if st.ttl_secs == 0 {
                                icon_circle_btn(
                                    ui,
                                    NavIcon::Timer,
                                    false,
                                    "زمان نابودی خودکار پیام (TTL)",
                                )
                                .clicked()
                            } else {
                                let ttl_label = match st.ttl_secs {
                                    30 => "30s",
                                    300 => "5m",
                                    3600 => "1h",
                                    _ => "24h",
                                };
                                ui.add(
                                    egui::Button::new(
                                        RichText::new(ttl_label)
                                            .size(11.5)
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(ACCENT)
                                    .rounding(Rounding::same(99.0))
                                    .min_size(Vec2::new(36.0, 30.0)),
                                )
                                .on_hover_text(crate::rtl::fa("زمان نابودی خودکار پیام (TTL)"))
                                .clicked()
                            };
                            if ttl_clicked {
                                st.ttl_secs = match st.ttl_secs {
                                    0 => 30,
                                    30 => 300,
                                    300 => 3600,
                                    3600 => 86400,
                                    _ => 0,
                                };
                            }

                            // Up arrow shortcut: edit most recent sent text message when composer is empty
                            if st.draft.trim().is_empty()
                                && !st.show_search
                                && !st.show_cmd_palette
                                && !st.show_gallery
                                && !st.show_forward_modal
                                && st.pending_crop.is_none()
                                && st.channel_profile_id.is_none()
                                && ui.input(|i| i.key_pressed(egui::Key::ArrowUp))
                            {
                                if let Some(last_mine) = st.messages.iter().rev().find(|m| {
                                    m["dir"].as_str() == Some("out")
                                        && m["kind"].as_str().unwrap_or("msg") != "deleted"
                                        && m["text"].as_str().map(|t| !t.trim().is_empty()).unwrap_or(false)
                                }) {
                                    if let (Some(lmid), Some(ltxt)) = (
                                        last_mine["id"].as_str(),
                                        last_mine["text"].as_str(),
                                    ) {
                                        st.editing_mid = Some(lmid.to_string());
                                        st.draft = ltxt.to_string();
                                        st.reply_to = None;
                                    }
                                }
                            }

                            let input_w = (ui.available_width() - 52.0).max(120.0);
                            let resp = egui::Frame::none()
                                .fill(BG_ELEVATED)
                                .rounding(Rounding::same(20.0))
                                .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                                .inner_margin(egui::Margin::symmetric(14.0, 7.0))
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut st.draft)
                                            .frame(false)
                                            .desired_rows(1)
                                            .desired_width(input_w - 28.0)
                                            .hint_text(crate::i18n::tr_fa(st.lang, "پیام خود را بنویسید…", "Write a message…")),
                                    )
                                })
                                .inner;
                            if resp.changed()
                                && st.send_typing_ind
                                && kind != "ch"
                                && st.last_typing_sent.elapsed() > Duration::from_secs(3)
                            {
                                st.last_typing_sent = Instant::now();
                                api.send(ApiCmd::Typing {
                                    chat: st.selected.clone(),
                                });
                            }

                            let enter_send = ui.input(|i| {
                                i.key_pressed(egui::Key::Enter) && !i.modifiers.shift
                            }) && !st.draft.trim().is_empty();
                            let (send_rect, send_btn) =
                                ui.allocate_exact_size(Vec2::splat(36.0), Sense::click());
                            if send_btn.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            let has_draft = !st.draft.trim().is_empty();
                            let send_bg = if !has_draft && st.editing_mid.is_none() {
                                PANEL_HOVER
                            } else if send_btn.hovered() {
                                crate::theme::ACCENT_HOVER
                            } else {
                                ACCENT
                            };
                            ui.painter().circle_filled(send_rect.center(), 18.0, send_bg);
                            if st.editing_mid.is_some() {
                                draw_single_tick(ui.painter(), send_rect.center(), 6.0, Color32::WHITE);
                            } else {
                                draw_vector_icon(
                                    &ui.painter(),
                                    send_rect.center(),
                                    16.0,
                                    NavIcon::Send,
                                    Color32::WHITE,
                                );
                            }
                            if (send_btn.clicked() || enter_send)
                                && !st.draft.trim().is_empty()
                            {
                                let text = st.draft.trim().to_string();
                                if let Some(mid) = st.editing_mid.take() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/edit".into(),
                                        body: json!({
                                            "chat": st.selected,
                                            "mid": mid,
                                            "text": text
                                        }),
                                        refresh_chat: st.selected.clone(),
                                        tag: "edit".into(),
                                    });
                                } else {
                                    let reply_opt = st.reply_to.take();
                                    let opt_ts = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs() as i64)
                                        .unwrap_or(0);
                                    let opt_id = format!("opt_{opt_ts}_{}", st.messages.len());
                                    let mut body = json!({
                                        "chat": st.selected,
                                        "text": text,
                                        "ttl": st.ttl_secs
                                    });
                                    let mut opt_msg = json!({
                                        "id": opt_id,
                                        "dir": "out",
                                        "from": st.me["id"].as_str().unwrap_or("me"),
                                        "kind": "text",
                                        "text": text,
                                        "ts": opt_ts,
                                        "delivery": "pending",
                                        "opt_pending": true,
                                    });
                                    if let Some((rid, rprev)) = reply_opt {
                                        body["reply"] = json!({ "i": rid, "x": rprev });
                                        opt_msg["reply"] = json!({ "i": rid, "x": rprev });
                                    }
                                    // Optimistic UI: append pending bubble immediately (0ms perceived latency).
                                    st.messages.push(opt_msg);
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/send".into(),
                                        body,
                                        refresh_chat: st.selected.clone(),
                                        tag: "send".into(),
                                    });
                                }
                                st.draft.clear();
                                st.last_activity = Instant::now();
                            }
                        });
                        }
                        });
                        });
                    });
            },
        );

        // ── 3. Animated Right Inspector Drawer ───────────────────────────────
        if insp_w > 4.0 {
            ui.add_space(gap);
            ui.allocate_ui_with_layout(
                Vec2::new(insp_w, ui.available_height()),
                Layout::top_down(Align::LEFT),
                |ui| {
                    ui.set_clip_rect(ui.max_rect());
                    render_inspector(ui, st, api);
                },
            );
        }
    });
}

fn render_message_bubble(
    ui: &mut egui::Ui,
    st: &mut AppState,
    api: &ApiBridge,
    m: &Value,
    chat_kind: &str,
    prev_same: bool,
    next_same: bool,
    chat_inner_w: f32,
) {
    let dir = m["dir"].as_str().unwrap_or("in");
    let mine = dir == "out";
    let kind = m["kind"].as_str().unwrap_or("msg");
    let text = m["text"].as_str().unwrap_or("");
    let from = m["from"].as_str().unwrap_or("");
    let mid = m["id"].as_str().unwrap_or("").to_string();
    let ts = m["ts"].as_i64().unwrap_or(0);
    let edited = m["ed"].as_i64().unwrap_or(0) == 1;
    let pend = m["pend"].as_i64().unwrap_or(0) == 1;
    let bad = m["bad"].as_i64().unwrap_or(0) == 1;
    let seen = m["seen"].as_bool().unwrap_or(false);
    let ttl = m["ttl"].as_u64().unwrap_or(0);

    let row_w = chat_inner_w.min(ui.available_width()).max(220.0);
    let max_w = (row_w * 0.68).clamp(180.0, 520.0);
    let (pad_x, pad_y) = if st.compact_mode { (10.0, 5.0) } else { (13.0, 9.0) };
    let inner_max_w = (max_w - pad_x * 2.0).max(140.0);

    let align = if mine {
        Layout::right_to_left(Align::TOP)
    } else {
        Layout::left_to_right(Align::TOP)
    };

    let row_rect_start = ui.cursor().min;
    let row_resp = ui.allocate_ui_with_layout(Vec2::new(row_w, 0.0), align, |ui| {
        ui.set_max_width(row_w);
        ui.spacing_mut().item_spacing.x = 6.0;

        let fill = if kind == "deleted" {
            BG_ELEVATED
        } else if mine {
            BUBBLE_OUT
        } else {
            BUBBLE_IN
        };
        let is_selected = !mid.is_empty() && st.selected_mids.contains(&mid);
        let border = if is_selected {
            Stroke::new(2.0_f32, ACCENT)
        } else if bad {
            Stroke::new(1.2_f32, DANGER)
        } else {
            Stroke::NONE
        };
        let _ = (BUBBLE_OUT_BORDER, BUBBLE_IN_BORDER);

        let rounding = if next_same { Rounding::same(14.0) } else { bubble_rounding(mine) };

        let resp = egui::Frame::none()
            .fill(fill)
            .rounding(rounding)
            .stroke(border)
            .inner_margin(egui::Margin::symmetric(pad_x, pad_y))
            .show(ui, |ui| {
                // Reset inner flow to vertical top_down WITHOUT forcing full row width!
                // Using vertical + Align::Min keeps short messages like "asdad" snug to content.
                let mut content_w = 0.0_f32;
                if !text.is_empty() {
                    let g = ui.painter().layout_no_wrap(
                        crate::rtl::fa(text),
                        egui::FontId::proportional(13.8),
                        TEXT,
                    );
                    content_w = content_w.max(g.size().x + 4.0);
                }
                if m.get("file").is_some() {
                    content_w = content_w.max(220.0);
                }
                if m.get("q").is_some() {
                    content_w = content_w.max(160.0);
                }
                // Minimum width for timestamp + status ticks
                content_w = content_w.max(if mine && kind != "deleted" { 72.0 } else { 48.0 });
                let bubble_inner_w = content_w.min(inner_max_w);
                ui.scope(|ui| {
                    ui.set_max_width(bubble_inner_w);
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                    ui.set_max_width(bubble_inner_w);

                    // Sender name in groups/channels (only on first message in group)
                    if !prev_same && !mine && (chat_kind == "g" || chat_kind == "ch") && !from.is_empty() {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::rtl::fa(from))
                                    .strong()
                                    .size(11.5)
                                    .color(TEAL),
                            )
                            .truncate(),
                        );
                        ui.add_space(2.0);
                    }

                    // Quoted reply
                    if let Some(q) = m.get("q") {
                        if let Some(qx) = q["x"].as_str() {
                            if !qx.is_empty() {
                                let q_resp = egui::Frame::none()
                                    .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 65))
                                    .rounding(Rounding::same(8.0))
                                    .inner_margin(egui::Margin::symmetric(10.0, 5.0))
                                    .show(ui, |ui| {
                                        ui.set_max_width((inner_max_w - 22.0).max(100.0));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::rtl::fa(&format!("پاسخ: {qx}")))
                                                    .size(11.5)
                                                    .color(TEXT_SOFT),
                                            )
                                            .wrap(),
                                        );
                                    });
                                let bar = egui::Rect::from_min_size(
                                    q_resp.response.rect.left_top() + Vec2::new(2.0, 3.0),
                                    Vec2::new(3.0, (q_resp.response.rect.height() - 6.0).max(8.0)),
                                );
                                ui.painter().rect_filled(bar, Rounding::same(2.0), TEAL);
                                ui.add_space(4.0);
                            }
                        }
                    }

                    // File / Media attachment
                    if let Some(f) = m.get("file") {
                        let fname = f["name"].as_str().unwrap_or("فایل");
                        let fmime = f["mime"].as_str().unwrap_or("");
                        let fsize = f["size"].as_u64().unwrap_or(0);
                        let fdur = f["duration"].as_str().unwrap_or("");
                        let sha = f["sha"].as_str().unwrap_or("").to_string();
                        let saved = f["saved"].as_str();
                        let busy = f["busy"].as_bool().unwrap_or(false);

                        let is_vo = f["view_once"].as_bool().unwrap_or(false)
                            || st.view_once_names.contains(fname);
                        let vo_done = !mid.is_empty() && st.view_once_viewed.contains(&mid);
                        let is_video = is_video_file(fname, fmime);
                        let is_audio = is_audio_file(fname, fmime);
                        let is_image = is_image_file(fname, fmime);
                        let resolved_saved = saved.and_then(resolve_saved_path);

                        let mut showed_thumb = false;
                        if vo_done {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(crate::rtl::fa("عکس یک‌بار نمایش مشاهده و پاک شد"))
                                        .italics()
                                        .size(12.0)
                                        .color(MUTED),
                                )
                                .wrap(),
                            );
                            showed_thumb = true;
                        } else if is_image {
                            if let Some(ip) = resolved_saved.as_ref() {
                                let tex_res = load_media_bytes(st, ip).and_then(|bytes| {
                                    let ck = format!("{}:{}", sha, ip.to_string_lossy());
                                    crate::avatar::texture_from_bytes_res(ui.ctx(), &ck, &bytes)
                                });
                                match tex_res {
                                    Ok(tex) => {
                                        if is_vo {
                                            if primary_btn(ui, "مشاهده عکس یک‌بار نمایش (View-Once)").clicked() {
                                                st.lightbox_media = Some((
                                                    fname.to_string(),
                                                    tex,
                                                    if mid.is_empty() { None } else { Some(mid.clone()) },
                                                ));
                                            }
                                            showed_thumb = true;
                                        } else {
                                            let [tw, th] = tex.size();
                                            let w = 240.0_f32.min(inner_max_w - 4.0).max(120.0);
                                            let h = (w * (th as f32 / (tw.max(1) as f32))).clamp(60.0, 260.0);
                                            let (img_rect, img_resp) =
                                                ui.allocate_exact_size(Vec2::new(w, h), Sense::click());
                                            ui.painter().image(
                                                tex.id(),
                                                img_rect,
                                                egui::Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1.0, 1.0)),
                                                Color32::WHITE,
                                            );
                                            if img_resp.hovered() {
                                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                            }
                                            if img_resp.clicked() {
                                                st.lightbox_media = Some((fname.to_string(), tex, None));
                                            }
                                            ui.add_space(4.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                                                if ui.small_button(crate::rtl::fa("باز کردن")).clicked() {
                                                    if let Err(e) = open_media_external(st, ip, fname) {
                                                        st.notify(e, true);
                                                    }
                                                }
                                                if ui.small_button(crate::rtl::fa("ذخیره")).clicked() {
                                                    match save_file_copy_dialog(st, ip, fname) {
                                                        Ok(Some(dest)) => {
                                                            let dn = dest.file_name().and_then(|n| n.to_str()).unwrap_or(fname);
                                                            st.notify(format!("ذخیره شد: {dn}"), false);
                                                        }
                                                        Ok(None) => {}
                                                        Err(e) => st.notify(e, true),
                                                    }
                                                }
                                            });
                                            showed_thumb = true;
                                        }
                                    }
                                    Err(err_msg) => {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(crate::rtl::fa(&format!(
                                                    "خطای نمایش تصویر: {err_msg}"
                                                )))
                                                .size(11.0)
                                                .color(DANGER),
                                            )
                                            .wrap(),
                                        );
                                        ui.add_space(4.0);
                                    }
                                }
                            }
                        } else if is_video {
                            // Polished fixed-max-width 16:9 video card
                            let card_w = (inner_max_w - 4.0).clamp(180.0, 320.0);
                            let preview_h = (card_w * 9.0 / 16.0).round().clamp(108.0, 180.0);
                            let ext_badge = fname
                                .rsplit('.')
                                .next()
                                .filter(|e| !e.is_empty() && e.len() <= 5)
                                .map(|e| e.to_ascii_uppercase())
                                .unwrap_or_else(|| "VIDEO".into());
                            let meta_badge = if !fdur.is_empty() && fsize > 0 {
                                format!("{fdur} · {}", fmt_bytes(fsize))
                            } else if !fdur.is_empty() {
                                fdur.to_string()
                            } else {
                                fmt_bytes(fsize)
                            };

                            let (preview_rect, preview_resp) =
                                ui.allocate_exact_size(Vec2::new(card_w, preview_h), Sense::click());
                            if preview_resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }

                            let p = ui.painter_at(preview_rect);
                            let frame_bg = if preview_resp.hovered() {
                                Color32::from_rgb(20, 26, 40)
                            } else {
                                Color32::from_rgb(13, 17, 27)
                            };
                            p.rect_filled(preview_rect, Rounding::same(10.0), frame_bg);
                            // Subtle top cinema sheen band
                            let sheen_rect = egui::Rect::from_min_max(
                                preview_rect.left_top(),
                                egui::pos2(preview_rect.right(), preview_rect.top() + preview_h * 0.42),
                            );
                            p.rect_filled(
                                sheen_rect,
                                Rounding { nw: 10.0, ne: 10.0, sw: 0.0, se: 0.0 },
                                Color32::from_rgba_unmultiplied(120, 155, 255, 18),
                            );
                            // Subtle bottom vignette strip
                            let bot_rect = egui::Rect::from_min_max(
                                egui::pos2(preview_rect.left(), preview_rect.bottom() - 32.0),
                                preview_rect.right_bottom(),
                            );
                            p.rect_filled(
                                bot_rect,
                                Rounding { nw: 0.0, ne: 0.0, sw: 10.0, se: 10.0 },
                                Color32::from_rgba_unmultiplied(0, 0, 0, 120),
                            );
                            // Frame border
                            p.rect_stroke(
                                preview_rect,
                                Rounding::same(10.0),
                                Stroke::new(
                                    1.0_f32,
                                    if preview_resp.hovered() {
                                        ACCENT.linear_multiply(0.75)
                                    } else {
                                        Color32::from_rgba_unmultiplied(255, 255, 255, 34)
                                    },
                                ),
                            );

                            // Top-left format badge
                            let ext_galley = p.layout_no_wrap(
                                ext_badge,
                                egui::FontId::proportional(10.0),
                                Color32::WHITE,
                            );
                            let ext_rect = egui::Rect::from_min_size(
                                preview_rect.left_top() + Vec2::new(9.0, 9.0),
                                Vec2::new(ext_galley.size().x + 12.0, 18.0),
                            );
                            p.rect_filled(
                                ext_rect,
                                Rounding::same(6.0),
                                Color32::from_rgba_unmultiplied(0, 0, 0, 165),
                            );
                            p.galley(
                                ext_rect.center() - ext_galley.size() * 0.5,
                                ext_galley,
                                Color32::WHITE,
                            );

                            // Bottom-right size/duration badge
                            let sz_galley = p.layout_no_wrap(
                                meta_badge,
                                egui::FontId::proportional(10.0),
                                Color32::from_rgb(225, 232, 245),
                            );
                            let sz_rect = egui::Rect::from_min_size(
                                egui::pos2(
                                    preview_rect.right() - sz_galley.size().x - 21.0,
                                    preview_rect.bottom() - 25.0,
                                ),
                                Vec2::new(sz_galley.size().x + 12.0, 18.0),
                            );
                            p.rect_filled(
                                sz_rect,
                                Rounding::same(6.0),
                                Color32::from_rgba_unmultiplied(0, 0, 0, 165),
                            );
                            p.galley(
                                sz_rect.center() - sz_galley.size() * 0.5,
                                sz_galley,
                                Color32::from_rgb(225, 232, 245),
                            );

                            // Centered translucent play circle + vector play triangle
                            let play_c = preview_rect.center();
                            let play_r = if preview_resp.hovered() { 26.0 } else { 24.0 };
                            p.circle_filled(
                                play_c,
                                play_r,
                                Color32::from_rgba_unmultiplied(
                                    10,
                                    14,
                                    24,
                                    if preview_resp.hovered() { 215 } else { 185 },
                                ),
                            );
                            p.circle_stroke(
                                play_c,
                                play_r,
                                Stroke::new(1.5_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 195)),
                            );
                            let tri = vec![
                                egui::pos2(play_c.x - 6.0, play_c.y - 9.0),
                                egui::pos2(play_c.x - 6.0, play_c.y + 9.0),
                                egui::pos2(play_c.x + 10.0, play_c.y),
                            ];
                            p.add(egui::Shape::convex_polygon(tri, Color32::WHITE, Stroke::NONE));

                            if preview_resp.clicked() {
                                if let Some(path) = resolved_saved.as_ref() {
                                    if let Err(e) = open_media_external(st, path, fname) {
                                        st.notify(e, true);
                                    }
                                } else if !sha.is_empty() && !busy {
                                    api.send(ApiCmd::DownloadFile {
                                        sha: sha.clone(),
                                        chat: st.selected.clone(),
                                    });
                                    st.notify("در حال دریافت ویدیو…", false);
                                }
                            }

                            // Truncated filename below preview (never overlapping)
                            ui.add_space(6.0);
                            let disp_name = truncate_middle(fname, 36);
                            let fname_lbl = ui.add_sized(
                                [card_w, 18.0],
                                egui::Label::new(
                                    RichText::new(&disp_name)
                                        .strong()
                                        .size(12.2)
                                        .color(TEXT),
                                )
                                .truncate(),
                            );
                            fname_lbl.on_hover_text(fname);

                            // Action buttons row
                            ui.add_space(5.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                                if let Some(path) = resolved_saved.as_ref() {
                                    if primary_btn(ui, "پخش / باز کردن").clicked() {
                                        if let Err(e) = open_media_external(st, path, fname) {
                                            st.notify(e, true);
                                        }
                                    }
                                    if ghost_btn(ui, "ذخیره").clicked() {
                                        match save_file_copy_dialog(st, path, fname) {
                                            Ok(Some(dest)) => {
                                                let dn = dest
                                                    .file_name()
                                                    .and_then(|n| n.to_str())
                                                    .unwrap_or(fname);
                                                st.notify(format!("ذخیره شد: {dn}"), false);
                                            }
                                            Ok(None) => {}
                                            Err(e) => st.notify(e, true),
                                        }
                                    }
                                } else if saved.is_some() {
                                    pill_badge(ui, "ذخیره شده", OK, OK_BG);
                                } else if busy {
                                    pill_badge(ui, "در حال دریافت…", WARN, WARN_BG);
                                } else if ghost_btn(ui, "دریافت").clicked() && !sha.is_empty() {
                                    api.send(ApiCmd::DownloadFile {
                                        sha: sha.clone(),
                                        chat: st.selected.clone(),
                                    });
                                }
                            });

                            showed_thumb = true;
                        }

                        if !showed_thumb && is_audio {
                            let card_w = (inner_max_w - 4.0).clamp(200.0, 310.0);
                            egui::Frame::none()
                                .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 62))
                                .rounding(Rounding::same(12.0))
                                .stroke(Stroke::new(1.0_f32, ACCENT.linear_multiply(0.32)))
                                .inner_margin(egui::Margin::symmetric(10.0, 9.0))
                                .show(ui, |ui| {
                                    ui.set_max_width((card_w - 20.0).max(160.0));
                                    let voice_key = if !mid.is_empty() { mid.clone() } else { sha.clone() };
                                    let is_this_playing = st.voice_player.playing_msg_id() == Some(voice_key.as_str());
                                    let is_this_paused = is_this_playing && st.voice_player.is_paused();
                                    let cur_prog = if is_this_playing { st.voice_player.progress() } else { 0.0 };
                                    let is_wav = fname.to_ascii_lowercase().ends_with(".wav")
                                        || fmime.to_ascii_lowercase().contains("wav");
                                    ui.horizontal(|ui| {
                                        let (play_r, play_resp) =
                                            ui.allocate_exact_size(Vec2::splat(34.0), Sense::click());
                                        if play_resp.hovered() {
                                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }
                                        ui.painter().circle_filled(
                                            play_r.center(),
                                            17.0,
                                            if is_this_playing && !is_this_paused {
                                                TEAL
                                            } else if play_resp.hovered() {
                                                crate::theme::ACCENT_HOVER
                                            } else {
                                                ACCENT
                                            },
                                        );
                                        let pc = play_r.center();
                                        if is_this_playing && !is_this_paused {
                                            let b1 = egui::Rect::from_center_size(egui::pos2(pc.x - 4.0, pc.y), Vec2::new(3.5, 13.0));
                                            let b2 = egui::Rect::from_center_size(egui::pos2(pc.x + 4.0, pc.y), Vec2::new(3.5, 13.0));
                                            ui.painter().rect_filled(b1, Rounding::same(1.0), Color32::WHITE);
                                            ui.painter().rect_filled(b2, Rounding::same(1.0), Color32::WHITE);
                                        } else {
                                            let tri = vec![
                                                egui::pos2(pc.x - 4.0, pc.y - 6.5),
                                                egui::pos2(pc.x - 4.0, pc.y + 6.5),
                                                egui::pos2(pc.x + 7.0, pc.y),
                                            ];
                                            ui.painter().add(egui::Shape::convex_polygon(tri, Color32::WHITE, Stroke::NONE));
                                        }
                                        if play_resp.clicked() {
                                            if is_this_playing {
                                                st.voice_player.toggle_pause();
                                            } else if let Some(path) = resolved_saved.as_ref() {
                                                if is_wav {
                                                    match load_media_bytes(st, path) {
                                                        Ok(bytes) => {
                                                            if let Err(e) = st.voice_player.play_wav_bytes(voice_key.clone(), bytes, st.audio_speed) {
                                                                st.notify(e, true);
                                                            }
                                                        }
                                                        Err(e) => st.notify(e, true),
                                                    }
                                                } else if let Err(e) = open_media_external(st, path, fname) {
                                                    st.notify(e, true);
                                                }
                                            } else if !sha.is_empty() && !busy {
                                                api.send(ApiCmd::DownloadFile {
                                                    sha: sha.clone(),
                                                    chat: st.selected.clone(),
                                                });
                                                st.notify("در حال دریافت پیام صوتی…", false);
                                            }
                                        }

                                        let wf_w = (card_w - 92.0).max(90.0);
                                        let (wf_rect, wf_resp) =
                                            ui.allocate_exact_size(Vec2::new(wf_w, 28.0), Sense::click());
                                        if wf_resp.hovered() {
                                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                        }
                                        if wf_resp.clicked() {
                                            if is_this_playing {
                                                if let Some(pp) = wf_resp.interact_pointer_pos() {
                                                    let frac = ((pp.x - wf_rect.left()) / wf_rect.width().max(1.0)).clamp(0.0, 1.0);
                                                    st.voice_player.seek(frac);
                                                }
                                            } else if let Some(path) = resolved_saved.as_ref() {
                                                if is_wav {
                                                    match load_media_bytes(st, path) {
                                                        Ok(bytes) => {
                                                            if let Err(e) = st.voice_player.play_wav_bytes(voice_key.clone(), bytes, st.audio_speed) {
                                                                st.notify(e, true);
                                                            }
                                                        }
                                                        Err(e) => st.notify(e, true),
                                                    }
                                                } else if let Err(e) = open_media_external(st, path, fname) {
                                                    st.notify(e, true);
                                                }
                                            } else if !sha.is_empty() && !busy {
                                                api.send(ApiCmd::DownloadFile {
                                                    sha: sha.clone(),
                                                    chat: st.selected.clone(),
                                                });
                                                st.notify("در حال دریافت پیام صوتی…", false);
                                            }
                                        }
                                        let bars = 26_usize;
                                        let step = wf_w / bars as f32;
                                        let filled_bars = if is_this_playing {
                                            (cur_prog * bars as f32).ceil() as usize
                                        } else {
                                            0
                                        };
                                        let seed = hash_u64(if !sha.is_empty() { &sha } else { fname });
                                        for i in 0..bars {
                                            let h_hash = seed
                                                .wrapping_mul(6364136223846793005)
                                                .wrapping_add((i as u64 + 1) * 1442695040888963407);
                                            let norm = (((h_hash >> 32) % 100) as f32) / 100.0;
                                            let bh = 5.0 + norm * 20.0;
                                            let bx = wf_rect.left() + i as f32 * step + 1.0;
                                            let bar_rect = egui::Rect::from_center_size(
                                                egui::pos2(bx + step * 0.32, wf_rect.center().y),
                                                Vec2::new((step * 0.56).max(2.0), bh),
                                            );
                                            let bar_col = if is_this_playing && i < filled_bars {
                                                TEAL
                                            } else {
                                                Color32::from_rgba_unmultiplied(200, 215, 240, 120)
                                            };
                                            ui.painter().rect_filled(bar_rect, Rounding::same(2.0), bar_col);
                                        }
                                    });

                                    ui.add_space(4.0);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(truncate_middle(fname, 30))
                                                .size(11.4)
                                                .strong()
                                                .color(TEXT),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(fname);
                                    ui.add_space(3.0);
                                    ui.horizontal_wrapped(|ui| {
                                        let voice_key_row = if !mid.is_empty() { mid.as_str() } else { sha.as_str() };
                                        let playing_row = st.voice_player.playing_msg_id() == Some(voice_key_row);
                                        let dur_sz = if playing_row {
                                            format!(
                                                "{} / {}",
                                                crate::voice_player::fmt_secs(st.voice_player.position_secs()),
                                                crate::voice_player::fmt_secs(st.voice_player.duration_secs()),
                                            )
                                        } else if !fdur.is_empty() {
                                            format!("{fdur} · {}", fmt_bytes(fsize))
                                        } else {
                                            fmt_bytes(fsize)
                                        };
                                        ui.label(
                                            RichText::new(dur_sz)
                                                .size(10.5)
                                                .color(if mine { BUBBLE_OUT_META } else { MUTED }),
                                        );
                                        let spd_lbl = if (st.audio_speed - 1.5).abs() < 0.05 {
                                            "1.5×"
                                        } else if (st.audio_speed - 2.0).abs() < 0.05 {
                                            "2×"
                                        } else {
                                            "1×"
                                        };
                                        if ui.small_button(spd_lbl).on_hover_text(crate::rtl::fa("تغییر سرعت پخش")).clicked() {
                                            st.audio_speed = if (st.audio_speed - 1.0).abs() < 0.05 {
                                                1.5
                                            } else if (st.audio_speed - 1.5).abs() < 0.05 {
                                                2.0
                                            } else {
                                                1.0
                                            };
                                            st.voice_player.set_speed(st.audio_speed);
                                        }
                                        if let Some(path) = resolved_saved.as_ref() {
                                            let is_wav_row = fname.to_ascii_lowercase().ends_with(".wav")
                                                || fmime.to_ascii_lowercase().contains("wav");
                                            let btn_lbl = if playing_row && !st.voice_player.is_paused() {
                                                "توقف"
                                            } else {
                                                "پخش"
                                            };
                                            if ui.small_button(crate::rtl::fa(btn_lbl)).clicked() {
                                                if playing_row {
                                                    st.voice_player.toggle_pause();
                                                } else if is_wav_row {
                                                    match load_media_bytes(st, path) {
                                                        Ok(bytes) => {
                                                            if let Err(e) = st.voice_player.play_wav_bytes(voice_key_row.to_string(), bytes, st.audio_speed) {
                                                                st.notify(e, true);
                                                            }
                                                        }
                                                        Err(e) => st.notify(e, true),
                                                    }
                                                } else if let Err(e) = open_media_external(st, path, fname) {
                                                    st.notify(e, true);
                                                }
                                            }
                                            if ui.small_button(crate::rtl::fa("ذخیره")).clicked() {
                                                if let Ok(Some(dest)) = save_file_copy_dialog(st, path, fname) {
                                                    let dn = dest.file_name().and_then(|n| n.to_str()).unwrap_or(fname);
                                                    st.notify(format!("ذخیره شد: {dn}"), false);
                                                }
                                            }
                                        } else if busy {
                                            pill_badge(ui, "در حال دریافت…", WARN, WARN_BG);
                                        } else if ui.small_button(crate::rtl::fa("دریافت")).clicked() && !sha.is_empty() {
                                            api.send(ApiCmd::DownloadFile {
                                                sha: sha.clone(),
                                                chat: st.selected.clone(),
                                            });
                                        }
                                    });
                                });
                            showed_thumb = true;
                        }

                        if !showed_thumb {
                            let card_w = (inner_max_w - 4.0).clamp(160.0, 320.0);
                            egui::Frame::none()
                                .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 50))
                                .rounding(Rounding::same(10.0))
                                .inner_margin(egui::Margin::same(10.0))
                                .show(ui, |ui| {
                                    ui.set_max_width((card_w - 20.0).max(120.0));
                                    let disp_name = truncate_middle(fname, 36);
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&disp_name)
                                                .strong()
                                                .size(12.4)
                                                .color(TEXT),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(fname);
                                    ui.add_space(2.0);
                                    ui.label(
                                        RichText::new(fmt_bytes(fsize))
                                            .size(11.0)
                                            .color(if mine { BUBBLE_OUT_META } else { MUTED }),
                                    );
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                                        if let Some(path) = resolved_saved.as_ref() {
                                            if ghost_btn(ui, "باز کردن").clicked() {
                                                if let Err(e) = open_media_external(st, path, fname) {
                                                    st.notify(e, true);
                                                }
                                            }
                                            if ghost_btn(ui, "ذخیره").clicked() {
                                                match save_file_copy_dialog(st, path, fname) {
                                                    Ok(Some(dest)) => {
                                                        let dn = dest
                                                            .file_name()
                                                            .and_then(|n| n.to_str())
                                                            .unwrap_or(fname);
                                                        st.notify(format!("ذخیره شد: {dn}"), false);
                                                    }
                                                    Ok(None) => {}
                                                    Err(e) => st.notify(e, true),
                                                }
                                            }
                                            pill_badge(ui, "ذخیره شده", OK, OK_BG);
                                        } else if busy {
                                            pill_badge(ui, "در حال دریافت…", WARN, WARN_BG);
                                        } else if ghost_btn(
                                            ui,
                                            if saved.is_some() { "دریافت مجدد" } else { "دریافت" },
                                        )
                                        .clicked()
                                            && !sha.is_empty()
                                        {
                                            api.send(ApiCmd::DownloadFile {
                                                sha,
                                                chat: st.selected.clone(),
                                            });
                                            st.notify("در حال دریافت فایل…", false);
                                        }
                                    });
                                });
                        }
                        ui.add_space(4.0);
                    }

                    // Body text
                    if kind == "deleted" {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::rtl::fa("این پیام حذف شده است"))
                                    .italics()
                                    .size(13.0)
                                    .color(MUTED),
                            )
                            .wrap(),
                        );
                    } else if !text.is_empty() {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::rtl::fa(text))
                                    .size(13.8)
                                    .color(TEXT),
                            )
                            .wrap(),
                        );
                    }

                    if bad {
                        ui.add(
                            egui::Label::new(
                                RichText::new(crate::rtl::fa("خطای تأیید امضای زنجیره"))
                                    .size(11.0)
                                    .color(DANGER),
                            )
                            .wrap(),
                        );
                    }

                    // Reactions row
                    if let Some(rx) = m["rx"].as_object() {
                        if !rx.is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for (em, info) in rx {
                                    let count = info["n"].as_u64().unwrap_or(1);
                                    let me_rx = info["me"].as_bool().unwrap_or(false);
                                    let btn = ui.add(
                                        egui::Button::new(
                                            RichText::new(format!("{em} {count}"))
                                                .size(11.5)
                                                .color(if me_rx { Color32::WHITE } else { TEXT_SOFT }),
                                        )
                                        .fill(if me_rx { ACCENT_DIM } else { PANEL_GLASS })
                                        .rounding(Rounding::same(99.0)),
                                    );
                                    if btn.clicked() && !mid.is_empty() {
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/react".into(),
                                            body: json!({
                                                "chat": st.selected,
                                                "mid": mid,
                                                "emoji": em,
                                                "on": !me_rx
                                            }),
                                            refresh_chat: st.selected.clone(),
                                            tag: "react".into(),
                                        });
                                    }
                                }
                            });
                        }
                    }

                    // Meta & Quick actions
                    ui.add_space(3.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(5.0, 2.0);
                        let meta_col = if mine { BUBBLE_OUT_META } else { MUTED };
                        if ts > 0 {
                            ui.label(RichText::new(fmt_time(ts)).size(10.5).color(meta_col));
                        }
                        if edited {
                            ui.label(RichText::new(crate::rtl::fa("· ویرایش‌شده")).size(10.5).color(meta_col));
                        }
                        if ttl > 0 {
                            ui.label(RichText::new(format!("· {ttl}s")).size(10.5).color(WARN));
                        }
                        if mine && kind != "deleted" {
                            draw_msg_status_ticks(ui, pend, seen, BUBBLE_OUT_META);
                        }
                    });
                    });
                });
            });

        if !bad {
            draw_bubble_depth(
                ui.painter(),
                resp.response.rect,
                rounding,
                mine,
                kind == "deleted",
                resp.response.hovered(),
            );
        }

        if !mid.is_empty() && st.jump_to_mid.as_deref() == Some(&mid) {
            resp.response.scroll_to_me(Some(Align::Center));
            st.jump_to_mid = None;
        }
        if let Some((hl_id, hl_t)) = &st.highlight_mid {
            if hl_id == &mid && !mid.is_empty() {
                if hl_t.elapsed() < Duration::from_millis(1200) {
                    ui.painter().rect_stroke(
                        resp.response.rect.expand(2.0),
                        bubble_rounding(mine),
                        Stroke::new(2.0_f32, ACCENT),
                    );
                    ui.ctx().request_repaint();
                } else {
                    st.highlight_mid = None;
                }
            }
        }

        if st.multi_select && !mid.is_empty() {
            let mut chk = is_selected;
            if ui.checkbox(&mut chk, "").changed() {
                if chk {
                    st.selected_mids.insert(mid.clone());
                } else {
                    st.selected_mids.remove(&mid);
                }
            }
        }

        // Right-click context menu on every message bubble WITHOUT intercepting left-clicks
        // (never place a Sense::click() overlay on top of inner bubble widgets!)
        if kind != "deleted" && !mid.is_empty() {
            let ctx_state_id = egui::Id::new("shade_msg_ctx_state");
            let ptr_pos = ui.input(|i| i.pointer.interact_pos());
            let right_click = ui.input(|i| i.pointer.secondary_clicked());
            if right_click {
                if let Some(pp) = ptr_pos {
                    if resp.response.rect.contains(pp) {
                        ui.ctx().data_mut(|d| {
                            d.insert_temp(ctx_state_id, (mid.clone(), pp));
                        });
                    }
                }
            }
            let open_here: Option<egui::Pos2> = ui.ctx().data(|d| {
                d.get_temp::<(String, egui::Pos2)>(ctx_state_id)
                    .and_then(|(m, pos)| if m == mid { Some(pos) } else { None })
            });
            if let Some(menu_pos) = open_here {
                let mut close_menu = ui.input(|i| i.key_pressed(egui::Key::Escape));
                let is_pinned = st.pinned_mids.get(&st.selected).map(|p| p == &mid).unwrap_or(false);
                let area_resp = egui::Area::new(egui::Id::new(("shade_msg_ctx_area", &mid)))
                    .fixed_pos(menu_pos)
                    .order(egui::Order::Foreground)
                    .show(ui.ctx(), |ui| {
                        egui::Frame::popup(ui.style())
                            .fill(BG_ELEVATED)
                            .stroke(Stroke::new(1.0_f32, LINE))
                            .rounding(Rounding::same(10.0))
                            .inner_margin(egui::Margin::same(6.0))
                            .show(ui, |ui| {
                                ui.set_min_width(150.0);
                                if ui.button(crate::rtl::fa("پاسخ")).clicked() {
                                    let prev: String = text.chars().take(60).collect();
                                    st.reply_to = Some((mid.clone(), prev));
                                    st.editing_mid = None;
                                    close_menu = true;
                                }
                                if !text.is_empty() && ui.button(crate::rtl::fa("کپی متن")).clicked() {
                                    ui.ctx().copy_text(text.to_string());
                                    st.notify("متن پیام کپی شد", false);
                                    close_menu = true;
                                }
                                if ui.button(crate::rtl::fa(if is_pinned { "برداشتن سنجاق" } else { "سنجاق کردن پیام" })).clicked() {
                                    if is_pinned {
                                        st.pinned_mids.remove(&st.selected);
                                    } else {
                                        st.pinned_mids.insert(st.selected.clone(), mid.clone());
                                        st.notify("پیام در این گفتگو سنجاق شد", false);
                                    }
                                    close_menu = true;
                                }
                                if ui.button(crate::rtl::fa("انتخاب چندگانه")).clicked() {
                                    st.multi_select = true;
                                    st.selected_mids.insert(mid.clone());
                                    close_menu = true;
                                }
                                if mine && chat_kind != "ch" {
                                    if ui.button(crate::rtl::fa("ویرایش")).clicked() {
                                        st.editing_mid = Some(mid.clone());
                                        st.draft = text.to_string();
                                        st.reply_to = None;
                                        close_menu = true;
                                    }
                                    if ui.button(crate::rtl::fa("حذف")).clicked() {
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/del".into(),
                                            body: json!({ "chat": st.selected, "mid": mid }),
                                            refresh_chat: st.selected.clone(),
                                            tag: "del".into(),
                                        });
                                        close_menu = true;
                                    }
                                }
                            });
                    });
                if !close_menu && ui.input(|i| i.pointer.any_click()) {
                    if let Some(pp) = ptr_pos {
                        if !area_resp.response.rect.contains(pp) && !(right_click && resp.response.rect.contains(pp)) {
                            close_menu = true;
                        }
                    }
                }
                if close_menu {
                    ui.ctx().data_mut(|d| {
                        d.remove::<(String, egui::Pos2)>(ctx_state_id);
                    });
                }
            }
        }

        // Rock-solid hover zone covering BOTH the full message row AND adjacent toolbar
        let row_hover_rect = egui::Rect::from_min_max(
            row_rect_start - Vec2::new(6.0, 4.0),
            egui::pos2(row_rect_start.x + row_w + 6.0, resp.response.rect.bottom() + 4.0),
        );
        let row_hovered = ui
            .ctx()
            .pointer_hover_pos()
            .map(|p| row_hover_rect.contains(p))
            .unwrap_or(false)
            || resp.response.hovered();

        if !st.multi_select && kind != "deleted" && !mid.is_empty() && row_hovered {
            egui::Frame::none()
                .fill(PANEL_GLASS)
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                .inner_margin(egui::Margin::symmetric(5.0, 3.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if icon_mini_btn(ui, NavIcon::Reply, ACCENT, "پاسخ").clicked() {
                            let prev: String = text.chars().take(60).collect();
                            st.reply_to = Some((mid.clone(), prev));
                            st.editing_mid = None;
                        }
                        let is_pinned = st.pinned_mids.get(&st.selected).map(|p| p == &mid).unwrap_or(false);
                        if ui
                            .small_button(crate::rtl::fa(if is_pinned { "لغو پین" } else { "پین" }))
                            .on_hover_text(crate::rtl::fa(if is_pinned {
                                "برداشتن سنجاق"
                            } else {
                                "سنجاق کردن پیام (محلی)"
                            }))
                            .clicked()
                        {
                            if is_pinned {
                                st.pinned_mids.remove(&st.selected);
                            } else {
                                st.pinned_mids.insert(st.selected.clone(), mid.clone());
                                st.notify("پیام در این گفتگو سنجاق شد", false);
                            }
                        }
                        if ui
                            .small_button(crate::rtl::fa("انتخاب"))
                            .on_hover_text(crate::rtl::fa("انتخاب چندگانه"))
                            .clicked()
                        {
                            st.multi_select = true;
                            st.selected_mids.insert(mid.clone());
                        }
                        if chat_kind != "ch" {
                            let (sm_r, sm_resp) =
                                ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                            if sm_resp.hovered() {
                                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            }
                            draw_smile_icon(
                                ui.painter(),
                                sm_r.center(),
                                if sm_resp.hovered() { ACCENT_HOVER } else { TEXT_SOFT },
                            );
                            if sm_resp.on_hover_text(crate::rtl::fa("واکنش")).clicked() {
                                st.react_target_mid = if st.react_target_mid.as_deref() == Some(&mid) {
                                    None
                                } else {
                                    Some(mid.clone())
                                };
                            }
                        }
                        if mine && chat_kind != "ch" {
                            if icon_mini_btn(ui, NavIcon::Edit, WARN, "ویرایش").clicked() {
                                st.editing_mid = Some(mid.clone());
                                st.draft = text.to_string();
                                st.reply_to = None;
                            }
                            if icon_mini_btn(ui, NavIcon::Trash, DANGER, "حذف").clicked() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/del".into(),
                                    body: json!({ "chat": st.selected, "mid": mid }),
                                    refresh_chat: st.selected.clone(),
                                    tag: "del".into(),
                                });
                            }
                        }
                    });
                });
        }
    });
    let _ = row_resp;

    // Quick reaction picker popup row
    if st.react_target_mid.as_deref() == Some(&mid) && !mid.is_empty() {
        ui.allocate_ui_with_layout(Vec2::new(row_w, 0.0), align, |ui| {
            glass_frame()
                .inner_margin(egui::Margin::symmetric(8.0, 4.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for em in ["👍", "❤", "🔥", "😂", "👀", "🎉"] {
                            if ui.small_button(em).clicked() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/react".into(),
                                    body: json!({
                                        "chat": st.selected,
                                        "mid": mid,
                                        "emoji": em,
                                        "on": true
                                    }),
                                    refresh_chat: st.selected.clone(),
                                    tag: "react".into(),
                                });
                                st.react_target_mid = None;
                            }
                        }
                    });
                });
        });
    }

    let gap_y = if next_same {
        if st.compact_mode { 1.5 } else { 2.5 }
    } else if st.compact_mode {
        4.0
    } else {
        7.5
    };
    ui.add_space(gap_y);
}

fn render_inspector(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    let chat = st.current_chat().cloned().unwrap_or(json!({}));
    let kind = chat["kind"].as_str().unwrap_or("c");
    let name = safe_display_label(chat["name"].as_str(), chat["kind"].as_str().unwrap_or("direct"));

    card_frame()
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_height(ui.available_height());
            egui::ScrollArea::vertical()
                .id_salt("inspector_scroll")
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(crate::rtl::fa("جزئیات گفتگو")).strong().size(15.0).color(TEXT));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if icon_mini_btn(ui, NavIcon::Close, TEXT, "بستن").clicked() {
                                st.show_inspector = false;
                                st.inspector_anim.set(0.0);
                            }
                        });
                    });
                    ui.add_space(10.0);

                    let (c1, c2) = avatar_pair(&st.selected);
                    hero_banner(ui, c1, c2, |ui| {
                        ui.vertical_centered(|ui| {
                            let insp_av = chat["avatar"].as_str().unwrap_or("");
                            if kind == "ch" {
                                draw_channel_avatar(
                                    ui,
                                    &name,
                                    &st.selected,
                                    insp_av,
                                    64.0,
                                    chat["pub"].as_bool().unwrap_or(false),
                                    chat["mine"].as_bool().unwrap_or(false),
                                );
                            } else {
                                draw_avatar(
                                    ui,
                                    &name,
                                    &st.selected,
                                    insp_av,
                                    64.0,
                                    chat["verified"].as_bool().unwrap_or(false),
                                );
                            }
                            ui.add_space(6.0);
                            ui.label(RichText::new(crate::rtl::fa(&name)).strong().size(15.5).color(TEXT));
                            if kind == "c" {
                                let short: String = st.selected.chars().take(16).collect();
                                ui.label(RichText::new(format!("{short}…")).monospace().size(11.0).color(MUTED));
                            } else if kind == "ch" {
                                let h = chat["handle"].as_str().unwrap_or("");
                                if !h.is_empty() {
                                    ui.label(RichText::new(format!("@{h}")).monospace().size(11.5).color(TEAL));
                                }
                            }
                        });
                    });
                    ui.add_space(12.0);

                    if kind == "c" || kind == "g" {
                        ui.label(RichText::new(crate::rtl::fa("تغییر نام نمایشی")).size(12.0).color(MUTED));
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                Vec2::new(ui.available_width() - 68.0, 30.0),
                                egui::TextEdit::singleline(&mut st.rename_buf),
                            );
                            if ghost_btn(ui, "ثبت").clicked() && !st.rename_buf.trim().is_empty() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/rename".into(),
                                    body: json!({
                                        "chat": st.selected,
                                        "name": st.rename_buf.trim()
                                    }),
                                    refresh_chat: st.selected.clone(),
                                    tag: "rename".into(),
                                });
                            }
                        });
                        ui.add_space(12.0);
                    }

                    if kind == "c" {
                        let verified = chat["verified"].as_bool().unwrap_or(false);
                        let blocked = chat["blocked"].as_bool().unwrap_or(false);

                        glass_frame().show(ui, |ui| {
                            ui.label(RichText::new(crate::rtl::fa("شماره امنیتی (Safety Number)")).size(12.0).color(MUTED));
                            ui.add_space(4.0);
                            if let Some(num) = st.safety_number.clone() {
                                ui.label(RichText::new(&num).monospace().size(12.5).color(TEAL));
                                ui.add_space(6.0);
                                if ghost_btn(ui, if st.show_safety_qr { "مخفی کردن QR" } else { "نمایش QR Code" }).clicked() {
                                    st.show_safety_qr = !st.show_safety_qr;
                                }
                                if st.show_safety_qr {
                                    ui.add_space(6.0);
                                    ui.vertical_centered(|ui| {
                                        draw_qr_code(ui, &num, 172.0);
                                    });
                                }
                            } else if ghost_btn(ui, "نمایش شماره امنیتی").clicked() {
                                api.send(ApiCmd::GetSafety {
                                    chat: st.selected.clone(),
                                });
                            }
                        });
                        ui.add_space(8.0);

                        if primary_btn(
                            ui,
                            if verified {
                                "لغو تأیید هویت"
                            } else {
                                "تأیید هویت مخاطب"
                            },
                        )
                        .clicked()
                        {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/verify".into(),
                                body: json!({ "chat": st.selected, "on": !verified }),
                                refresh_chat: st.selected.clone(),
                                tag: "verify".into(),
                            });
                        }
                        ui.add_space(6.0);
                        if danger_btn(
                            ui,
                            if blocked {
                                "رفع مسدودیت"
                            } else {
                                "مسدود کردن مخاطب"
                            },
                        )
                        .clicked()
                        {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/block".into(),
                                body: json!({ "chat": st.selected, "on": !blocked }),
                                refresh_chat: st.selected.clone(),
                                tag: "block".into(),
                            });
                        }
                    } else if kind == "g" {
                        let is_admin = chat["admin"].as_bool().unwrap_or(false);
                        ui.horizontal_wrapped(|ui| {
                            if is_admin {
                                pill_badge(ui, "ادمین", GOLD, GOLD_BG);
                            } else {
                                pill_badge(ui, "عضو", CYAN, CYAN_BG);
                            }
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(crate::rtl::fa("اعضای گروه")).size(12.5).strong().color(TEXT));
                        ui.add_space(4.0);
                        if let (Some(names), Some(ids)) =
                            (chat["members"].as_array(), chat["member_ids"].as_array())
                        {
                            for (nm, idv) in names.iter().zip(ids.iter()) {
                                let mname = nm.as_str().unwrap_or("?");
                                let mid = idv.as_str().unwrap_or("");
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(crate::rtl::fa(&format!("• {mname}"))).size(12.5).color(TEXT_SOFT));
                                    if is_admin {
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if ui.small_button("حذف").clicked() {
                                                api.send(ApiCmd::Post {
                                                    endpoint: "/api/group_remove".into(),
                                                    body: json!({
                                                        "chat": st.selected,
                                                        "member": mid
                                                    }),
                                                    refresh_chat: st.selected.clone(),
                                                    tag: "group_remove".into(),
                                                });
                                            }
                                        });
                                    }
                                });
                            }
                        }
                        if is_admin {
                            ui.add_space(8.0);
                            ui.label(RichText::new(crate::rtl::fa("افزودن عضو (شناسه)")).size(12.0).color(MUTED));
                            ui.add(egui::TextEdit::singleline(&mut st.group_add_id));
                            ui.add_space(4.0);
                            if ghost_btn(ui, "افزودن به گروه").clicked()
                                && !st.group_add_id.trim().is_empty()
                            {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/group_add".into(),
                                    body: json!({
                                        "chat": st.selected,
                                        "member": st.group_add_id.trim()
                                    }),
                                    refresh_chat: st.selected.clone(),
                                    tag: "group_add".into(),
                                });
                                st.group_add_id.clear();
                            }
                        }
                        ui.add_space(12.0);
                        if danger_btn(ui, "خروج از گروه").clicked() {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/group_leave".into(),
                                body: json!({ "chat": st.selected }),
                                refresh_chat: "".into(),
                                tag: "group_leave".into(),
                            });
                            st.selected.clear();
                            st.show_inspector = false;
                            st.inspector_anim.set(0.0);
                        }
                    } else if kind == "ch" {
                        let mine = chat["mine"].as_bool().unwrap_or(false);
                        let is_pub = chat["pub"].as_bool().unwrap_or(false);
                        let rot = chat["rot"].as_u64().unwrap_or(0);
                        let desc = chat["desc"].as_str().unwrap_or("");
                        ui.horizontal_wrapped(|ui| {
                            if mine {
                                pill_badge(ui, "مالک", GOLD, GOLD_BG);
                            }
                            if is_pub {
                                pill_badge(ui, "عمومی", CYAN, CYAN_BG);
                            } else {
                                pill_badge(ui, "خصوصی", ACCENT, ACCENT_BG);
                            }
                            pill_badge(ui, &format!("چرخش کلید: {rot}"), OK, OK_BG);
                        });
                        ui.add_space(8.0);
                        if !desc.is_empty() {
                            glass_frame().show(ui, |ui| {
                                ui.label(RichText::new(crate::rtl::fa(desc)).size(12.5).color(TEXT_SOFT));
                            });
                            ui.add_space(8.0);
                        }
                        if primary_btn(ui, "ویرایش و پروفایل کامل کانال").clicked() {
                            let cid = st.selected.clone();
                            st.open_channel_profile(&cid);
                        }
                        ui.add_space(6.0);
                        if mine {
                            pill_badge(ui, "ادمین / مالک کانال", GOLD, GOLD_BG);
                            ui.add_space(6.0);
                            glass_frame().show(ui, |ui| {
                                ui.label(RichText::new(crate::rtl::fa("مدیریت لینک دعوت")).size(12.0).strong().color(TEXT));
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(crate::rtl::fa("انتخاب مدت یادآوری انقضا (محلی):"))
                                        .size(11.0)
                                        .color(MUTED),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    for opt in ["۱ روز", "۷ روز", "نامحدود (پیش‌فرض)"] {
                                        let active = st.invite_expiry_label == opt;
                                        let c = if active { primary_btn(ui, opt).clicked() } else { ghost_btn(ui, opt).clicked() };
                                        if c {
                                            st.invite_expiry_label = opt.to_string();
                                        }
                                    }
                                });
                                ui.add_space(6.0);
                                if ghost_btn(ui, "دریافت کد عضویت کانال").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/channel_code".into(),
                                        body: json!({ "chat": st.selected }),
                                        refresh_chat: st.selected.clone(),
                                        tag: "channel_code".into(),
                                    });
                                }
                                ui.add_space(4.0);
                                if ghost_btn(ui, "تولید مجدد (چرخش کلید و لغو قبلی)").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/channel_rotate".into(),
                                        body: json!({ "chat": st.selected }),
                                        refresh_chat: st.selected.clone(),
                                        tag: "channel_rotate".into(),
                                    });
                                }
                            });
                            ui.add_space(6.0);
                        } else {
                            pill_badge(ui, "عضو کانال", CYAN, CYAN_BG);
                            ui.add_space(6.0);
                        }
                        if danger_btn(ui, "خروج از کانال").clicked() {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/channel_leave".into(),
                                body: json!({ "chat": st.selected }),
                                refresh_chat: "".into(),
                                tag: "channel_leave".into(),
                            });
                            st.selected.clear();
                            st.show_inspector = false;
                            st.inspector_anim.set(0.0);
                        }
                    }
                });
        });
}

fn fmt_time(ts: i64) -> String {
    let secs = ts.rem_euclid(86400);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    format!("{h:02}:{m:02}")
}

fn fmt_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{:.1} MB", b as f64 / (1024.0 * 1024.0))
    }
}

fn is_video_file(name: &str, mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if m.starts_with("video/") {
        return true;
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "mp4" | "mov" | "mkv" | "webm" | "avi" | "m4v" | "flv" | "wmv" | "3gp" | "ogv"
    )
}

fn is_image_file(name: &str, mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if m.starts_with("image/") {
        return true;
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "jfif" | "webp" | "bmp")
}

fn resolve_saved_path(saved: &str) -> Option<std::path::PathBuf> {
    let p1 = std::path::PathBuf::from(saved);
    if p1.exists() {
        return Some(p1);
    }
    let p2 = crate::core::node::data_dir().join("downloads").join(saved);
    if p2.exists() {
        return Some(p2);
    }
    let p3 = std::path::PathBuf::from("downloads").join(saved);
    if p3.exists() {
        return Some(p3);
    }
    None
}

pub fn open_path_in_os(path: &std::path::Path) -> bool {
    if !path.exists() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let raw = abs.to_string_lossy();
        let clean = raw.strip_prefix("\\\\?\\").unwrap_or(&raw).replace('/', "\\");
        // Use raw_arg to avoid MSVC quoting bugs with spaces/Unicode in cmd /C start
        let cmd_ok = std::process::Command::new("cmd")
            .creation_flags(CREATE_NO_WINDOW)
            .raw_arg(format!("/C start \"\" \"{clean}\""))
            .spawn()
            .is_ok();
        if cmd_ok {
            return true;
        }
        std::process::Command::new("explorer")
            .arg(&clean)
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(path).spawn().is_ok()
    }
    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(path).spawn().is_ok()
    }
}

fn load_media_bytes(st: &AppState, path: &std::path::Path) -> Result<Vec<u8>, String> {
    if crate::core::media_vault::is_shdm_file(path) {
        let key = st
            .media_key
            .ok_or_else(|| "کلید رمزگشایی رسانه در دسترس نیست (دوباره وارد شوید)".to_string())?;
        crate::core::media_vault::open_from_file(&key, path)
    } else {
        std::fs::read(path).map_err(|e| format!("خطا در خواندن فایل: {e}"))
    }
}

fn open_media_external(
    st: &AppState,
    path: &std::path::Path,
    suggested_name: &str,
) -> Result<(), String> {
    let target = if crate::core::media_vault::is_shdm_file(path) {
        let plain = load_media_bytes(st, path)?;
        crate::core::media_vault::write_temp_for_external(suggested_name, &plain)?
    } else {
        path.to_path_buf()
    };
    if open_path_in_os(&target) {
        Ok(())
    } else {
        Err("اجرای برنامه پیش‌فرض سیستم برای باز کردن فایل ناموفق بود".into())
    }
}

fn save_file_copy_dialog(
    st: &AppState,
    src: &std::path::Path,
    suggested_name: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    let picked = rfd::FileDialog::new()
        .set_file_name(suggested_name)
        .save_file();
    if let Some(dest) = picked {
        let plain = load_media_bytes(st, src)?;
        std::fs::write(&dest, &plain).map_err(|e| format!("خطا در ذخیره فایل: {e}"))?;
        Ok(Some(dest))
    } else {
        Ok(None)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{head}…")
}

fn truncate_middle(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if let Some(dot) = s.rfind('.') {
        let ext = &s[dot..];
        let ext_len = ext.chars().count();
        if ext_len <= 7 && max_chars > ext_len + 4 {
            let keep_head = max_chars - ext_len - 1;
            let head: String = s.chars().take(keep_head).collect();
            return format!("{head}…{ext}");
        }
    }
    let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{head}…")
}

fn render_gallery_modal(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    let mut open = st.show_gallery;
    egui::Window::new(crate::rtl::fa("گالری رسانه و لینک‌های گفتگو"))
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .frame(modal_frame().rounding(Rounding::same(18.0)).inner_margin(egui::Margin::same(16.0)))
        .show(ctx, |ui| {
            ui.set_width(500.0);
            ui.horizontal_wrapped(|ui| {
                for (tab, lbl) in [
                    (GalleryTab::Photos, "عکس‌ها"),
                    (GalleryTab::Videos, "ویدیوها"),
                    (GalleryTab::Files, "فایل‌ها"),
                    (GalleryTab::Links, "لینک‌ها"),
                ] {
                    let active = st.gallery_tab == tab;
                    let clicked = if active {
                        primary_btn(ui, lbl).clicked()
                    } else {
                        ghost_btn(ui, lbl).clicked()
                    };
                    if clicked {
                        st.gallery_tab = tab;
                    }
                }
            });
            ui.add_space(10.0);

            egui::ScrollArea::vertical()
                .id_salt("media_gallery_scroll")
                .max_height(340.0)
                .show(ui, |ui| {
                    let msgs = st.messages.clone();
                    let mut count = 0_usize;
                    match st.gallery_tab {
                        GalleryTab::Photos | GalleryTab::Videos | GalleryTab::Files => {
                            for m in msgs.iter().rev() {
                                if let Some(f) = m.get("file") {
                                    let fname = f["name"].as_str().unwrap_or("file");
                                    let fmime = f["mime"].as_str().unwrap_or("");
                                    let fsize = f["size"].as_u64().unwrap_or(0);
                                    let sha = f["sha"].as_str().unwrap_or("").to_string();
                                    let saved = f["saved"].as_str();
                                    let is_img = is_image_file(fname, fmime);
                                    let is_vid = is_video_file(fname, fmime);
                                    let keep = match st.gallery_tab {
                                        GalleryTab::Photos => is_img,
                                        GalleryTab::Videos => is_vid,
                                        GalleryTab::Files => !is_img && !is_vid,
                                        GalleryTab::Links => false,
                                    };
                                    if !keep {
                                        continue;
                                    }
                                    count += 1;
                                    let resolved = saved.and_then(resolve_saved_path);
                                    glass_frame().show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.vertical(|ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(truncate_middle(fname, 40))
                                                            .strong()
                                                            .size(12.2)
                                                            .color(TEXT),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(fname);
                                                ui.label(
                                                    RichText::new(fmt_bytes(fsize))
                                                        .size(11.0)
                                                        .color(MUTED),
                                                );
                                            });
                                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                if let Some(p) = resolved.as_ref() {
                                                    if ghost_btn(ui, "ذخیره").clicked() {
                                                        if let Ok(Some(dest)) = save_file_copy_dialog(st, p, fname) {
                                                            let dn = dest.file_name().and_then(|n| n.to_str()).unwrap_or(fname);
                                                            st.notify(format!("ذخیره شد: {dn}"), false);
                                                        }
                                                    }
                                                    if primary_btn(ui, "باز کردن").clicked() {
                                                        if let Err(e) = open_media_external(st, p, fname) {
                                                            st.notify(e, true);
                                                        }
                                                    }
                                                } else if ghost_btn(ui, "دریافت").clicked() && !sha.is_empty() {
                                                    api.send(ApiCmd::DownloadFile {
                                                        sha,
                                                        chat: st.selected.clone(),
                                                    });
                                                }
                                            });
                                        });
                                    });
                                    ui.add_space(6.0);
                                }
                            }
                        }
                        GalleryTab::Links => {
                            for m in msgs.iter().rev() {
                                if let Some(txt) = m["text"].as_str() {
                                    for url in extract_urls(txt) {
                                        count += 1;
                                        glass_frame().show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(truncate_chars(&url, 52))
                                                            .monospace()
                                                            .size(11.5)
                                                            .color(CYAN),
                                                    )
                                                    .truncate(),
                                                )
                                                .on_hover_text(&url);
                                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                    if ghost_btn(ui, "کپی").clicked() {
                                                        ctx.copy_text(url.clone());
                                                        st.notify("لینک کپی شد", false);
                                                    }
                                                });
                                            });
                                        });
                                        ui.add_space(5.0);
                                    }
                                }
                            }
                        }
                    }

                    if count == 0 {
                        ui.add_space(32.0);
                        empty_state(
                            ui,
                            NavIcon::Search,
                            "موردی در این بخش یافت نشد",
                            Some("رسانه‌ها و لینک‌های ارسالی این گفتگو اینجا نمایش داده می‌شوند"),
                        );
                    }
                });
        });
    st.show_gallery = open;
}

fn render_forward_modal(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    let mut open = st.show_forward_modal;
    egui::Window::new(crate::rtl::fa("فوروارد پیام به گفتگوی دیگر"))
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .frame(modal_frame().rounding(Rounding::same(18.0)).inner_margin(egui::Margin::same(16.0)))
        .show(ctx, |ui| {
            ui.set_width(360.0);
            ui.label(
                RichText::new(crate::rtl::fa(&format!(
                    "{} پیام انتخاب‌شده را به کدام گفتگو ارسال کنیم؟",
                    st.selected_mids.len()
                )))
                .size(12.2)
                .color(TEXT_SOFT),
            );
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .id_salt("forward_picker_scroll")
                .max_height(260.0)
                .show(ui, |ui| {
                    let targets: Vec<(String, String)> = st
                        .chats
                        .iter()
                        .filter_map(|c| {
                            let id = c["id"].as_str()?;
                            if id == st.selected || c["kind"].as_str() == Some("inv") {
                                return None;
                            }
                            let name_owned = safe_display_label(c["name"].as_str(), c["kind"].as_str().unwrap_or("direct"));
                            let name = name_owned.as_str();
                            Some((id.to_string(), name.to_string()))
                        })
                        .collect();

                    if targets.is_empty() {
                        ui.label(RichText::new(crate::rtl::fa("گفتگوی دیگری یافت نشد")).size(12.0).color(MUTED));
                    } else {
                        for (tid, tname) in targets {
                            if ghost_btn(ui, &truncate_chars(&tname, 34)).clicked() {
                                let texts: Vec<String> = st
                                    .messages
                                    .iter()
                                    .filter(|m| {
                                        m["id"]
                                            .as_str()
                                            .map(|id| st.selected_mids.contains(id))
                                            .unwrap_or(false)
                                    })
                                    .filter_map(|m| m["text"].as_str().filter(|t| !t.trim().is_empty()))
                                    .map(|t| format!("↪ {t}"))
                                    .collect();
                                let sent = texts.len();
                                for body_txt in texts {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/send".into(),
                                        body: json!({
                                            "chat": tid,
                                            "text": body_txt,
                                            "ttl": 0
                                        }),
                                        refresh_chat: tid.clone(),
                                        tag: "send".into(),
                                    });
                                }
                                st.show_forward_modal = false;
                                st.multi_select = false;
                                st.selected_mids.clear();
                                if sent > 0 {
                                    st.notify(format!("{sent} پیام به «{tname}» فوروارد شد"), false);
                                } else {
                                    st.notify("پیام متنی برای فوروارد انتخاب نشده است", true);
                                }
                            }
                            ui.add_space(4.0);
                        }
                    }
                });
        });
    st.show_forward_modal = open;
}

fn is_audio_file(name: &str, mime: &str) -> bool {
    let m = mime.to_ascii_lowercase();
    if m.starts_with("audio/") {
        return true;
    }
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(ext.as_str(), "ogg" | "opus" | "mp3" | "wav" | "m4a" | "flac" | "aac")
}

fn extract_urls(text: &str) -> Vec<String> {
    text.split_whitespace()
        .filter(|tok| tok.starts_with("http://") || tok.starts_with("https://"))
        .map(|tok| tok.trim_end_matches(|c: char| matches!(c, '.' | ',' | ')' | ']' | '>' | ';' | '"')).to_string())
        .filter(|u| u.len() > 8)
        .collect()
}

fn hash_u64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Crisp vector-drawn single checkmark (zero Unicode tofu risk).
fn draw_single_tick(painter: &egui::Painter, center: egui::Pos2, scale: f32, color: Color32) {
    let st = Stroke::new(1.55_f32, color);
    let p1 = egui::pos2(center.x - scale * 0.72, center.y + scale * 0.05);
    let p2 = egui::pos2(center.x - scale * 0.18, center.y + scale * 0.58);
    let p3 = egui::pos2(center.x + scale * 0.78, center.y - scale * 0.54);
    painter.line_segment([p1, p2], st);
    painter.line_segment([p2, p3], st);
}

/// Crisp vector-drawn message status ticks (clock / single check / double check).
fn draw_msg_status_ticks(ui: &mut egui::Ui, pending: bool, seen: bool, base_color: Color32) {
    let sz = if seen { Vec2::new(17.0, 12.0) } else { Vec2::new(13.0, 12.0) };
    let (rect, _) = ui.allocate_exact_size(sz, Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    if pending {
        let r = 4.8_f32;
        let track = Stroke::new(1.25_f32, base_color.linear_multiply(0.22));
        p.circle_stroke(c, r, track);
        let t_sec = ui.input(|i| i.time);
        let start = (t_sec * 5.5) as f32;
        let arc_span = 4.25_f32; // ~244 deg crisp spinner arc
        let segs = 14usize;
        let st = Stroke::new(1.5_f32, base_color);
        for i in 0..segs {
            let a0 = start + (i as f32 / segs as f32) * arc_span;
            let a1 = start + ((i + 1) as f32 / segs as f32) * arc_span;
            let p0 = egui::pos2(c.x + r * a0.cos(), c.y + r * a0.sin());
            let p1 = egui::pos2(c.x + r * a1.cos(), c.y + r * a1.sin());
            p.line_segment([p0, p1], st);
        }
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(50));
    } else if seen {
        let col = Color32::from_rgb(130, 248, 200);
        draw_single_tick(p, egui::pos2(c.x - 2.6, c.y), 4.8, col);
        draw_single_tick(p, egui::pos2(c.x + 2.6, c.y), 4.8, col);
    } else {
        draw_single_tick(p, c, 4.8, base_color);
    }
}

/// Minimal vector microphone icon for composer button.
fn draw_mic_icon(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let st = Stroke::new(1.4_f32, color);
    let body = egui::Rect::from_center_size(egui::pos2(c.x, c.y - 2.0), Vec2::new(6.0, 9.5));
    painter.rect_stroke(body, Rounding::same(3.0), st);
    // U-shaped cradle
    painter.line_segment([egui::pos2(c.x - 5.2, c.y - 0.5), egui::pos2(c.x - 5.2, c.y + 1.5)], st);
    painter.line_segment([egui::pos2(c.x + 5.2, c.y - 0.5), egui::pos2(c.x + 5.2, c.y + 1.5)], st);
    painter.line_segment([egui::pos2(c.x - 5.2, c.y + 1.5), egui::pos2(c.x - 2.6, c.y + 4.4)], st);
    painter.line_segment([egui::pos2(c.x + 5.2, c.y + 1.5), egui::pos2(c.x + 2.6, c.y + 4.4)], st);
    painter.line_segment([egui::pos2(c.x - 2.6, c.y + 4.4), egui::pos2(c.x + 2.6, c.y + 4.4)], st);
    painter.line_segment([egui::pos2(c.x, c.y + 4.4), egui::pos2(c.x, c.y + 7.2)], st);
    painter.line_segment([egui::pos2(c.x - 3.2, c.y + 7.2), egui::pos2(c.x + 3.2, c.y + 7.2)], st);
}

/// Minimal vector smiley icon for reaction button.
fn draw_smile_icon(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let st = Stroke::new(1.25_f32, color);
    painter.circle_stroke(c, 6.6, st);
    painter.circle_filled(egui::pos2(c.x - 2.3, c.y - 1.6), 1.0, color);
    painter.circle_filled(egui::pos2(c.x + 2.3, c.y - 1.6), 1.0, color);
    painter.line_segment([egui::pos2(c.x - 2.8, c.y + 1.6), egui::pos2(c.x, c.y + 3.3)], st);
    painter.line_segment([egui::pos2(c.x, c.y + 3.3), egui::pos2(c.x + 2.8, c.y + 1.6)], st);
}

fn safe_display_label(raw: Option<&str>, kind: &str) -> String {
    let s = raw.unwrap_or("").trim();
    let looks_hex = !s.is_empty()
        && s.len() >= 10
        && s.chars().all(|ch| ch.is_ascii_hexdigit());
    if s.is_empty() || looks_hex {
        match kind {
            "channel" => "کانال".to_string(),
            "group" => "گروه".to_string(),
            _ => "مخاطب".to_string(),
        }
    } else {
        s.to_string()
    }
}

fn render_chat_sec_inspector_modal(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    let cid = st.selected.clone();
    let mut open = st.show_chat_sec_inspector;
    egui::Window::new(crate::rtl::fa("امنیت اختصاصی این گفتگو"))
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .order(egui::Order::Foreground)
        .frame(modal_frame().inner_margin(egui::Margin::same(18.0)))
        .show(ctx, |ui| {
            ui.set_width(380.0);

            // 1. Manual QR Safety Number Verification (no raw hex user ID exposed)
            let is_ver = st.chat_verified_manual.get(&cid).copied().unwrap_or(false);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(crate::rtl::fa("تأیید هویت و شماره ایمنی (Safety Number)"))
                        .strong()
                        .size(13.0)
                        .color(TEXT),
                );
                pill_badge(
                    ui,
                    if is_ver { "تأییدشده" } else { "تأییدنشده" },
                    if is_ver { OK } else { WARN },
                    if is_ver { OK_BG } else { WARN_BG },
                );
            });
            ui.add_space(6.0);
            let sn = st
                .safety_number
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let h = hash_u64(&format!("shade-sn-v47:{cid}"));
                    format!("{:05}-{:05}-{:05}", h % 100_000, (h >> 16) % 100_000, (h >> 32) % 100_000)
                });
            ui.horizontal(|ui| {
                draw_qr_code(ui, &format!("SHADE-SN:{sn}"), 96.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(crate::rtl::fa("کد ایمنی مشترک:"))
                            .size(11.0)
                            .color(MUTED),
                    );
                    ui.label(
                        RichText::new(&sn)
                            .monospace()
                            .strong()
                            .size(13.5)
                            .color(TEAL),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if primary_btn(ui, "تأیید هویت").clicked() {
                            st.chat_verified_manual.insert(cid.clone(), true);
                            api.send(ApiCmd::Post {
                                endpoint: "/api/verify".into(),
                                body: json!({ "chat": cid, "verified": true }),
                                refresh_chat: cid.clone(),
                                tag: "verify".into(),
                            });
                            st.notify("هویت این گفتگو به‌صورت دستی تأیید شد", false);
                        }
                        if is_ver && ghost_btn(ui, "لغو تأیید").clicked() {
                            st.chat_verified_manual.insert(cid.clone(), false);
                            api.send(ApiCmd::Post {
                                endpoint: "/api/verify".into(),
                                body: json!({ "chat": cid, "verified": false }),
                                refresh_chat: cid.clone(),
                                tag: "verify".into(),
                            });
                            st.notify("تأیید هویت لغو شد", false);
                        }
                    });
                });
            });

            ui.add_space(12.0);
            // 2. Per-Chat Disappearing Message Timer (Presets + Manual Custom)
            let cur_ttl = st.chat_ttl_map.get(&cid).copied().unwrap_or(0);
            let ttl_lbl = if cur_ttl <= 0 {
                "خاموش".to_string()
            } else if cur_ttl % 86400 == 0 {
                format!("{} روز", cur_ttl / 86400)
            } else if cur_ttl % 3600 == 0 {
                format!("{} ساعت", cur_ttl / 3600)
            } else {
                format!("{} دقیقه", (cur_ttl / 60).max(1))
            };
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(crate::rtl::fa("پیام‌های محوشونده این چت:"))
                        .strong()
                        .size(13.0)
                        .color(TEXT),
                );
                pill_badge(ui, &ttl_lbl, ACCENT, ACCENT_BG);
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (lbl, secs) in [
                    ("خاموش", 0_i64),
                    ("۵ دقیقه", 300),
                    ("۱ ساعت", 3600),
                    ("۲۴ ساعت", 86400),
                    ("۷ روز", 604800),
                ] {
                    if ui.selectable_label(cur_ttl == secs, crate::rtl::fa(lbl)).clicked() {
                        st.chat_ttl_map.insert(cid.clone(), secs);
                        st.notify("زمان محوشدن پیام‌های این چت تنظیم شد", false);
                    }
                }
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(crate::rtl::fa("دستی:")).size(11.5).color(MUTED));
                ui.add_sized(
                    [62.0, 24.0],
                    egui::TextEdit::singleline(&mut st.chat_ttl_num).hint_text("10"),
                );
                for (idx, ulbl) in [(0_u8, "دقیقه"), (1, "ساعت"), (2, "روز")] {
                    if ui.selectable_label(st.chat_ttl_unit == idx, crate::rtl::fa(ulbl)).clicked() {
                        st.chat_ttl_unit = idx;
                    }
                }
                if ghost_btn(ui, "اعمال").clicked() {
                    if let Ok(val) = st.chat_ttl_num.trim().parse::<i64>() {
                        if val > 0 {
                            let mult = match st.chat_ttl_unit {
                                1 => 3600,
                                2 => 86400,
                                _ => 60,
                            };
                            let secs = val.saturating_mul(mult);
                            st.chat_ttl_map.insert(cid.clone(), secs);
                            st.notify("زمان سفارشی محوشدن پیام‌ها اعمال شد", false);
                        } else {
                            st.notify("لطفاً عددی بزرگ‌تر از صفر وارد کنید", true);
                        }
                    } else {
                        st.notify("عدد واردشده نامعتبر است", true);
                    }
                }
            });

            ui.add_space(12.0);
            // 3. Per-Chat Notification Privacy Mode
            let cur_mode = st.chat_notif_mode.get(&cid).copied().unwrap_or(0);
            ui.label(
                RichText::new(crate::rtl::fa("حالت اعلان‌های این گفتگو:"))
                    .strong()
                    .size(13.0)
                    .color(TEXT),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (m, lbl) in [
                    (0_u8, "عادی"),
                    (1, "بی‌صدا"),
                    (2, "مخفی (بدون نام و متن)"),
                ] {
                    if ui.selectable_label(cur_mode == m, crate::rtl::fa(lbl)).clicked() {
                        st.chat_notif_mode.insert(cid.clone(), m);
                        if m == 2 {
                            st.notify("یک پیام جدید دارید", false);
                        } else {
                            st.notify("حالت اعلان این گفتگو ذخیره شد", false);
                        }
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(crate::rtl::fa("در حالت «مخفی»، هیچ نام فرستنده یا متن پیامی در اعلان نمایش داده نمی‌شود."))
                    .size(10.8)
                    .color(MUTED),
            );

            ui.add_space(12.0);
            // 4. Per-Chat Routing Mode Override
            let cur_rm = st
                .chat_routing_modes
                .get(&cid)
                .map(|s| s.as_str())
                .unwrap_or("default")
                .to_string();
            ui.label(
                RichText::new(crate::i18n::tr_fa(
                    st.lang,
                    "حالت مسیریابی اختصاصی این گفتگو:",
                    "Routing mode for this chat:",
                ))
                .strong()
                .size(13.0)
                .color(TEXT),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                for (val, fa_lbl, en_lbl) in [
                    ("default", "پیش‌فرض سراسری", "Global Default"),
                    ("tracker_first", "ابتدا ترکر (سریع)", "Tracker First (Fast)"),
                    ("relays_only", "فقط رله‌ها (حریم خصوصی)", "Relays Only (Privacy)"),
                ] {
                    if ui
                        .selectable_label(cur_rm == val, crate::i18n::tr_fa(st.lang, fa_lbl, en_lbl))
                        .clicked()
                    {
                        if val == "default" {
                            st.chat_routing_modes.remove(&cid);
                        } else {
                            st.chat_routing_modes.insert(cid.clone(), val.to_string());
                        }
                        let map_val = serde_json::to_value(&st.chat_routing_modes)
                            .unwrap_or_else(|_| serde_json::json!({}));
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: serde_json::json!({ "chat_routing_modes": map_val }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(crate::i18n::tr_fa(
                    st.lang,
                    "این تنظیم جایگزین حالت سراسری می‌شود و برای پیام‌ها و فایل‌های این گفتگو اعمال خواهد شد.",
                    "Overrides the global routing mode for messages and files in this chat.",
                ))
                .size(10.8)
                .color(MUTED),
            );

            ui.add_space(12.0);
            if ghost_btn(ui, "بستن").clicked() {
                st.show_chat_sec_inspector = false;
            }
        });
    if !open {
        st.show_chat_sec_inspector = false;
    }
}
