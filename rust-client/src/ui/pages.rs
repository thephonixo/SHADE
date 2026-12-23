use crate::{
    api::{ApiBridge, ApiCmd},
    avatar::{
        ensure_crop_preview, export_cropped_jpeg_data_uri, open_image_picker, PendingPhotoCrop,
        PhotoTarget,
    },
    state::{AppState, Page},
    theme::{
        avatar_pair, callout_frame, card_frame, danger_btn, dark_code_frame, draw_avatar, draw_channel_avatar,
        draw_photo_avatar_interactive, draw_qr_code, draw_vector_icon, empty_state,
        ghost_btn, glass_card_elevated, glass_frame, hero_banner, icon_mini_btn, modal_frame,
        pill_badge, primary_btn, section_title, stat_tile, teal_btn, NavIcon, ACCENT, ACCENT_BG,
        ACCENT_HOVER, BG_ELEVATED, CYAN, CYAN_BG, DANGER, DANGER_BG, GOLD, GOLD_BG, LINE, LINE_SOFT, MUTED,
        MUTED_DIM, OK, OK_BG, PANEL_GLASS, PANEL_HOVER, TEAL, TEAL_BG, TEXT, TEXT_SOFT,
        WARN,
    },
};
use eframe::egui::{self, Align, Align2, Color32, Layout, Pos2, Rect, RichText, Rounding, Stroke, Vec2};
use serde_json::{json, Value};

// ── Creator / About Links (Edit your real GitHub & X URLs below) ─────────
const CREATOR_NAME: &str = "S.H.A.D.E Team";
const CREATOR_GITHUB_URL: &str = "https://github.com/thephonixo/SHADE";
const CREATOR_X_URL: &str = "https://x.com/thephonixo";

fn open_url_in_browser(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("آدرس لینک نامعتبر است".into());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let escaped = trimmed.replace('"', "");
        std::process::Command::new("cmd")
            .raw_arg(format!("/C start \"\" \"{escaped}\""))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("خطا در باز کردن مرورگر: {e}"))?;
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("خطا در باز کردن مرورگر: {e}"))?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map_err(|e| format!("خطا در باز کردن مرورگر: {e}"))?;
        return Ok(());
    }
    #[allow(unreachable_code)]
    Err("باز کردن مرورگر در این سیستم پشتیبانی نمی‌شود".into())
}

fn photo_picker_box(
    ui: &mut egui::Ui,
    avatar_uri: &mut String,
    is_channel: bool,
    target: PhotoTarget,
    pending_crop: &mut Option<PendingPhotoCrop>,
    err_out: &mut Option<String>,
) {
    glass_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            let av_resp = draw_photo_avatar_interactive(ui, avatar_uri, 66.0, is_channel);
            let clicked_av = av_resp
                .on_hover_text(crate::rtl::fa("کلیک کنید تا عکس انتخاب شود"))
                .clicked();
            ui.add_space(10.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(crate::rtl::fa(if is_channel {
                        "عکس پروفایل کانال"
                    } else {
                        "عکس پروفایل کاربری"
                    }))
                    .strong()
                    .size(13.0)
                    .color(TEXT),
                );
                ui.label(
                    RichText::new(crate::rtl::fa(
                        "عکس دلخواه خود را انتخاب و برش دهید (PNG / JPG / WEBP)",
                    ))
                    .size(11.0)
                    .color(MUTED),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let pick_clicked = primary_btn(ui, "انتخاب عکس").clicked();
                    if clicked_av || pick_clicked {
                        match open_image_picker(target) {
                            Ok(Some(crop)) => *pending_crop = Some(crop),
                            Ok(None) => {}
                            Err(e) => *err_out = Some(e),
                        }
                    }
                    if !avatar_uri.is_empty() && ghost_btn(ui, "حذف عکس").clicked() {
                        avatar_uri.clear();
                    }
                });
            });
        });
    });
}

pub fn render_photo_crop_modal(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    let Some(mut crop) = st.pending_crop.take() else {
        return;
    };
    ensure_crop_preview(ctx, &mut crop);

    let mut keep_open = true;
    egui::Window::new(crate::rtl::fa("تنظیم و برش عکس پروفایل"))
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .resizable(false)
        .frame(modal_frame().rounding(Rounding::same(20.0)).inner_margin(egui::Margin::same(18.0)))
        .show(ctx, |ui| {
            ui.set_width(336.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new(crate::rtl::fa("عکس را بکشید یا با اسکرول بزرگ‌نمایی کنید"))
                        .size(11.8)
                        .color(MUTED),
                );
                ui.add_space(10.0);

                // Square interactive Telegram-style crop stage
                let stage_side = 272.0_f32;
                let (stage_rect, stage_resp) =
                    ui.allocate_exact_size(Vec2::splat(stage_side), egui::Sense::click_and_drag());
                let is_dragging = stage_resp.dragged();

                if is_dragging {
                    ctx.set_cursor_icon(egui::CursorIcon::Grabbing);
                } else if stage_resp.hovered() {
                    ctx.set_cursor_icon(egui::CursorIcon::Grab);
                }

                // Exact same crop math as avatar.rs::crop_square_rgba
                let img_w = crop.raw_img.width().max(1) as f32;
                let img_h = crop.raw_img.height().max(1) as f32;
                let base_side = img_w.min(img_h);

                // Mouse scroll-wheel zoom when hovering the preview stage
                if stage_resp.hovered() {
                    let scroll_y = ui.input(|i| i.smooth_scroll_delta.y);
                    if scroll_y.abs() > 0.1 {
                        crop.zoom = (crop.zoom + scroll_y * 0.0028).clamp(1.0, 4.0);
                        crop.dirty = true;
                    }
                }

                let z = crop.zoom.clamp(1.0, 4.0);
                let crop_side = (base_side / z).clamp(16.0, base_side);
                let max_x = (img_w - crop_side).max(0.0);
                let max_y = (img_h - crop_side).max(0.0);
                let scale = stage_side / crop_side;

                // Click-and-drag panning directly on the image
                if is_dragging {
                    let delta = stage_resp.drag_delta();
                    if max_x > 0.5 {
                        crop.offset_x = (crop.offset_x - (delta.x / scale) * (2.0 / max_x)).clamp(-1.0, 1.0);
                    }
                    if max_y > 0.5 {
                        crop.offset_y = (crop.offset_y - (delta.y / scale) * (2.0 / max_y)).clamp(-1.0, 1.0);
                    }
                    crop.dirty = true;
                }

                let nx = (crop.offset_x.clamp(-1.0, 1.0) + 1.0) * 0.5;
                let ny = (crop.offset_y.clamp(-1.0, 1.0) + 1.0) * 0.5;
                let cx = max_x * nx;
                let cy = max_y * ny;

                let painter = ui.painter_at(stage_rect);
                painter.rect_filled(stage_rect, Rounding::same(14.0), Color32::from_rgb(8, 11, 17));

                if let Some(tex) = &crop.preview_tex {
                    let img_min = stage_rect.left_top() - Vec2::new(cx * scale, cy * scale);
                    let img_max = img_min + Vec2::new(img_w * scale, img_h * scale);
                    painter.image(
                        tex.id(),
                        Rect::from_min_max(img_min, img_max),
                        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                        Color32::WHITE,
                    );
                }

                // Translucent dark scrim outside the circular crop cutout
                let center = stage_rect.center();
                let crop_r = stage_side * 0.5 - 2.0;
                let half = stage_side * 0.5;
                let scrim_col = Color32::from_rgba_unmultiplied(6, 9, 15, 178);
                let segs: usize = 72;
                let mut mesh = egui::epaint::Mesh::default();
                for i in 0..=segs {
                    let ang = (i as f32 / segs as f32) * std::f32::consts::TAU;
                    let (sa, ca) = ang.sin_cos();
                    let inner = Pos2::new(center.x + ca * crop_r, center.y + sa * crop_r);
                    // Project ray from center onto square stage border
                    let m = ca.abs().max(sa.abs()).max(0.0001);
                    let outer = Pos2::new(
                        center.x + (ca / m) * half,
                        center.y + (sa / m) * half,
                    );
                    mesh.colored_vertex(inner, scrim_col);
                    mesh.colored_vertex(outer, scrim_col);
                }
                for i in 0..segs {
                    let i0 = (i * 2) as u32;
                    mesh.add_triangle(i0, i0 + 1, i0 + 2);
                    mesh.add_triangle(i0 + 1, i0 + 3, i0 + 2);
                }
                painter.add(egui::Shape::mesh(mesh));

                // Subtle rule-of-thirds grid only while dragging
                if is_dragging {
                    let grid_col = Color32::from_rgba_unmultiplied(255, 255, 255, 70);
                    let grid_stroke = Stroke::new(1.0_f32, grid_col);
                    for frac in [-1.0_f32 / 3.0, 1.0_f32 / 3.0] {
                        let gx = center.x + frac * crop_r;
                        let gy = center.y + frac * crop_r;
                        let dy = (crop_r * crop_r - (frac * crop_r).powi(2)).max(0.0).sqrt();
                        let dx = dy;
                        painter.line_segment(
                            [Pos2::new(gx, center.y - dy), Pos2::new(gx, center.y + dy)],
                            grid_stroke,
                        );
                        painter.line_segment(
                            [Pos2::new(center.x - dx, gy), Pos2::new(center.x + dx, gy)],
                            grid_stroke,
                        );
                    }
                }

                // Crisp circular crop border + subtle outer stage border
                let ring_col = if is_dragging { ACCENT_HOVER } else { TEAL };
                painter.circle_stroke(center, crop_r, Stroke::new(2.0_f32, ring_col));
                painter.rect_stroke(
                    stage_rect,
                    Rounding::same(14.0),
                    Stroke::new(1.0_f32, LINE),
                );

                // Sleek single Zoom bar with - / + buttons
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    if ui
                        .add_sized(
                            [28.0, 28.0],
                            egui::Button::new(RichText::new("−").strong().size(15.0).color(TEXT))
                                .fill(BG_ELEVATED)
                                .stroke(Stroke::new(1.0_f32, LINE))
                                .rounding(Rounding::same(8.0)),
                        )
                        .clicked()
                    {
                        crop.zoom = (crop.zoom - 0.15).clamp(1.0, 4.0);
                        crop.dirty = true;
                    }

                    ui.scope(|ui| {
                        ui.spacing_mut().slider_width = 192.0;
                        let visuals = ui.visuals_mut();
                        visuals.widgets.inactive.bg_fill = Color32::from_rgb(26, 34, 49);
                        visuals.widgets.inactive.fg_stroke = Stroke::new(1.5_f32, ACCENT);
                        visuals.widgets.hovered.bg_fill = Color32::from_rgb(35, 45, 65);
                        visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, ACCENT_HOVER);
                        visuals.widgets.active.bg_fill = ACCENT;
                        visuals.widgets.active.fg_stroke = Stroke::new(2.0_f32, Color32::WHITE);
                        if ui
                            .add(
                                egui::Slider::new(&mut crop.zoom, 1.0..=4.0)
                                    .show_value(false)
                                    .trailing_fill(true),
                            )
                            .changed()
                        {
                            crop.dirty = true;
                        }
                    });

                    if ui
                        .add_sized(
                            [28.0, 28.0],
                            egui::Button::new(RichText::new("+").strong().size(15.0).color(TEXT))
                                .fill(BG_ELEVATED)
                                .stroke(Stroke::new(1.0_f32, LINE))
                                .rounding(Rounding::same(8.0)),
                        )
                        .clicked()
                    {
                        crop.zoom = (crop.zoom + 0.15).clamp(1.0, 4.0);
                        crop.dirty = true;
                    }

                    ui.label(
                        RichText::new(format!("{:.1}×", crop.zoom))
                            .monospace()
                            .size(11.5)
                            .color(TEXT_SOFT),
                    );
                });

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if primary_btn(ui, "تأیید و انتخاب عکس").clicked() {
                        let (max_bytes, dim) = match crop.target {
                            PhotoTarget::UserProfile => (62_000, 192),
                            PhotoTarget::NewChannel | PhotoTarget::EditChannel => (22_000, 128),
                        };
                        match export_cropped_jpeg_data_uri(&crop, max_bytes, dim) {
                            Ok(uri) => {
                                match crop.target {
                                    PhotoTarget::UserProfile => {
                                        st.profile_avatar_uri = uri.clone();
                                        st.profile_avatar_synced = true;
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/profile".into(),
                                            body: json!({
                                                "name": st.profile_name.trim(),
                                                "bio": st.profile_bio.trim(),
                                                "avatar": uri
                                            }),
                                            refresh_chat: "".into(),
                                            tag: "profile".into(),
                                        });
                                    }
                                    PhotoTarget::NewChannel => {
                                        st.ch_new_avatar_uri = uri;
                                        st.notify("عکس کانال آماده شد", false);
                                    }
                                    PhotoTarget::EditChannel => {
                                        st.ch_edit_avatar_uri = uri;
                                        st.notify("عکس کانال انتخاب شد (برای اعمال ذخیره کنید)", false);
                                    }
                                }
                                keep_open = false;
                            }
                            Err(e) => st.notify(e, true),
                        }
                    }
                    if ghost_btn(ui, "بازنشانی").clicked() {
                        crop.zoom = 1.0;
                        crop.offset_x = 0.0;
                        crop.offset_y = 0.0;
                        crop.dirty = true;
                    }
                    if ghost_btn(ui, "انصراف").clicked() {
                        keep_open = false;
                    }
                });
            });
        });

    if keep_open {
        st.pending_crop = Some(crop);
    }
}

pub fn contacts(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    egui::ScrollArea::vertical()
        .id_salt("contacts_page")
        .show(ui, |ui| {
            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "افزودن مخاطب جدید",
                            Some("کارت معرفی دوست خود را وارد کنید"),
                        );
                        ui.label(RichText::new(crate::rtl::fa("کارت معرفی")).size(12.0).color(MUTED));
                        ui.add_space(4.0);
                        dark_code_frame().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut st.contact_card)
                                    .frame(false)
                                    .code_editor()
                                    .desired_rows(4)
                                    .desired_width(f32::INFINITY)
                                    .text_color(TEXT)
                                    .hint_text(RichText::new("shade://…").color(MUTED)),
                            );
                        });
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("نام نمایشی (اختیاری)"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        dark_code_frame().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut st.contact_name)
                                    .frame(false)
                                    .desired_width(f32::INFINITY)
                                    .text_color(TEXT)
                                    .hint_text(RichText::new(crate::rtl::fa("مثلاً: علی")).color(MUTED)),
                            );
                        });
                        ui.add_space(12.0);
                        if primary_btn(ui, "افزودن مخاطب").clicked()
                            && !st.contact_card.trim().is_empty()
                        {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/add".into(),
                                body: json!({
                                    "card": st.contact_card.trim(),
                                    "name": st.contact_name.trim()
                                }),
                                refresh_chat: "".into(),
                                tag: "add_contact".into(),
                            });
                            st.contact_card.clear();
                            st.contact_name.clear();
                        }
                    });
                });

                cols[1].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(ui, "فهرست مخاطبین", Some("برای شروع گفتگو کلیک کنید"));
                        let direct: Vec<Value> = st
                            .chats
                            .iter()
                            .filter(|c| c["kind"].as_str() == Some("c"))
                            .cloned()
                            .collect();
                        if direct.is_empty() {
                            ui.add_space(20.0);
                            empty_state(
                                ui,
                                NavIcon::Contacts,
                                "هنوز مخاطبی اضافه نشده است",
                                Some("کارت معرفی دوست خود را از فرم کناری وارد کنید"),
                            );
                            ui.add_space(16.0);
                        }
                        for c in direct {
                            let id = c["id"].as_str().unwrap_or("").to_string();
                            let raw_name = c["name"].as_str().unwrap_or("").trim();
                            let is_hex_id = !raw_name.is_empty()
                                && raw_name.len() >= 10
                                && raw_name.chars().all(|ch| ch.is_ascii_hexdigit());
                            let name = if raw_name.is_empty() || is_hex_id {
                                "مخاطب".to_string()
                            } else {
                                raw_name.to_string()
                            };
                            let verified = c["verified"].as_bool().unwrap_or(false);
                            glass_frame().show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let av = c["avatar"].as_str().unwrap_or("");
                                    draw_avatar(ui, &name, &id, av, 36.0, verified);
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(crate::rtl::fa(&name))
                                                    .strong()
                                                    .color(TEXT),
                                            );
                                            if verified {
                                                pill_badge(ui, "تأییدشده", TEAL, TEAL_BG);
                                            }
                                        });
                                        ui.label(
                                            RichText::new(crate::rtl::fa("گفتگوی خصوصی E2EE"))
                                                .size(11.0)
                                                .color(MUTED),
                                        );
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ghost_btn(ui, "گفتگو").clicked() {
                                            st.selected = id.clone();
                                            st.switch_page(Page::Chats);
                                            api.send(ApiCmd::RefreshMessages { chat: id });
                                        }
                                    });
                                });
                            });
                            ui.add_space(6.0);
                        }
                    });
                });
            });
        });
}

pub fn groups(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    egui::ScrollArea::vertical()
        .id_salt("groups_page")
        .show(ui, |ui| {
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "ساخت گروه رمزنگاری‌شده",
                    Some("نام گروه و اعضای آن را انتخاب کنید"),
                );
                ui.label(RichText::new(crate::rtl::fa("نام گروه")).size(12.0).color(MUTED));
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::singleline(&mut st.group_name)
                        .desired_width(360.0)
                        .hint_text(crate::rtl::fa("نام گروه…")),
                );
                ui.add_space(8.0);
                ui.label(RichText::new(crate::rtl::fa("توضیح (اختیاری)")).size(12.0).color(MUTED));
                ui.add_space(4.0);
                ui.add(
                    egui::TextEdit::multiline(&mut st.group_desc)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(10.0);

                ui.label(
                    RichText::new(crate::rtl::fa("انتخاب اعضا از مخاطبین"))
                        .size(12.5)
                        .strong()
                        .color(TEXT),
                );
                ui.add_space(4.0);
                let direct: Vec<Value> = st
                    .chats
                    .iter()
                    .filter(|c| c["kind"].as_str() == Some("c"))
                    .cloned()
                    .collect();
                if direct.is_empty() {
                    ui.label(
                        RichText::new(crate::rtl::fa("مخاطبی یافت نشد."))
                            .size(12.0)
                            .color(MUTED),
                    );
                } else {
                    ui.horizontal_wrapped(|ui| {
                        for c in &direct {
                            let id = c["id"].as_str().unwrap_or("").to_string();
                            let name = c["name"].as_str().unwrap_or(&id).to_string();
                            let mut checked = st.group_selected.contains(&id);
                            if ui.checkbox(&mut checked, crate::rtl::fa(&name)).changed() {
                                if checked {
                                    st.group_selected.push(id);
                                } else {
                                    st.group_selected.retain(|x| x != &id);
                                }
                            }
                        }
                    });
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::rtl::fa("یا شناسه اعضا با کاما (اختیاری)"))
                        .size(12.0)
                        .color(MUTED),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut st.group_members_manual)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(12.0);
                if primary_btn(ui, "ساخت گروه").clicked() {
                    let mut members: Vec<String> = st.group_selected.clone();
                    for m in st.group_members_manual.split(',') {
                        let t = m.trim().to_string();
                        if !t.is_empty() && !members.contains(&t) {
                            members.push(t);
                        }
                    }
                    if st.group_name.trim().is_empty() || members.is_empty() {
                        st.notify("نام گروه و حداقل یک عضو را مشخص کنید", true);
                    } else {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/group".into(),
                            body: json!({
                                "name": st.group_name.trim(),
                                "desc": st.group_desc.trim(),
                                "members": members
                            }),
                            refresh_chat: "".into(),
                            tag: "create_group".into(),
                        });
                        st.group_name.clear();
                        st.group_desc.clear();
                        st.group_members_manual.clear();
                        st.group_selected.clear();
                    }
                }
            });
        });
}

pub fn channels(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    let my_channels: Vec<Value> = st
        .chats
        .iter()
        .filter(|c| c["kind"].as_str() == Some("ch"))
        .cloned()
        .collect();

    egui::ScrollArea::vertical()
        .id_salt("channels_page")
        .show(ui, |ui| {
            // ── 1. Channel Directory & Profile Cards ─────────────────────────
            card_frame().show(ui, |ui| {
                ui.horizontal(|ui| {
                    section_title(
                        ui,
                        "کانال‌های من و اشتراک‌ها",
                        Some("برای مشاهده یا ویرایش پروفایل کانال روی «پروفایل کانال» کلیک کنید"),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        pill_badge(
                            ui,
                            &format!("{} کانال فعال", my_channels.len()),
                            TEAL,
                            TEAL_BG,
                        );
                    });
                });

                if my_channels.is_empty() {
                    ui.add_space(12.0);
                    empty_state(
                        ui,
                        NavIcon::Channels,
                        "هنوز کانالی در فهرست شما نیست",
                        Some("یک کانال جدید بسازید یا با کد دعوت به کانال بپیوندید"),
                    );
                    ui.add_space(12.0);
                } else {
                    for ch in &my_channels {
                        let cid = ch["id"].as_str().unwrap_or("").to_string();
                        let name = ch["name"].as_str().unwrap_or(&cid).to_string();
                        let handle = ch["handle"].as_str().unwrap_or("").to_string();
                        let desc = ch["desc"].as_str().unwrap_or("").to_string();
                        let is_pub = ch["pub"].as_bool().unwrap_or(false);
                        let is_mine = ch["mine"].as_bool().unwrap_or(false);
                        let rot = ch["rot"].as_u64().unwrap_or(0);
                        let chain_bad = ch["chain_bad"].as_bool().unwrap_or(false);
                        let unread = ch["unread"].as_u64().unwrap_or(0);

                        glass_card_elevated().show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let ch_av = ch["avatar"].as_str().unwrap_or("");
                                draw_channel_avatar(ui, &name, &cid, ch_av, 48.0, is_pub, is_mine);
                                ui.add_space(6.0);
                                ui.vertical(|ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            RichText::new(crate::rtl::fa(&name))
                                                .strong()
                                                .size(15.0)
                                                .color(TEXT),
                                        );
                                        if is_mine {
                                            pill_badge(ui, "مالک", GOLD, GOLD_BG);
                                        }
                                        if is_pub {
                                            pill_badge(ui, "عمومی", CYAN, CYAN_BG);
                                        } else {
                                            pill_badge(ui, "خصوصی", ACCENT, ACCENT_BG);
                                        }
                                        if chain_bad {
                                            pill_badge(ui, "هشدار زنجیره", DANGER, DANGER_BG);
                                        } else {
                                            pill_badge(
                                                ui,
                                                &format!("امضا سالم · چرخش {rot}"),
                                                OK,
                                                OK_BG,
                                            );
                                        }
                                        if unread > 0 {
                                            pill_badge(
                                                ui,
                                                &format!("{unread} جدید"),
                                                Color32::WHITE,
                                                ACCENT,
                                            );
                                        }
                                    });
                                    if !handle.is_empty() {
                                        ui.label(
                                            RichText::new(format!("@{handle}"))
                                                .monospace()
                                                .size(11.5)
                                                .color(TEAL),
                                        );
                                    }
                                    if !desc.is_empty() {
                                        let preview: String = desc.chars().take(90).collect();
                                        let ell = if desc.chars().count() > 90 { "…" } else { "" };
                                        ui.label(
                                            RichText::new(crate::rtl::fa(&format!("{preview}{ell}")))
                                                .size(12.0)
                                                .color(TEXT_SOFT),
                                        );
                                    }
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if primary_btn(ui, "باز کردن").clicked() {
                                        st.selected = cid.clone();
                                        st.switch_page(Page::Chats);
                                        api.send(ApiCmd::RefreshMessages { chat: cid.clone() });
                                    }
                                    if ghost_btn(ui, "پروفایل کانال").clicked() {
                                        st.open_channel_profile(&cid);
                                    }
                                    if is_mine && ghost_btn(ui, "کد دعوت").clicked() {
                                        api.send(ApiCmd::Post {
                                            endpoint: "/api/channel_code".into(),
                                            body: json!({ "chat": cid }),
                                            refresh_chat: "".into(),
                                            tag: "channel_code".into(),
                                        });
                                    }
                                });
                            });
                        });
                        ui.add_space(8.0);
                    }
                }
            });

            ui.add_space(12.0);

            // ── 2. Create & Discover Channels ────────────────────────────────
            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "ساخت کانال جدید",
                            Some("انتشار یک‌طرفه با زنجیره امضا و پروفایل اختصاصی"),
                        );
                        ui.label(RichText::new(crate::rtl::fa("نام کانال")).size(12.0).color(MUTED));
                        ui.add(
                            egui::TextEdit::singleline(&mut st.channel_name)
                                .desired_width(f32::INFINITY)
                                .hint_text(crate::rtl::fa("مثلاً: اخبار فناوری")),
                        );
                        ui.add_space(6.0);
                        ui.checkbox(
                            &mut st.channel_public,
                            crate::rtl::fa("کانال عمومی (قابل جستجو با شناسه)"),
                        );
                        if st.channel_public {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(crate::rtl::fa("شناسه یکتا (Handle)"))
                                    .size(12.0)
                                    .color(MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut st.channel_id)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("my-channel"),
                            );
                        }
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("بیو و توضیح کانال"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut st.channel_desc)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(8.0);

                        let mut ch_new_err: Option<String> = None;
                        photo_picker_box(
                            ui,
                            &mut st.ch_new_avatar_uri,
                            true,
                            PhotoTarget::NewChannel,
                            &mut st.pending_crop,
                            &mut ch_new_err,
                        );
                        if let Some(e) = ch_new_err {
                            st.notify(e, true);
                        }

                        ui.add_space(10.0);
                        if primary_btn(ui, "ساخت کانال").clicked() {
                            if st.channel_name.trim().is_empty() {
                                st.notify("نام کانال را وارد کنید", true);
                            } else {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/channel_new".into(),
                                    body: json!({
                                        "id": if st.channel_public { st.channel_id.trim() } else { "" },
                                        "name": st.channel_name.trim(),
                                        "desc": st.channel_desc.trim(),
                                        "public": st.channel_public,
                                        "avatar": st.ch_new_avatar_uri
                                    }),
                                    refresh_chat: "".into(),
                                    tag: "channel_new".into(),
                                });
                            }
                        }
                        if !st.channel_code.is_empty() {
                            ui.add_space(10.0);
                            glass_frame().show(ui, |ui| {
                                ui.label(
                                    RichText::new(crate::rtl::fa("کد عضویت کانال:"))
                                        .size(12.0)
                                        .color(MUTED),
                                );
                                ui.label(
                                    RichText::new(&st.channel_code)
                                        .monospace()
                                        .size(12.0)
                                        .color(TEAL),
                                );
                                if ghost_btn(ui, "کپی کد").clicked() {
                                    ui.ctx().copy_text(st.channel_code.clone());
                                    st.notify("کد کانال کپی شد", false);
                                }
                            });
                        }
                    });
                });

                cols[1].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "عضویت و همگام‌سازی",
                            Some("پیوستن با کد دعوت یا یافتن پروفایل کانال عمومی"),
                        );
                        ui.label(
                            RichText::new(crate::rtl::fa("کد عضویت کانال"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut st.channel_join_code)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if primary_btn(ui, "عضویت در کانال").clicked()
                                && !st.channel_join_code.trim().is_empty()
                            {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/channel_join".into(),
                                    body: json!({ "code": st.channel_join_code.trim() }),
                                    refresh_chat: "".into(),
                                    tag: "channel_join".into(),
                                });
                                st.channel_join_code.clear();
                            }
                            if ghost_btn(ui, "همگام‌سازی کانال‌ها").clicked() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/channel_sync".into(),
                                    body: json!({}),
                                    refresh_chat: "".into(),
                                    tag: "channel_sync".into(),
                                });
                            }
                        });

                        ui.add_space(16.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("جستجوی پروفایل کانال عمومی"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                Vec2::new(ui.available_width() - 82.0, 32.0),
                                egui::TextEdit::singleline(&mut st.channel_find_id)
                                    .hint_text("handle"),
                            );
                            if ghost_btn(ui, "جستجو").clicked()
                                && !st.channel_find_id.trim().is_empty()
                            {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/channel_find".into(),
                                    body: json!({ "id": st.channel_find_id.trim() }),
                                    refresh_chat: "".into(),
                                    tag: "channel_find".into(),
                                });
                            }
                        });
                        if let Some(found) = &st.channel_found {
                            ui.add_space(10.0);
                            if found["found"].as_bool().unwrap_or(false) {
                                let n = found["n"].as_str().unwrap_or("—").to_string();
                                let d = found["d"].as_str().unwrap_or("").to_string();
                                let h = found["h"].as_str().unwrap_or("").to_string();
                                let is_pub = found["pub"].as_bool().unwrap_or(true);
                                let (c1, c2) = avatar_pair(&h);
                                hero_banner(ui, c1, c2, |ui| {
                                    ui.horizontal(|ui| {
                                        let f_av = found["avatar"].as_str().unwrap_or("");
                                        draw_channel_avatar(ui, &n, &h, f_av, 46.0, is_pub, false);
                                        ui.add_space(6.0);
                                        ui.vertical(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(crate::rtl::fa(&n))
                                                        .strong()
                                                        .size(14.5)
                                                        .color(TEXT),
                                                );
                                                pill_badge(ui, "عمومی", CYAN, CYAN_BG);
                                            });
                                            ui.label(
                                                RichText::new(format!("@{h}"))
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(TEAL),
                                            );
                                            if !d.is_empty() {
                                                ui.label(
                                                    RichText::new(crate::rtl::fa(&d))
                                                        .size(12.0)
                                                        .color(TEXT_SOFT),
                                                );
                                            }
                                        });
                                    });
                                });
                            } else {
                                glass_frame().show(ui, |ui| {
                                    ui.label(
                                        RichText::new(crate::rtl::fa("کانالی با این شناسه پیدا نشد."))
                                            .color(MUTED),
                                    );
                                });
                            }
                        }
                    });
                });
            });
        });
}

pub fn render_channel_profile_modal(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    let Some(cid) = st.channel_profile_id.clone() else {
        return;
    };
    let Some(ch) = st
        .chats
        .iter()
        .find(|c| c["id"].as_str() == Some(cid.as_str()))
        .cloned()
    else {
        st.channel_profile_id = None;
        return;
    };

    let name = ch["name"].as_str().unwrap_or(&cid).to_string();
    let handle = ch["handle"].as_str().unwrap_or("").to_string();
    let desc = ch["desc"].as_str().unwrap_or("").to_string();
    let is_pub = ch["pub"].as_bool().unwrap_or(false);
    let is_mine = ch["mine"].as_bool().unwrap_or(false);
    let rot = ch["rot"].as_u64().unwrap_or(0);
    let chain_bad = ch["chain_bad"].as_bool().unwrap_or(false);
    let gap = ch["gap"].as_bool().unwrap_or(false);
    let pend = ch["pend"].as_bool().unwrap_or(false);

    let mut open = true;
    egui::Window::new(crate::rtl::fa("پروفایل کانال"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .frame(modal_frame().inner_margin(egui::Margin::same(18.0)))
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(540.0);
            egui::ScrollArea::vertical()
                .id_salt("channel_profile_modal_scroll")
                .max_height(640.0)
                .show(ui, |ui| {
                    let (c1, c2) = avatar_pair(&cid);
                    hero_banner(ui, c1, c2, |ui| {
                        ui.horizontal(|ui| {
                            if is_mine {
                                if draw_photo_avatar_interactive(ui, &st.ch_edit_avatar_uri, 68.0, true)
                                    .on_hover_text(crate::rtl::fa("تغییر عکس کانال"))
                                    .clicked()
                                {
                                    match open_image_picker(PhotoTarget::EditChannel) {
                                        Ok(Some(crop)) => st.pending_crop = Some(crop),
                                        Ok(None) => {}
                                        Err(e) => st.notify(e, true),
                                    }
                                }
                            } else {
                                let ch_av = ch["avatar"].as_str().unwrap_or("");
                                draw_channel_avatar(ui, &name, &cid, ch_av, 68.0, is_pub, is_mine);
                            }
                            ui.add_space(10.0);
                            ui.vertical(|ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(crate::rtl::fa(&name))
                                            .strong()
                                            .size(18.0)
                                            .color(TEXT),
                                    );
                                    if is_mine {
                                        pill_badge(ui, "مالک کانال", GOLD, GOLD_BG);
                                    } else {
                                        pill_badge(ui, "مشترک", TEAL, TEAL_BG);
                                    }
                                    if is_pub {
                                        pill_badge(ui, "عمومی", CYAN, CYAN_BG);
                                    } else {
                                        pill_badge(ui, "خصوصی", ACCENT, ACCENT_BG);
                                    }
                                });
                                if !handle.is_empty() {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("@{handle}"))
                                                .monospace()
                                                .size(12.5)
                                                .color(TEAL),
                                        );
                                        if ui.small_button("📋").clicked() {
                                            ui.ctx().copy_text(handle.clone());
                                            st.notify("شناسه کانال کپی شد", false);
                                        }
                                    });
                                }
                                if !desc.is_empty() {
                                    ui.label(
                                        RichText::new(crate::rtl::fa(&desc))
                                            .size(12.5)
                                            .color(TEXT_SOFT),
                                    );
                                }
                            });
                        });
                    });

                    ui.add_space(10.0);
                    // Authenticity & Chain Telemetry
                    ui.columns(3, |cols| {
                        cols[0].vertical(|ui| {
                            stat_tile(
                                ui,
                                if chain_bad { "هشدار" } else { "سالم" },
                                "اصالت زنجیره امضا",
                                if chain_bad { DANGER } else { OK },
                            );
                        });
                        cols[1].vertical(|ui| {
                            stat_tile(ui, &format!("{rot}"), "چرخش کلید", ACCENT);
                        });
                        cols[2].vertical(|ui| {
                            let sync_lbl = if gap {
                                "شکاف پیام"
                            } else if pend {
                                "در صف انتشار"
                            } else {
                                "همگام"
                            };
                            stat_tile(
                                ui,
                                sync_lbl,
                                "وضعیت همگام‌سازی",
                                if gap || pend { WARN } else { TEAL },
                            );
                        });
                    });

                    ui.add_space(12.0);
                    if is_mine {
                        card_frame().show(ui, |ui| {
                            section_title(
                                ui,
                                "ویرایش پروفایل و تنظیمات کانال",
                                Some("نام، بیو، وضعیت عمومی و آواتار کانال را تغییر دهید"),
                            );
                            ui.label(
                                RichText::new(crate::rtl::fa("نام کانال")).size(12.0).color(MUTED),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut st.ch_edit_name)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(crate::rtl::fa("بیو و توضیحات کانال"))
                                    .size(12.0)
                                    .color(MUTED),
                            );
                            ui.add(
                                egui::TextEdit::multiline(&mut st.ch_edit_desc)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY),
                            );
                            ui.add_space(6.0);
                            ui.checkbox(
                                &mut st.ch_edit_public,
                                crate::rtl::fa("کانال عمومی (قابل کشف در شبکه)"),
                            );
                            ui.add_space(8.0);

                            let mut ch_edit_err: Option<String> = None;
                            photo_picker_box(
                                ui,
                                &mut st.ch_edit_avatar_uri,
                                true,
                                PhotoTarget::EditChannel,
                                &mut st.pending_crop,
                                &mut ch_edit_err,
                            );
                            if let Some(e) = ch_edit_err {
                                st.notify(e, true);
                            }

                            ui.add_space(10.0);
                            ui.horizontal_wrapped(|ui| {
                                if primary_btn(ui, "ذخیره پروفایل کانال").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/channel_update".into(),
                                        body: json!({
                                            "chat": cid,
                                            "name": st.ch_edit_name.trim(),
                                            "desc": st.ch_edit_desc.trim(),
                                            "public": st.ch_edit_public,
                                            "avatar": st.ch_edit_avatar_uri
                                        }),
                                        refresh_chat: cid.clone(),
                                        tag: "channel_update".into(),
                                    });
                                }
                                if ghost_btn(ui, "دریافت کد عضویت").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/channel_code".into(),
                                        body: json!({ "chat": cid }),
                                        refresh_chat: "".into(),
                                        tag: "channel_code".into(),
                                    });
                                }
                                if ghost_btn(ui, "چرخش کلید امضا").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/channel_rotate".into(),
                                        body: json!({ "chat": cid }),
                                        refresh_chat: cid.clone(),
                                        tag: "channel_rotate".into(),
                                    });
                                }
                            });

                            if !st.ch_edit_code_cache.is_empty() {
                                ui.add_space(8.0);
                                glass_frame().show(ui, |ui| {
                                    ui.label(
                                        RichText::new(&st.ch_edit_code_cache)
                                            .monospace()
                                            .size(11.5)
                                            .color(TEAL),
                                    );
                                });
                            }
                        });
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if teal_btn(ui, "ورود به کانال").clicked() {
                            st.selected = cid.clone();
                            st.switch_page(Page::Chats);
                            st.channel_profile_id = None;
                            api.send(ApiCmd::RefreshMessages { chat: cid.clone() });
                        }
                        if ghost_btn(ui, "همگام‌سازی").clicked() {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/channel_sync".into(),
                                body: json!({}),
                                refresh_chat: cid.clone(),
                                tag: "channel_sync".into(),
                            });
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if danger_btn(ui, "خروج از کانال").clicked() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/channel_leave".into(),
                                    body: json!({ "chat": cid }),
                                    refresh_chat: "".into(),
                                    tag: "channel_leave".into(),
                                });
                                if st.selected == cid {
                                    st.selected.clear();
                                }
                                st.channel_profile_id = None;
                            }
                        });
                    });
                });
        });

    if !open {
        st.channel_profile_id = None;
    }
}

pub fn network(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    egui::ScrollArea::vertical()
        .id_salt("network_page")
        .show(ui, |ui| {
            // Telemetry summary strip
            let relays = st.me["relays"].as_u64().unwrap_or(0);
            let queued = st.me["queued"].as_u64().unwrap_or(0);
            let lsd_peers = st.me["lsd_peers"].as_u64().unwrap_or(0);
            let direct = st.me["direct"].as_bool().unwrap_or(false);
            let mapped = st.me["mapped"].as_bool().unwrap_or(false);

            ui.columns(4, |cols| {
                cols[0].vertical(|ui| {
                    stat_tile(ui, &format!("{relays}"), "رله‌های فعال", TEAL);
                });
                cols[1].vertical(|ui| {
                    stat_tile(ui, &format!("{queued}"), "صف ارسال", ACCENT);
                });
                cols[2].vertical(|ui| {
                    stat_tile(ui, &format!("{lsd_peers}"), "همسایه‌های LAN", CYAN);
                });
                cols[3].vertical(|ui| {
                    stat_tile(
                        ui,
                        if direct { "مستقیم" } else { "پشت NAT" },
                        if mapped { "UPnP / NAT-PMP فعال" } else { "وضعیت اتصال" },
                        if direct { OK } else { WARN },
                    );
                });
            });

            ui.add_space(12.0);
            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "ترکرها (Trackers)",
                            Some("کد HOST:PORT#KEY را وارد کنید"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut st.tracker_codes)
                                .desired_width(f32::INFINITY)
                                .hint_text("HOST:PORT#KEY"),
                        );
                        ui.add_space(8.0);
                        if primary_btn(ui, "افزودن ترکر").clicked()
                            && !st.tracker_codes.trim().is_empty()
                        {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/tracker_add".into(),
                                body: json!({ "codes": st.tracker_codes.trim() }),
                                refresh_chat: "".into(),
                                tag: "tracker_add".into(),
                            });
                            st.tracker_codes.clear();
                        }
                        ui.add_space(10.0);
                        if st.trackers.is_empty() {
                            empty_state(
                                ui,
                                NavIcon::Network,
                                "ترکری ثبت نشده است",
                                Some("کد ترکر را در کادر بالا اضافه کنید"),
                            );
                        }
                        for t in &st.trackers.clone() {
                            let code = t["code"].as_str().or(t["id"].as_str()).unwrap_or("?");
                            let ok = t["ok"].as_bool().unwrap_or(false);
                            glass_frame().show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.colored_label(if ok { OK } else { WARN }, "●");
                                    let short: String = code.chars().take(28).collect();
                                    ui.label(
                                        RichText::new(short).monospace().size(12.0).color(TEXT),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("حذف").clicked() {
                                            api.send(ApiCmd::Post {
                                                endpoint: "/api/tracker_remove".into(),
                                                body: json!({ "code": code }),
                                                refresh_chat: "".into(),
                                                tag: "tracker_remove".into(),
                                            });
                                        }
                                    });
                                });
                            });
                            ui.add_space(4.0);
                        }
                    });
                });

                cols[1].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "بریج‌ها (Bridges)",
                            Some("اتصال بدون نیاز به ترکر مرکزی"),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut st.bridge_line)
                                .desired_width(f32::INFINITY)
                                .hint_text("HOST:PORT#KEY"),
                        );
                        ui.add_space(8.0);
                        if primary_btn(ui, "افزودن بریج").clicked()
                            && !st.bridge_line.trim().is_empty()
                        {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/bridge_add".into(),
                                body: json!({ "line": st.bridge_line.trim() }),
                                refresh_chat: "".into(),
                                tag: "bridge_add".into(),
                            });
                            st.bridge_line.clear();
                        }
                        if let Some(my_br) = st.me["bridge"].as_str().map(|s| s.to_string()) {
                            if !my_br.is_empty() {
                                ui.add_space(10.0);
                                glass_frame().show(ui, |ui| {
                                    ui.label(
                                        RichText::new(crate::rtl::fa("آدرس بریج شما:"))
                                            .size(12.0)
                                            .color(MUTED),
                                    );
                                    ui.label(
                                        RichText::new(&my_br).monospace().size(11.5).color(TEAL),
                                    );
                                    if ghost_btn(ui, "کپی آدرس بریج").clicked() {
                                        ui.ctx().copy_text(my_br.to_string());
                                        st.notify("آدرس بریج کپی شد", false);
                                    }
                                });
                            }
                        }
                        if let Some(arr) = st.me["bridges"].as_array() {
                            ui.add_space(8.0);
                            for b in arr {
                                let line = b.as_str().unwrap_or("");
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(line)
                                            .monospace()
                                            .size(11.5)
                                            .color(TEXT_SOFT),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("حذف").clicked() {
                                            api.send(ApiCmd::Post {
                                                endpoint: "/api/bridge_remove".into(),
                                                body: json!({ "line": line }),
                                                refresh_chat: "".into(),
                                                tag: "bridge_remove".into(),
                                            });
                                        }
                                    });
                                });
                            }
                        }
                    });
                });
            });

            // ── Relay Hub & Stealth Bridges (مدیریت رله‌ها و پل‌ها) ─────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "مدیریت رله‌ها و پل‌ها (Relay Hub)",
                    Some("مسیریابی چندپله‌ای پیازی (Multi-Hop Onion)، امتیاز سلامت رله‌ها و واردکردن پل‌های مخفی"),
                );

                // Routing Mode selector (`tracker_first` default vs `relays_only` privacy)
                if ui.checkbox(&mut st.lan_only_mode, crate::i18n::tr_fa(st.lang, "حالت آفلاین فقط شبکه محلی (LAN-Only)", "Offline LAN-Only Mode")).changed() {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "lan_only_mode": st.lan_only_mode }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                ui.add_space(6.0);
                let is_relays_only = st.routing_mode == "relays_only";
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    ui.label(
                        RichText::new(crate::i18n::tr_fa(
                            st.lang,
                            "حالت مسیریابی:",
                            "Routing Mode:",
                        ))
                        .size(12.2)
                        .strong()
                        .color(TEXT_SOFT),
                    );
                    if ui
                        .selectable_label(
                            !is_relays_only,
                            crate::i18n::tr_fa(
                                st.lang,
                                "ابتدا ترکر (پیش‌فرض / سریع)",
                                "Tracker First (Default / Fast)",
                            ),
                        )
                        .clicked()
                    {
                        st.routing_mode = "tracker_first".into();
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "routing_mode": "tracker_first" }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                    if ui
                        .selectable_label(
                            is_relays_only,
                            crate::i18n::tr_fa(
                                st.lang,
                                "فقط رله‌ها (حریم خصوصی)",
                                "Relays Only (Privacy)",
                            ),
                        )
                        .clicked()
                    {
                        st.routing_mode = "relays_only".into();
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "routing_mode": "relays_only" }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                });
                ui.label(
                    RichText::new(crate::i18n::tr_fa(
                        st.lang,
                        if is_relays_only {
                            "همه‌ی پیام‌ها، تصاویر، ویس‌ها و فایل‌ها فقط از طریق رله‌های پیازی ارسال می‌شوند (ارسال مستقیم به ترکر غیرفعال است)."
                        } else {
                            "برای حداکثر سرعت، پیام‌ها و فایل‌ها ابتدا مستقیم به ترکر ارسال می‌شوند و تنها در صورت خطا از رله‌ها استفاده می‌شود."
                        },
                        if is_relays_only {
                            "All messages, images, voice notes, and files route strictly via onion relays (direct tracker access disabled)."
                        } else {
                            "All messages and media go directly via the tracker first for lowest latency, falling back to relays if needed."
                        },
                    ))
                    .size(11.3)
                    .color(MUTED),
                );
                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    let hop_lbl = match st.multi_hop_target {
                        1 => "هدف: ۱ پله",
                        3 => "هدف: ۳ پله",
                        _ => "هدف: ۲ پله",
                    };
                    pill_badge(ui, hop_lbl, ACCENT, ACCENT_BG);
                    pill_badge(ui, "Obfs: فعال", TEAL, TEAL_BG);
                    if ui
                        .selectable_label(st.multi_hop_target == 1, crate::i18n::tr_fa(st.lang, "۱ پله‌ای", "1-hop"))
                        .clicked()
                    {
                        st.multi_hop_target = 1;
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "multi_hop_target": 1 }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                    if ui
                        .selectable_label(st.multi_hop_target == 2, crate::i18n::tr_fa(st.lang, "۲ پله‌ای", "2-hop"))
                        .clicked()
                    {
                        st.multi_hop_target = 2;
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "multi_hop_target": 2 }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                    if ui
                        .selectable_label(st.multi_hop_target == 3, crate::i18n::tr_fa(st.lang, "۳ پله‌ای", "3-hop"))
                        .clicked()
                    {
                        st.multi_hop_target = 3;
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "multi_hop_target": 3 }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                    if ghost_btn(ui, "بروزرسانی رله‌ها").clicked() {
                        api.send(ApiCmd::RefreshRelayHub);
                    }
                });

                ui.add_space(6.0);
                if ui
                    .checkbox(
                        &mut st.random_relay_order,
                        crate::i18n::tr_fa(st.lang, "انتخاب تصادفی رله‌ها در هر پیام", "Randomize relay order per message"),
                    )
                    .changed()
                {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "random_relay_order": st.random_relay_order }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                if ui
                    .checkbox(
                        &mut st.allow_single_hop,
                        crate::i18n::tr_fa(st.lang, "اجازه‌ی مسیر تک‌پله‌ای (در صورت نبود بیش از ۱ رله)", "Allow 1-hop fallback when <2 relays available"),
                    )
                    .changed()
                {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "allow_single_hop": st.allow_single_hop }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                if ui
                    .checkbox(
                        &mut st.send_jitter,
                        crate::i18n::tr_fa(st.lang, "تأخیر تصادفی ضدتحلیل زمانی (Send Jitter)", "Send timing jitter (anti-traffic-analysis)"),
                    )
                    .changed()
                {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "send_jitter": st.send_jitter }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                ui.add_enabled_ui(st.routing_mode != "relays_only", |ui| {
                    if ui
                        .checkbox(
                            &mut st.direct_tracker_fallback,
                            crate::i18n::tr_fa(
                                st.lang,
                                "ارسال مستقیم از طریق ترکر اگر رله سریع پاسخ نداد",
                                "Fast direct tracker fallback if relay stalls",
                            ),
                        )
                        .changed()
                    {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ "direct_tracker_fallback": st.direct_tracker_fallback }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                    }
                });

                ui.add_space(8.0);
                dark_code_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if st.relay_health_rows.is_empty() {
                        ui.label(
                            RichText::new(crate::rtl::fa("برای نمایش سلامت رله‌ها روی «بروزرسانی رله‌ها» کلیک کنید."))
                                .size(11.5)
                                .color(MUTED),
                        );
                    } else {
                        for row in st.relay_health_rows.iter().take(12) {
                            let lbl = row["label"].as_str().unwrap_or("رله");
                            let addr = row["addr"].as_str().unwrap_or("-");
                            let sn = row["subnet"].as_str().unwrap_or("-");
                            let ok_c = row["ok"].as_u64().unwrap_or(0);
                            let fail_c = row["fail"].as_u64().unwrap_or(0);
                            let ms = row["ms"].as_u64().unwrap_or(0);
                            let cd = row["cooldown"].as_bool().unwrap_or(false);
                            let status = if cd { "استراحت" } else { "آماده" };
                            let col = if cd { WARN } else { OK };
                            ui.label(
                                RichText::new(crate::rtl::fa(&format!(
                                    "{lbl} | {addr} | زیرشبکه {sn}.0/24 | {ms}ms | موفق:{ok_c} خطا:{fail_c} | {status}"
                                )))
                                .size(11.2)
                                .color(col),
                            );
                        }
                    }
                });

                ui.add_space(8.0);
                ui.label(
                    RichText::new(crate::rtl::fa("واردکردن پل‌های مخفی (هر خط: host:port#64hexkey)"))
                        .size(11.5)
                        .color(MUTED),
                );
                ui.add(
                    egui::TextEdit::multiline(&mut st.bridge_import_buf)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text("127.0.0.1:9001#<64-hex-pubkey>"),
                );
                ui.add_space(4.0);
                if primary_btn(ui, "افزودن پل‌ها").clicked() && !st.bridge_import_buf.trim().is_empty() {
                    api.send(ApiCmd::ImportBridges {
                        text: st.bridge_import_buf.clone(),
                    });
                    st.bridge_import_buf.clear();
                }
            });

            // ── Connection Doctor (پزشک اتصال) ─────────────────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "پزشک اتصال (Connection Doctor)",
                    Some("گزارش زنده خطاها و وضعیت همگام‌سازی شبکه — بدون نمایش کلید، رمز عبور یا متن پیام‌ها"),
                );

                let last_ok_txt = match st.last_sync_ok {
                    Some(t) => format!("{} ثانیه پیش", t.elapsed().as_secs()),
                    None => "هنوز ثبت نشده".to_string(),
                };
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, &format!("آخرین همگام‌سازی موفق: {last_ok_txt}"), TEAL, TEAL_BG);
                    pill_badge(ui, &format!("تعداد رویداد ثبت‌شده: {}", st.diag_log.len()), ACCENT, ACCENT_BG);
                    if primary_btn(ui, "تست اتصال").clicked() {
                        st.push_diag("INFO", "تست اتصال دستی ارسال شد");
                        api.send(ApiCmd::RefreshAll {
                            selected_chat: st.selected.clone(),
                        });
                        st.notify("در حال تست اتصال شبکه…", false);
                    }
                    if ghost_btn(ui, "کپی گزارش تشخیصی").clicked() {
                        let online = st.me["tracker_ok"].as_bool().unwrap_or(false);
                        let relays = st.me["relays"].as_u64().unwrap_or(0);
                        let mut report = format!(
                            "SHADE Diagnostic Report (Redacted)\ntracker_ok={online} relays={relays} trackers={} last_sync={last_ok_txt}\n",
                            st.trackers.len()
                        );
                        for (addr, ts) in &st.last_tracker_sync {
                            report.push_str(&format!("tracker_sync {addr} @ {ts}\n"));
                        }
                        for entry in &st.diag_log {
                            report.push_str(&format!("[{}] [{}] {}\n", entry.ts, entry.level, entry.msg));
                        }
                        ui.ctx().copy_text(report);
                        st.notify("گزارش تشخیصی کپی شد (بدون داده حساس)", false);
                    }
                });

                if !st.last_tracker_sync.is_empty() {
                    ui.add_space(8.0);
                    dark_code_frame().show(ui, |ui| {
                        ui.label(RichText::new(crate::rtl::fa("آخرین همگام‌سازی هر ترکر:")).size(11.5).color(MUTED));
                        for (addr, ts) in &st.last_tracker_sync {
                            ui.label(
                                RichText::new(format!("{addr}  →  {ts}"))
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_SOFT),
                            );
                        }
                    });
                }

                ui.add_space(8.0);
                dark_code_frame().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if st.diag_log.is_empty() {
                        ui.label(
                            RichText::new(crate::rtl::fa("هنوز خطا یا رویداد تشخیصی ثبت نشده است."))
                                .size(11.5)
                                .color(MUTED),
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("doctor_log_scroll")
                            .max_height(150.0)
                            .show(ui, |ui| {
                                for entry in st.diag_log.iter().rev() {
                                    let col = match entry.level.as_str() {
                                        "ERR" => DANGER,
                                        "OK" => OK,
                                        _ => TEXT_SOFT,
                                    };
                                    ui.label(
                                        RichText::new(crate::rtl::fa(&format!(
                                            "[{}] {} — {}",
                                            entry.ts, entry.level, entry.msg
                                        )))
                                        .size(11.5)
                                        .color(col),
                                    );
                                }
                            });
                    }
                });
            });
        });
}

pub fn security(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    egui::ScrollArea::vertical()
        .id_salt("security_page")
        .show(ui, |ui| {
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "معماری امنیتی v33",
                    Some("حالت Ghost و Hive Relay به صورت اجباری و همیشگی فعال هستند"),
                );
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, "Ghost: IP جدا از هویت", TEAL, TEAL_BG);
                    pill_badge(ui, "Hive: رله اجباری ناشناس", ACCENT, ACCENT_BG);
                    if st.me["has_duress"].as_bool().unwrap_or(false) {
                        pill_badge(ui, "رمز تحت فشار فعال", OK, OK_BG);
                    }
                });
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "رمز تحت فشار (Duress Password)",
                    Some("در صورت ورود با این رمز، یک حساب قلابی بی‌خطر و طبیعی باز می‌شود"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut st.duress)
                        .password(true)
                        .desired_width(300.0)
                        .hint_text(crate::rtl::fa("حداقل ۴ کاراکتر…")),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if primary_btn(ui, "ثبت رمز تحت فشار").clicked() {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/duress_setup".into(),
                            body: json!({ "password": st.duress.trim() }),
                            refresh_chat: "".into(),
                            tag: "duress_setup".into(),
                        });
                        st.duress.clear();
                    }
                    if st.me["has_duress"].as_bool().unwrap_or(false)
                        && ghost_btn(ui, "حذف رمز تحت فشار").clicked()
                    {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/duress_remove".into(),
                            body: json!({}),
                            refresh_chat: "".into(),
                            tag: "duress_remove".into(),
                        });
                    }
                });
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "پاک‌سازی اضطراری (Panic Wipe)",
                    Some("تمام کلیدها، پیام‌ها، فایل‌های دانلودشده و تنظیمات را فوراً نابود می‌کند"),
                );
                if !st.confirm_wipe {
                    if danger_btn(ui, "پاک‌سازی کامل داده‌ها…").clicked() {
                        st.confirm_wipe = true;
                    }
                } else {
                    callout_frame(DANGER, DANGER_BG).show(ui, |ui| {
                            ui.label(
                                RichText::new(crate::rtl::fa(
                                    "هشدار: این عملیات غیرقابل بازگشت است و برنامه بسته می‌شود!",
                                ))
                                .strong()
                                .color(DANGER),
                            );
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if danger_btn(ui, "تأیید و نابودی فوری").clicked() {
                                    api.send(ApiCmd::Post {
                                        endpoint: "/api/panic".into(),
                                        body: json!({}),
                                        refresh_chat: "".into(),
                                        tag: "panic".into(),
                                    });
                                    st.confirm_wipe = false;
                                }
                                if ghost_btn(ui, "انصراف").clicked() {
                                    st.confirm_wipe = false;
                                }
                            });
                        });
                }
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "حریم خصوصی پیام‌رسانی",
                    Some("کنترل ارسال رسید خوانده‌شدن و وضعیت در حال نوشتن"),
                );
                ui.checkbox(
                    &mut st.send_read_receipts,
                    crate::rtl::fa("ارسال رسید خوانده‌شدن پیام‌ها (تیک دوم)"),
                );
                ui.checkbox(
                    &mut st.send_typing_ind,
                    crate::rtl::fa("نمایش وضعیت «در حال نوشتن…» برای مخاطب"),
                );
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "قفل خودکار جلسه (Auto-Lock)",
                    Some("در صورت عدم فعالیت، نشست به‌صورت خودکار قفل می‌شود و نیاز به رمز دارد"),
                );
                ui.horizontal_wrapped(|ui| {
                    for (mins, lbl) in [
                        (0_u64, "خاموش"),
                        (1, "۱ دقیقه"),
                        (5, "۵ دقیقه"),
                        (15, "۱۵ دقیقه"),
                        (30, "۳۰ دقیقه"),
                    ] {
                        let active = st.auto_lock_mins == mins;
                        let clicked = if active {
                            primary_btn(ui, lbl).clicked()
                        } else {
                            ghost_btn(ui, lbl).clicked()
                        };
                        if clicked {
                            st.auto_lock_mins = mins;
                            st.last_activity = std::time::Instant::now();
                            st.notify("زمان قفل خودکار تنظیم شد", false);
                        }
                    }
                    if danger_btn(ui, "قفل فوری برنامه").clicked() {
                        st.lock_session();
                        api.send(ApiCmd::Lock);
                        st.notify("برنامه قفل شد", false);
                    }
                });
            });

            // ── Vault Storage & Media Manager (مدیریت گاوصندوق مدیا) ────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "مدیریت گاوصندوق مدیا (Vault Storage)",
                    Some("تمامی تصاویر، ویدیوها و ویس‌ها با فرمت رمزنگاری‌شده SHDM روی دیسک ذخیره می‌شوند"),
                );
                let size_txt = if st.vault_bytes >= 1024 * 1024 {
                    format!("{:.2} مگابایت", st.vault_bytes as f64 / (1024.0 * 1024.0))
                } else {
                    format!("{} کیلوبایت", st.vault_bytes / 1024)
                };
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, &format!("فایل‌های رمزنگاری‌شده: {}", st.vault_count), ACCENT, ACCENT_BG);
                    pill_badge(ui, &format!("حجم مصرفی: {size_txt}"), TEAL, TEAL_BG);
                    if ghost_btn(ui, "بروزرسانی آمار").clicked() {
                        api.send(ApiCmd::RefreshVaultStats);
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(crate::rtl::fa("پاک‌سازی خودکار فایل‌های قدیمی:")).size(12.0).color(TEXT_SOFT));
                    for (lbl, d) in [("خاموش", 0_u64), ("۷ روز", 7), ("۳۰ روز", 30), ("۹۰ روز", 90)] {
                        if ui.selectable_label(st.vault_cleanup_days == d, crate::rtl::fa(lbl)).clicked() {
                            st.vault_cleanup_days = d;
                            if d > 0 {
                                api.send(ApiCmd::CleanupVault { days: d });
                            }
                        }
                    }
                });
                ui.add_space(8.0);
                if danger_btn(ui, "پاک‌سازی امن (Shred) فایل‌های مدیا").clicked() {
                    st.show_shred_confirm = true;
                }
                if st.show_shred_confirm {
                    ui.add_space(6.0);
                    glass_frame().show(ui, |ui| {
                        ui.label(
                            RichText::new(crate::rtl::fa("تمام فایل‌های .shdm با صفر بازنویسی و حذف می‌شوند (پیام‌های متنی باقی می‌مانند)."))
                                .size(11.5)
                                .color(WARN),
                        );
                        ui.horizontal(|ui| {
                            if danger_btn(ui, "تأیید و پاک‌سازی امن").clicked() {
                                st.show_shred_confirm = false;
                                crate::avatar::clear_media_texture_cache();
                                api.send(ApiCmd::ShredVault);
                            }
                            if ghost_btn(ui, "انصراف").clicked() {
                                st.show_shred_confirm = false;
                            }
                        });
                    });
                }
            });

            // ── Decoy / Duress Password (رمز عبور طعمه) ─────────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "رمز عبور طعمه (Decoy Password)",
                    Some("ورود با این رمز یک جلسه کاملاً خالی و بی‌خطر باز می‌کند و به گاوصندوق اصلی دست نمی‌زند"),
                );
                pill_badge(
                    ui,
                    if st.decoy_pw_set { "وضعیت: فعال" } else { "وضعیت: تنظیم نشده" },
                    if st.decoy_pw_set { OK } else { MUTED },
                    if st.decoy_pw_set { OK_BG } else { PANEL_GLASS },
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.decoy_pw_input)
                            .password(true)
                            .hint_text(crate::rtl::fa("رمز طعمه جدید (حداقل ۴ کاراکتر)")),
                    );
                    if primary_btn(ui, "ذخیره رمز طعمه").clicked() && st.decoy_pw_input.len() >= 4 {
                        api.send(ApiCmd::SetDecoyPassword {
                            password: st.decoy_pw_input.clone(),
                        });
                        st.decoy_pw_input.clear();
                        st.decoy_pw_set = true;
                    }
                    if st.decoy_pw_set && ghost_btn(ui, "حذف").clicked() {
                        api.send(ApiCmd::ClearDecoyPassword);
                        st.decoy_pw_set = false;
                    }
                });
            });

            // ── Encrypted Backup & Restore (.shdbak) ────────────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "پشتیبان‌گیری و بازیابی رمزنگاری‌شده (.shdbak)",
                    Some("ذخیره وضعیت و مدیای رمزنگاری‌شده در یک فایل محافظت‌شده با scrypt + ChaCha20-Poly1305"),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.backup_pw_input)
                            .password(true)
                            .hint_text(crate::rtl::fa("رمز عبور فایل بکاپ")),
                    );
                    if primary_btn(ui, "ساخت بکاپ (.shdbak)").clicked() {
                        if st.backup_pw_input.len() < 4 {
                            st.notify("رمز بکاپ باید حداقل ۴ کاراکتر باشد", true);
                        } else if let Some(dest) = rfd::FileDialog::new()
                            .set_file_name("shade_backup.shdbak")
                            .save_file()
                        {
                            api.send(ApiCmd::ExportBackup {
                                password: st.backup_pw_input.clone(),
                                path: dest,
                            });
                        }
                    }
                });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut st.restore_pw_input)
                            .password(true)
                            .hint_text(crate::rtl::fa("رمز بکاپ برای بازیابی")),
                    );
                    if ghost_btn(ui, "بازیابی از فایل…").clicked() {
                        if st.restore_pw_input.len() < 4 {
                            st.notify("ابتدا رمز فایل بکاپ را وارد کنید", true);
                        } else if let Some(src) = rfd::FileDialog::new().pick_file() {
                            api.send(ApiCmd::RestoreBackup {
                                password: st.restore_pw_input.clone(),
                                path: src,
                            });
                        }
                    }
                });
            });

            // ── Stealth Notification & Privacy Mode ─────────────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    "حالت مخفی و حریم خصوصی اعلان‌ها (Stealth Mode)",
                    Some("مخفی‌سازی پیش‌نمایش پیام‌ها در اعلان‌ها و قفل خودکار هنگام کوچک‌کردن پنجره"),
                );
                ui.checkbox(
                    &mut st.stealth_hide_previews,
                    crate::rtl::fa("مخفی‌کردن پیش‌نمایش نام و متن پیام در اعلان‌ها"),
                );
                ui.checkbox(
                    &mut st.stealth_lock_on_minimize,
                    crate::rtl::fa("قفل خودکار برنامه هنگام کوچک‌کردن پنجره"),
                );
            });
        });
}

pub fn settings(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    egui::ScrollArea::vertical()
        .id_salt("settings_page")
        .show(ui, |ui| {
            // ── 3-Theme Selector (v1.02) ─────────────────────────────────
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "تم ظاهری برنامه", "App Theme"),
                    Some(crate::i18n::tr(st.lang, "پالت رنگی رابط کاربری را انتخاب کنید", "Choose the interface color palette")),
                );
                ui.horizontal_wrapped(|ui| {
                    for (key, lbl_fa, lbl_en) in [
                        ("obsidian_purple", "بنفش آبسیدین", "Obsidian Purple"),
                        ("midnight_blue", "آبی نیمه‌شب", "Midnight Blue"),
                        ("oled_black", "مشکی خالص OLED", "OLED Black"),
                    ] {
                        let lbl = crate::i18n::tr(st.lang, lbl_fa, lbl_en);
                        let clicked = if st.theme_name == key {
                            primary_btn(ui, lbl).clicked()
                        } else {
                            ghost_btn(ui, lbl).clicked()
                        };
                        if clicked {
                            st.theme_name = key.to_string();
                            crate::theme::apply_theme_variant(ui.ctx(), key);
                            api.send(ApiCmd::Post {
                                endpoint: "/api/settings".into(),
                                body: json!({ "theme": key }),
                                refresh_chat: String::new(),
                                tag: "settings".into(),
                            });
                        }
                    }
                });
            });
            ui.add_space(12.0);
            // ── Media Compression, Privacy & Voice (v1.02) ───────────────
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "کیفیت ارسال تصاویر", "Image Compression"),
                    Some(crate::i18n::tr(st.lang, "همه تصاویر پیش از رمزنگاری بدون EXIF بازرمزنگاری می‌شوند", "All images have EXIF stripped before encryption")),
                );
                ui.horizontal_wrapped(|ui| {
                    for (key, lbl_fa, lbl_en) in [
                        ("original", "اصلی", "Original"),
                        ("balanced", "متعادل (1600px)", "Balanced (1600px)"),
                        ("lite", "کم‌حجم (960px)", "Lite (960px)"),
                    ] {
                        let lbl = crate::i18n::tr(st.lang, lbl_fa, lbl_en);
                        let clicked = if st.image_quality == key {
                            primary_btn(ui, lbl).clicked()
                        } else {
                            ghost_btn(ui, lbl).clicked()
                        };
                        if clicked {
                            st.image_quality = key.to_string();
                            api.send(ApiCmd::Post {
                                endpoint: "/api/settings".into(),
                                body: json!({ "image_quality": key }),
                                refresh_chat: String::new(),
                                tag: "settings".into(),
                            });
                        }
                    }
                });
                ui.add_space(10.0);
                if ui.checkbox(&mut st.anti_screenshot, crate::i18n::tr_fa(st.lang, "ضد اسکرین‌شات (Windows)", "Anti-Screenshot (Windows)")).on_hover_text(crate::i18n::tr_fa(st.lang, "در ویندوز با SetWindowDisplayAffinity پنجره را از ضبط صفحه پنهان می‌کند", "Uses Win32 SetWindowDisplayAffinity (WDA_EXCLUDEFROMCAPTURE) on Windows; no-op on Linux/macOS")).changed() {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "anti_screenshot": st.anti_screenshot }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                if ui.checkbox(&mut st.stealth_notifications, crate::i18n::tr_fa(st.lang, "اعلان‌های مخفی (بدون پیش‌نمایش و نام)", "Stealth Notifications (neutral text only)")).changed() {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "stealth_notifications": st.stealth_notifications }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
                if ui.checkbox(&mut st.voice_scrambler, crate::i18n::tr_fa(st.lang, "تغییر صدای اختیاری ویس (Voice Scrambler)", "Optional Voice Scrambler (DSP pitch shift)")).changed() {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "voice_scrambler": st.voice_scrambler }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
            });
            ui.add_space(12.0);
            // ── Language Switcher (زبان برنامه / Language) ────────────────
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "زبان برنامه (Language)", "Language"),
                    Some(crate::i18n::tr(
                        st.lang,
                        "زبان رابط کاربری را انتخاب کنید (ذخیره‌ی دائمی)",
                        "Choose the interface language (saved persistently)",
                    )),
                );
                if crate::i18n::lang_switcher(ui, &mut st.lang) {
                    api.send(ApiCmd::Post {
                        endpoint: "/api/settings".into(),
                        body: json!({ "lang": st.lang.as_str() }),
                        refresh_chat: String::new(),
                        tag: "settings".into(),
                    });
                }
            });
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "پس‌زمینه فضای گفتگو (Wallpaper)", "Chat Wallpaper"),
                    Some(crate::i18n::tr(st.lang, "تم ظاهری صفحه پیام‌ها را انتخاب کنید", "Choose the visual backdrop for conversations")),
                );
                ui.horizontal_wrapped(|ui| {
                    for (idx, lbl_fa, lbl_en) in [
                        (0_u8, "ذغالی مات (کلاسیک)", "Matte Charcoal (Classic)"),
                        (1, "شب عمیق", "Deep Night"),
                        (2, "الگوی مینیمال", "Minimal Pattern"),
                    ] {
                        let lbl = crate::i18n::tr(st.lang, lbl_fa, lbl_en);
                        let active = st.chat_wallpaper == idx;
                        let clicked = if active {
                            primary_btn(ui, lbl).clicked()
                        } else {
                            ghost_btn(ui, lbl).clicked()
                        };
                        if clicked {
                            st.chat_wallpaper = idx;
                        }
                    }
                });
                ui.add_space(8.0);
                if ui
                    .checkbox(
                        &mut st.compact_mode,
                        crate::i18n::tr_fa(st.lang, "حالت فشرده چیدمان (Compact Mode — مناسب صفحه‌نمایش‌های کوچک)", "Compact layout mode (for smaller screens)"),
                    )
                    .changed()
                {
                    crate::theme::apply_compact_mode(ui.ctx(), st.compact_mode);
                }
                ui.add_space(10.0);
                ui.label(
                    RichText::new(crate::i18n::tr_fa(st.lang, "اندازه فونت برنامه", "Interface Font Size"))
                        .size(12.2)
                        .color(TEXT_SOFT),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    for (scale, lbl_fa, lbl_en) in [
                        (0.90_f32, "کوچک", "Small"),
                        (1.00_f32, "عادی", "Normal"),
                        (1.15_f32, "بزرگ", "Large"),
                    ] {
                        let lbl = crate::i18n::tr(st.lang, lbl_fa, lbl_en);
                        let active = (st.font_scale - scale).abs() < 0.03;
                        let clicked = if active {
                            primary_btn(ui, lbl).clicked()
                        } else {
                            ghost_btn(ui, lbl).clicked()
                        };
                        if clicked {
                            st.font_scale = scale;
                            crate::theme::apply_font_scale(ui.ctx(), st.font_scale);
                        }
                    }
                    ui.add(
                        egui::Slider::new(&mut st.font_scale, 0.85..=1.25)
                            .show_value(false)
                            .trailing_fill(true),
                    );
                    ui.label(
                        RichText::new(format!("{:.0}%", st.font_scale * 100.0))
                            .monospace()
                            .size(11.5)
                            .color(MUTED),
                    );
                });
            });
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "تنظیمات زنده (بدون نیاز به راه‌اندازی مجدد)", "Live Settings (No Restart Required)"),
                    Some(crate::i18n::tr(st.lang, "تغییرات بلافاصله روی هسته محلی اعمال می‌شوند", "Changes take effect immediately on the local engine")),
                );
                let live_rows = [
                    ("upnp", "باز کردن خودکار پورت (UPnP)", "Automatic port forwarding (UPnP)"),
                    ("lsd", "کشف همسایه‌های شبکه محلی (LSD)", "Local Service Discovery (LSD)"),
                    ("unlisted", "حالت ناشناس (مخفی از فهرست عمومی)", "Unlisted mode (hide from public directory)"),
                    ("bridge", "عملکرد به‌عنوان بریج برای دیگران", "Act as a bridge for other peers"),
                    ("default_bridges", "استفاده از بریج‌های پیش‌فرض", "Use default bridges"),
                ];
                for (key, label_fa, label_en) in live_rows {
                    let mut val = st.settings[key].as_bool().unwrap_or(false);
                    if ui.checkbox(&mut val, crate::i18n::tr_fa(st.lang, label_fa, label_en)).changed() {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ key: val }),
                            refresh_chat: "".into(),
                            tag: "settings".into(),
                        });
                    }
                }
            });

            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "تنظیمات حریم خصوصی پیشرفته (اعمال در اجرای بعدی)", "Advanced Privacy Settings (Applies on Restart)"),
                    Some(crate::i18n::tr(st.lang, "تغییر این گزینه‌ها ذخیره می‌شود و در راه‌اندازی بعدی اعمال خواهد شد", "Changes are saved and take effect on next restart")),
                );
                let next_rows = [
                    ("use_tor", "مسیریابی از طریق شبکه Tor", "Route traffic through Tor"),
                    ("obfs", "مبهم‌سازی ترافیک (Obfuscation)", "Traffic obfuscation"),
                    ("cover_traffic", "ترافیک پوششی ثابت (Cover Traffic)", "Constant cover traffic"),
                    ("two_hop", "رله دوگام (Two-Hop Onion)", "Two-hop onion relay"),
                    ("tls", "استتار پروتکل به شکل TLS", "TLS protocol camouflage"),
                    ("mesh", "همگام‌سازی شبکه‌ای (Mesh)", "Mesh synchronization"),
                    ("ram_only", "حالت فقط رم (بدون ذخیره روی دیسک)", "RAM-only mode (no disk writes)"),
                    ("journalist", "پیش‌تنظیم روزنامه‌نگار (حداکثر امنیت)", "Journalist preset (maximum security)"),
                ];
                for (key, label_fa, label_en) in next_rows {
                    let mut val = st.settings[key].as_bool().unwrap_or(false);
                    if ui.checkbox(&mut val, crate::i18n::tr_fa(st.lang, label_fa, label_en)).changed() {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/settings".into(),
                            body: json!({ key: val }),
                            refresh_chat: "".into(),
                            tag: "settings".into(),
                        });
                    }
                }
            });

            // ── تنظیمات متفرقه — ترکر کاستوم (Custom Tracker) ────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "تنظیمات متفرقه — ترکر کاستوم", "Custom Tracker"),
                    Some(crate::i18n::tr(st.lang, "در صورت فعال‌سازی، ترکر کاستوم (اختصاصی) شما به‌عنوان ترکر اصلی و در اولویت اول شبکه استفاده می‌شود", "When enabled, your custom tracker is prioritized as the primary tracker")),
                );

                ui.horizontal_wrapped(|ui| {
                    let active = st.custom_tracker_enabled
                        && !st.custom_tracker_code.trim().is_empty();
                    pill_badge(
                        ui,
                        if active { crate::i18n::tr(st.lang, "فعال", "Active") } else { crate::i18n::tr(st.lang, "غیرفعال", "Inactive") },
                        if active { OK } else { MUTED },
                        if active { OK_BG } else { PANEL_GLASS },
                    );
                    if active {
                        let c = st.custom_tracker_code.trim();
                        let preview = if let Some((hp, k)) = c.split_once('#') {
                            let k_short: String = k.chars().take(8).collect();
                            format!("{hp}#{k_short}…")
                        } else {
                            c.chars().take(28).collect()
                        };
                        ui.label(
                            RichText::new(preview)
                                .monospace()
                                .size(11.0)
                                .color(TEAL),
                        );
                    }
                });

                ui.add_space(6.0);
                if ui
                    .checkbox(
                        &mut st.custom_tracker_enabled,
                        crate::i18n::tr_fa(st.lang, "فعال‌سازی ترکر کاستوم", "Enable Custom Tracker"),
                    )
                    .changed()
                {
                    st.custom_tracker_err.clear();
                    if !st.custom_tracker_enabled {
                        api.send(ApiCmd::Post {
                            endpoint: "/api/custom_tracker".into(),
                            body: json!({ "enabled": false, "code": st.custom_tracker_code.trim() }),
                            refresh_chat: String::new(),
                            tag: "settings".into(),
                        });
                        st.notify(crate::i18n::tr(st.lang, "ترکر کاستوم غیرفعال شد؛ ترکرهای عادی فعال هستند", "Custom tracker disabled; default trackers active"), false);
                    }
                }

                if st.custom_tracker_enabled {
                    ui.add_space(8.0);
                    dark_code_frame().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(
                            RichText::new(crate::i18n::tr_fa(st.lang, "کد ترکر کاستوم (host:port#key یا https://worker.workers.dev#key):", "Custom tracker code (host:port#key or https://worker.workers.dev#key):"))
                                .size(11.5)
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut st.custom_tracker_code)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("host:port#<64-hex>  |  https://your-worker.workers.dev#<64-hex>"),
                        );
                    });

                    if !st.custom_tracker_err.is_empty() {
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(if st.lang == crate::i18n::Lang::Fa { crate::rtl::fa(&st.custom_tracker_err) } else { st.custom_tracker_err.clone() })
                                .size(11.5)
                                .color(DANGER),
                        );
                    }

                    ui.add_space(8.0);
                    if primary_btn(ui, crate::i18n::tr(st.lang, "ثبت و فعال‌سازی", "Save & Enable")).clicked() {
                        let code = st.custom_tracker_code.trim().to_string();
                        let err = if code.is_empty() {
                            Some(crate::i18n::tr(st.lang, "کد ترکر کاستوم نمی‌تواند خالی باشد", "Custom tracker code cannot be empty"))
                        } else if !code.contains('#') {
                            Some(crate::i18n::tr(st.lang, "فرمت نامعتبر: علامت # بین آدرس و کلید عمومی الزامی است", "Invalid format: # separator between address and public key is required"))
                        } else if let Some((_hp, key)) = code.split_once('#') {
                            let addr_ok = crate::core::http_tracker::parse_tracker_addr(&code).is_some();
                            if !addr_ok {
                                Some(crate::i18n::tr(st.lang, "آدرس نامعتبر است (مثال: 1.2.3.4:9000#... یا https://worker.workers.dev#...)", "Invalid address (e.g. 1.2.3.4:9000#... or https://worker.workers.dev#...)"))
                            } else if key.len() != 64 || !key.chars().all(|ch| ch.is_ascii_hexdigit()) {
                                Some(crate::i18n::tr(st.lang, "کلید عمومی ترکر باید دقیقاً ۶۴ کاراکتر هگزادسیمال باشد", "Tracker public key must be exactly 64 hex characters"))
                            } else {
                                None
                            }
                        } else {
                            Some(crate::i18n::tr(st.lang, "فرمت کد ترکر نامعتبر است", "Invalid tracker code format"))
                        };

                        if let Some(msg) = err {
                            st.custom_tracker_err = msg.to_string();
                            st.notify(msg, true);
                        } else {
                            st.custom_tracker_err.clear();
                            api.send(ApiCmd::Post {
                                endpoint: "/api/custom_tracker".into(),
                                body: json!({ "enabled": true, "code": code }),
                                refresh_chat: String::new(),
                                tag: "settings".into(),
                            });
                            st.notify(crate::i18n::tr(st.lang, "ترکر کاستوم ثبت و بلافاصله فعال شد", "Custom tracker saved and enabled"), false);
                        }
                    }
                }
            });
       
            // ── درباره‌ی سازنده (About the Creator) ──────────────────────
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                section_title(
                    ui,
                    crate::i18n::tr(st.lang, "درباره‌ی سازنده", "About the Creator"),
                    Some(crate::i18n::tr(st.lang, "آشنایی با پروژه‌ی پیام‌رسان رمزگذاری‌شده و ناشناس S.H.A.D.E", "Private, end-to-end encrypted desktop messenger S.H.A.D.E")),
                );
                let about_body = match st.lang {
                    crate::i18n::Lang::Fa => crate::rtl::fa(&format!(
                        "پروژه‌ی S.H.A.D.E توسط {CREATOR_NAME} با تمرکز بر حریم خصوصی، ارتباط رمزگذاری‌شده و تجربه‌ی کاربری ساده توسعه داده شده است."
                    )),
                    crate::i18n::Lang::En => format!(
                        "S.H.A.D.E is developed by {CREATOR_NAME} with a focus on privacy, end-to-end encryption, and a clean desktop experience."
                    ),
                };
                ui.label(
                    RichText::new(about_body)
                        .size(12.0)
                        .color(TEXT_SOFT),
                );
                ui.add_space(10.0);
                ui.horizontal_wrapped(|ui| {
                    if primary_btn(ui, crate::i18n::tr(st.lang, "گیتهاب (GitHub)", "GitHub")).clicked() {
                        match open_url_in_browser(CREATOR_GITHUB_URL) {
                            Ok(()) => st.notify(crate::i18n::tr(st.lang, "در حال باز کردن لینک در مرورگر…", "Opening link in browser…"), false),
                            Err(e) => st.notify(&e, true),
                        }
                    }
                    if ghost_btn(ui, crate::i18n::tr(st.lang, "شبکه X (توییتر)", "X (Twitter)")).clicked() {
                        match open_url_in_browser(CREATOR_X_URL) {
                            Ok(()) => st.notify(crate::i18n::tr(st.lang, "در حال باز کردن لینک در مرورگر…", "Opening link in browser…"), false),
                            Err(e) => st.notify(&e, true),
                        }
                    }
                });
            });
        });
}

pub fn profile(ui: &mut egui::Ui, st: &mut AppState, api: &ApiBridge) {
    let my_id = st.me["id"].as_str().unwrap_or("—").to_string();
    let display_name = if st.profile_name.trim().is_empty() {
        "کاربر S.H.A.D.E".to_string()
    } else {
        st.profile_name.trim().to_string()
    };
    let display_bio = st.profile_bio.trim().to_string();

    let direct_cnt = st
        .chats
        .iter()
        .filter(|c| c["kind"].as_str() == Some("c"))
        .count();
    let group_cnt = st
        .chats
        .iter()
        .filter(|c| c["kind"].as_str() == Some("g"))
        .count();
    let chan_cnt = st
        .chats
        .iter()
        .filter(|c| c["kind"].as_str() == Some("ch"))
        .count();
    let relays = st.me["relays"].as_u64().unwrap_or(0);

    egui::ScrollArea::vertical()
        .id_salt("profile_page")
        .show(ui, |ui| {
            // ── 1. User Profile Hero Banner ──────────────────────────────────
            let (c1, c2) = avatar_pair(&my_id);
            hero_banner(ui, c1, c2, |ui| {
                ui.horizontal(|ui| {
                    if draw_photo_avatar_interactive(ui, &st.profile_avatar_uri, 88.0, false)
                        .on_hover_text(crate::rtl::fa("کلیک کنید تا عکس پروفایل انتخاب شود"))
                        .clicked()
                    {
                        match open_image_picker(PhotoTarget::UserProfile) {
                            Ok(Some(crop)) => st.pending_crop = Some(crop),
                            Ok(None) => {}
                            Err(e) => st.notify(e, true),
                        }
                    }
                    ui.add_space(12.0);
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(crate::rtl::fa(&display_name))
                                    .strong()
                                    .size(21.0)
                                    .color(TEXT),
                            );
                            if st.me["tracker_ok"].as_bool().unwrap_or(false) {
                                pill_badge(ui, "آنلاین", OK, OK_BG);
                            }
                            if st.me["ghost"].as_bool().unwrap_or(false) {
                                pill_badge(ui, "Ghost Mode", TEAL, TEAL_BG);
                            }
                            if st.me["hive"].as_bool().unwrap_or(false) {
                                pill_badge(ui, "Hive Relay", ACCENT, ACCENT_BG);
                            }
                            if st.me["use_tor"].as_bool().unwrap_or(false) {
                                pill_badge(ui, "Tor", CYAN, CYAN_BG);
                            }
                            if st.me["has_duress"].as_bool().unwrap_or(false) {
                                pill_badge(ui, "Duress آماده", GOLD, GOLD_BG);
                            }
                        });

                        if !display_bio.is_empty() {
                            ui.add_space(2.0);
                            ui.label(
                                RichText::new(crate::rtl::fa(&display_bio))
                                    .size(13.0)
                                    .color(TEXT_SOFT),
                            );
                        } else {
                            ui.label(
                                RichText::new(crate::rtl::fa(
                                    "بیوگرافی تنظیم نشده است — از فرم زیر پروفایل خود را کامل کنید",
                                ))
                                .size(12.0)
                                .color(MUTED),
                            );
                        }

                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("اشتراک‌گذاری فقط از طریق کارت معرفی انجام می‌شود"))
                                .size(11.5)
                                .color(MUTED),
                        );
                    });
                });
            });

            ui.add_space(12.0);

            // ── 2. Live Profile Telemetry Strip ──────────────────────────────
            ui.columns(4, |cols| {
                cols[0].vertical(|ui| {
                    stat_tile(ui, &format!("{relays}"), "رله‌های فعال", TEAL);
                });
                cols[1].vertical(|ui| {
                    stat_tile(ui, &format!("{direct_cnt}"), "مخاطبین", ACCENT);
                });
                cols[2].vertical(|ui| {
                    stat_tile(ui, &format!("{group_cnt}"), "گروه‌ها", CYAN);
                });
                cols[3].vertical(|ui| {
                    stat_tile(ui, &format!("{chan_cnt}"), "کانال‌ها", GOLD);
                });
            });

            ui.add_space(12.0);

            // ── 3. Profile Editor + Intro Card ───────────────────────────────
            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "هویت و استودیو پروفایل کاربر",
                            Some("نام، بیوگرافی و آواتار شما برای مخاطبین همگام‌سازی می‌شود"),
                        );
                        ui.label(
                            RichText::new(crate::rtl::fa("نام نمایشی (حداکثر ۴۰ کاراکتر)"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        dark_code_frame().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut st.profile_name)
                                    .frame(false)
                                    .desired_width(f32::INFINITY)
                                    .text_color(TEXT)
                                    .hint_text(RichText::new(crate::rtl::fa("نام شما…")).color(MUTED)),
                            );
                        });
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("بیوگرافی (حداکثر ۲۰۰ کاراکتر)"))
                                .size(12.0)
                                .color(MUTED),
                        );
                        ui.add_space(4.0);
                        dark_code_frame().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut st.profile_bio)
                                    .frame(false)
                                    .desired_rows(3)
                                    .desired_width(f32::INFINITY)
                                    .text_color(TEXT)
                                    .hint_text(RichText::new(crate::rtl::fa("درباره من…")).color(MUTED)),
                            );
                        });
                        ui.add_space(10.0);

                        let mut prof_err: Option<String> = None;
                        photo_picker_box(
                            ui,
                            &mut st.profile_avatar_uri,
                            false,
                            PhotoTarget::UserProfile,
                            &mut st.pending_crop,
                            &mut prof_err,
                        );
                        if let Some(e) = prof_err {
                            st.notify(e, true);
                        }

                        ui.add_space(12.0);
                        if primary_btn(ui, "ذخیره پروفایل").clicked() {
                            api.send(ApiCmd::Post {
                                endpoint: "/api/profile".into(),
                                body: json!({
                                    "name": st.profile_name.trim(),
                                    "bio": st.profile_bio.trim(),
                                    "avatar": st.profile_avatar_uri
                                }),
                                refresh_chat: "".into(),
                                tag: "profile".into(),
                            });
                        }
                    });
                });

                cols[1].vertical(|ui| {
                    card_frame().show(ui, |ui| {
                        section_title(
                            ui,
                            "کارت معرفی (Intro Card)",
                            Some("این کارت رمزنگاری‌شده را برای دوستانی بفرستید که می‌خواهید با شما گفتگو کنند"),
                        );
                        if st.card.is_empty() {
                            if let Some(c) = st.me["card"].as_str() {
                                st.card = c.to_string();
                            }
                        }
                        dark_code_frame().show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut st.card)
                                    .frame(false)
                                    .code_editor()
                                    .desired_rows(5)
                                    .desired_width(f32::INFINITY)
                                    .text_color(TEXT_SOFT),
                            );
                        });
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            if primary_btn(ui, "کپی کارت معرفی").clicked() {
                                ui.ctx().copy_text(st.card.clone());
                                st.notify("کارت معرفی کپی شد", false);
                            }
                            if ghost_btn(ui, if st.show_card_qr { "مخفی کردن QR" } else { "نمایش QR Code" }).clicked() {
                                st.show_card_qr = !st.show_card_qr;
                            }
                            if ghost_btn(ui, "ساخت کارت جدید (چرخش کلید)").clicked() {
                                api.send(ApiCmd::Post {
                                    endpoint: "/api/rotate".into(),
                                    body: json!({}),
                                    refresh_chat: "".into(),
                                    tag: "rotate".into(),
                                });
                            }
                        });
                        if st.show_card_qr && !st.card.trim().is_empty() {
                            ui.add_space(12.0);
                            ui.vertical_centered(|ui| {
                                draw_qr_code(ui, st.card.trim(), 184.0);
                            });
                        }

                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(crate::rtl::fa("هیچ شناسه خامی نمایش داده نمی‌شود تا هویت شما قابل ردیابی نباشد."))
                                .size(11.0)
                                .color(MUTED),
                        );
                    });
                });
            });
        });
}


/// Quick Switcher / Command Palette (Ctrl+K)
pub fn render_command_palette(ctx: &egui::Context, st: &mut AppState, api: &ApiBridge) {
    egui::Area::new(egui::Id::new("cmd_palette_backdrop"))
        .fixed_pos(Pos2::ZERO)
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            let screen = ctx.screen_rect();
            let resp = ui.allocate_rect(screen, egui::Sense::click());
            ui.painter().rect_filled(
                screen,
                Rounding::ZERO,
                Color32::from_rgba_unmultiplied(8, 10, 14, 175),
            );
            if resp.clicked() {
                st.show_cmd_palette = false;
            }
        });

    egui::Window::new(crate::rtl::fa("دسترسی سریع (Ctrl+K)"))
        .anchor(Align2::CENTER_TOP, Vec2::new(0.0, 90.0))
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .order(egui::Order::Foreground)
        .frame(modal_frame().inner_margin(egui::Margin::same(16.0)))
        .show(ctx, |ui| {
            ui.set_width(456.0);
            egui::Frame::none()
                .fill(BG_ELEVATED)
                .rounding(Rounding::same(10.0))
                .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(18.0), egui::Sense::hover());
                        draw_vector_icon(&ui.painter(), ic_r.center(), 14.0, NavIcon::Search, MUTED);
                        let te = egui::TextEdit::singleline(&mut st.cmd_query)
                            .frame(false)
                            .desired_width(ui.available_width() - 28.0)
                            .hint_text(crate::rtl::fa("جستجوی سریع گفتگو، مخاطب، کانال یا صفحه…"));
                        let r = ui.add(te);
                        r.request_focus();
                        if !st.cmd_query.is_empty()
                            && icon_mini_btn(ui, NavIcon::Close, TEXT, "پاک کردن").clicked()
                        {
                            st.cmd_query.clear();
                        }
                    });
                });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(crate::rtl::fa("Enter انتخاب  ·  Esc بستن"))
                        .size(10.5)
                        .color(MUTED_DIM),
                );
            });
            ui.add_space(6.0);

            let q = st.cmd_query.trim().to_lowercase();
            let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut first_triggered = false;
            let mut matched_any = false;

            egui::ScrollArea::vertical()
                .id_salt("cmd_palette_scroll")
                .max_height(300.0)
                .show(ui, |ui| {
                    let pages = [
                        (Page::Chats, "صفحه گفتگوها"),
                        (Page::Contacts, "صفحه مخاطبین"),
                        (Page::Groups, "صفحه گروه‌ها"),
                        (Page::Channels, "صفحه کانال‌ها"),
                        (Page::Network, "صفحه شبکه و ترکرها"),
                        (Page::Security, "صفحه امنیت و قفل خودکار"),
                        (Page::Settings, "صفحه تنظیمات"),
                        (Page::Profile, "صفحه پروفایل کاربری"),
                    ];
                    for (p, lbl) in pages {
                        if q.is_empty() || lbl.to_lowercase().contains(&q) {
                            matched_any = true;
                            let btn = ui.add(
                                egui::Button::new(
                                    RichText::new(crate::rtl::fa(lbl)).size(13.0).color(TEXT_SOFT),
                                )
                                .fill(PANEL_HOVER)
                                .rounding(Rounding::same(8.0))
                                .min_size(Vec2::new(ui.available_width(), 32.0)),
                            );
                            if btn.clicked() || (enter && !first_triggered && !q.is_empty()) {
                                first_triggered = true;
                                st.switch_page(p);
                                st.show_cmd_palette = false;
                                st.cmd_query.clear();
                            }
                        }
                    }

                    let chats = st.chats.clone();
                    for ch in chats {
                        let id = ch["id"].as_str().unwrap_or("").to_string();
                        let name = ch["name"].as_str().unwrap_or(&id).to_string();
                        if q.is_empty() || name.to_lowercase().contains(&q) || id.to_lowercase().contains(&q) {
                            matched_any = true;
                            let btn = ui.add(
                                egui::Button::new(
                                    RichText::new(crate::rtl::fa(&format!("گفتگو: {name}")))
                                        .size(13.0)
                                        .color(TEXT),
                                )
                                .fill(PANEL_GLASS)
                                .rounding(Rounding::same(8.0))
                                .min_size(Vec2::new(ui.available_width(), 34.0)),
                            );
                            if btn.clicked() || (enter && !first_triggered) {
                                first_triggered = true;
                                st.selected = id.clone();
                                st.switch_page(Page::Chats);
                                api.send(ApiCmd::RefreshMessages { chat: id });
                                st.show_cmd_palette = false;
                                st.cmd_query.clear();
                            }
                        }
                    }
                    if !matched_any {
                        ui.add_space(16.0);
                        empty_state(
                            ui,
                            NavIcon::Search,
                            "موردی یافت نشد",
                            Some("عبارت دیگری را جستجو کنید"),
                        );
                        ui.add_space(12.0);
                    }
                });
        });
}
