#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![recursion_limit = "512"]
//! S.H.A.D.E Native Desktop (v33) — Polished Pure-Rust Client
//! Zero Python dependency — core + UI in one native binary

#[cfg(target_os = "windows")]
fn apply_anti_screenshot(enabled: bool) {
    #[link(name = "user32")]
    extern "system" {
        fn GetActiveWindow() -> *mut std::ffi::c_void;
        fn SetWindowDisplayAffinity(hwnd: *mut std::ffi::c_void, dw_affinity: u32) -> i32;
    }
    const WDA_NONE: u32 = 0x0;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;
    unsafe {
        let hwnd = GetActiveWindow();
        if !hwnd.is_null() {
            let _ = SetWindowDisplayAffinity(
                hwnd,
                if enabled { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE },
            );
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn apply_anti_screenshot(_enabled: bool) {}


mod anim;
mod api;
mod core;
mod avatar;
mod i18n;
mod i18n_dict;
mod rtl;
mod state;
mod theme;
mod ui;
mod voice;
mod voice_player;

use anim::{draw_pulse_dot, ease_out_cubic};
use api::{ApiBridge, ApiCmd, ApiEvent};
use eframe::egui::{self, Align, Layout, RichText, Rounding, Stroke, Vec2};
use state::{AppState, Page};
use std::time::{Duration, Instant};
use theme::{
    draw_vector_icon, icon_mini_btn, modal_frame, NavIcon, ACCENT, BG, BG_ELEVATED, DANGER,
    DANGER_BG, LINE_SOFT, MUTED, OK, OK_BG, PANEL, TEAL, TEXT, TEXT_SOFT,
};

const REFRESH_SECS: u64 = 5;
const REPAINT_ACTIVE_MS: u64 = 1200;
const REPAINT_IDLE_MS: u64 = 2500;

struct App {
    api: ApiBridge,
    st: AppState,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_theme(egui::Theme::Dark);
        theme::apply_theme(&cc.egui_ctx);

        let st = AppState::new();
        let api = ApiBridge::spawn(cc.egui_ctx.clone());
        api.send(ApiCmd::CheckStatus);

        Self { api, st }
    }

    fn process_events(&mut self, ctx: &egui::Context) {
        for ev in self.api.poll_events() {
            match ev {
                ApiEvent::Status {
                    backend_ready,
                    unlocked,
                    is_new,
                    need_tracker,
                } => {
                    self.st.backend_ready = backend_ready;
                    self.st.is_new = is_new;
                    self.st.need_tracker = need_tracker;
                    if unlocked && !self.st.unlocked {
                        self.st.unlocked = true;
                        self.api.send(ApiCmd::RefreshAll {
                            selected_chat: self.st.selected.clone(),
                        });
                    }
                }
                ApiEvent::Unlocked(res) => {
                    self.st.unlocking = false;
                    match res {
                        Ok(()) => {
                            self.st.unlocked = true;
                            self.st.failed_unlock_attempts = 0;
                            self.st.unlock_cooldown_until = None;
                            self.st.last_activity = Instant::now();
                            self.st.push_diag("OK", "ورود موفق و شروع همگام‌سازی هسته");
                            self.st.toast = None;
                            self.st.switch_page(Page::Chats);
                            self.api.send(ApiCmd::RefreshAll {
                                selected_chat: self.st.selected.clone(),
                            });
                        }
                        Err(e) => {
                            self.st.failed_unlock_attempts = self.st.failed_unlock_attempts.saturating_add(1);
                            if self.st.failed_unlock_attempts >= 3 {
                                let secs = match self.st.failed_unlock_attempts {
                                    3 => 15_u64,
                                    4 => 30,
                                    5 => 60,
                                    _ => 120,
                                };
                                self.st.unlock_cooldown_until = Some(Instant::now() + Duration::from_secs(secs));
                            }
                            self.st.push_diag("ERR", format!("خطای ورود: {e}"));
                            self.st.notify(e, true);
                        }
                    }
                }
                ApiEvent::Refreshed {
                    chats,
                    messages,
                    trackers,
                    me,
                    settings,
                    settings_info,
                } => {
                    if let Some(c) = chats {
                        self.st.chats = c;
                    }
                    if let Some((cid, msgs)) = messages {
                        if cid == self.st.selected {
                            self.st.messages = msgs;
                        }
                    }
                    if let Some(t) = trackers {
                        let secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let now_hms = format!("{:02}:{:02}:{:02}", (secs % 86400) / 3600, (secs % 3600) / 60, secs % 60);
                        for item in &t {
                            let ok = item["ok"].as_bool().unwrap_or(false);
                            let addr = item["url"].as_str().or_else(|| item["addr"].as_str()).unwrap_or("tracker");
                            if ok {
                                self.st.last_tracker_sync.insert(addr.to_string(), now_hms.clone());
                            }
                        }
                        self.st.trackers = t;
                    }
                    self.st.last_sync_ok = Some(Instant::now());
                    if let Some(m) = me {
                        if self.st.profile_name.is_empty() {
                            self.st.profile_name = m["profile"]["n"].as_str().unwrap_or("").into();
                        }
                        if self.st.profile_bio.is_empty() {
                            self.st.profile_bio = m["profile"]["b"].as_str().unwrap_or("").into();
                        }
                        if !self.st.profile_avatar_synced {
                            self.st.profile_avatar_uri =
                                m["profile"]["a"].as_str().unwrap_or("").into();
                            self.st.profile_avatar_synced = true;
                        }
                        if let Some(err) = m["error"].as_str() {
                            if !err.is_empty() && err != self.st.me["error"].as_str().unwrap_or("") {
                                self.st.push_diag("ERR", format!("هسته شبکه: {err}"));
                            }
                        }
                        self.st.me = m;
                    }
                    if let Some(s) = settings {
                        if !self.st.custom_tracker_loaded {
                            self.st.custom_tracker_enabled =
                                s["custom_tracker_enabled"].as_bool().unwrap_or(false);
                            self.st.custom_tracker_code =
                                s["custom_tracker_code"].as_str().unwrap_or("").to_string();
                            self.st.allow_single_hop =
                                s["allow_single_hop"].as_bool().unwrap_or(true);
                            self.st.send_jitter =
                                s["send_jitter"].as_bool().unwrap_or(false);
                            self.st.routing_mode = match s["routing_mode"].as_str() {
                                Some("relays_only") => "relays_only".to_string(),
                                _ => "tracker_first".to_string(),
                            };
                            if let Some(map) = s["chat_routing_modes"].as_object() {
                                self.st.chat_routing_modes.clear();
                                for (k, v) in map {
                                    if let Some(mv) = v.as_str() {
                                        if matches!(mv, "tracker_first" | "relays_only") {
                                            self.st.chat_routing_modes.insert(k.clone(), mv.to_string());
                                        }
                                    }
                                }
                            }
                            self.st.direct_tracker_fallback =
                                s["direct_tracker_fallback"].as_bool().unwrap_or(true);
                            self.st.random_relay_order =
                                s["random_relay_order"].as_bool().unwrap_or(true);
                            self.st.multi_hop_target =
                                (s["multi_hop_target"].as_u64().unwrap_or(2).clamp(1, 3)) as u8;
                            if crate::i18n::has_lang_pref() {
                                // `lang.txt` is authoritative (set immediately by the UI switcher
                                // on Login or Settings) so default `"fa"` in settings.json never
                                // overwrites the user's chosen English language on Unlock/poll.
                                if s["lang"].as_str() != Some(self.st.lang.as_str()) {
                                    self.api.send(ApiCmd::Post {
                                        endpoint: "/api/settings".into(),
                                        body: serde_json::json!({ "lang": self.st.lang.as_str() }),
                                        refresh_chat: String::new(),
                                        tag: "settings_silent".into(),
                                    });
                                }
                            } else if let Some(ls) = s["lang"].as_str() {
                                let l = crate::i18n::Lang::from_str_lossy(ls);
                                self.st.lang = l;
                                crate::i18n::save_lang_pref(l);
                            }
                            if let Some(th) = s["theme"].as_str() {
                                if matches!(th, "obsidian_purple" | "midnight_blue" | "oled_black") {
                                    self.st.theme_name = th.to_string();
                                }
                            }
                            self.st.anti_screenshot = s["anti_screenshot"].as_bool().unwrap_or(false);
                            self.st.stealth_notifications = s["stealth_notifications"].as_bool().unwrap_or(false);
                            self.st.voice_scrambler = s["voice_scrambler"].as_bool().unwrap_or(false);
                            if let Some(iq) = s["image_quality"].as_str() {
                                if matches!(iq, "original" | "balanced" | "lite") {
                                    self.st.image_quality = iq.to_string();
                                }
                            }
                            self.st.lan_only_mode = s["lan_only_mode"].as_bool().unwrap_or(false);
                            self.st.custom_tracker_loaded = true;
                        }
                        self.st.settings = s;
                    }
                    if let Some(si) = settings_info {
                        if let Some(arr) = si["last_route_hops"].as_array() {
                            self.st.last_route_hops = arr
                                .iter()
                                .filter_map(|it| {
                                    let a = it.as_array()?;
                                    Some((a.first()?.as_str()?.to_string(), a.get(1)?.as_bool().unwrap_or(false)))
                                })
                                .collect();
                        }
                        self.st.settings_info = si;
                    }
                }
                ApiEvent::Messages(cid, msgs) => {
                    if cid == self.st.selected {
                        self.st.messages = msgs;
                    }
                }
                ApiEvent::ActionResult { tag, result } => match result {
                    Ok(v) => {
                        if tag == "channel_new" {
                            let code = v["code"].as_str().unwrap_or("").to_string();
                            self.st.channel_code = code.clone();
                            self.st.channel_name.clear();
                            self.st.channel_id.clear();
                            self.st.channel_desc.clear();
                            self.st.ch_new_avatar_uri.clear();
                            self.st.notify(format!("کانال ساخته شد · کد عضویت: {code}"), false);
                        } else if tag == "channel_update" {
                            self.st.notify("پروفایل کانال با موفقیت به‌روزرسانی شد", false);
                        } else if tag == "channel_rotate" {
                            self.st.notify("کلید کانال با امضای دیجیتال چرخش یافت", false);
                        } else if tag == "channel_code" {
                            let code = v["code"].as_str().unwrap_or("").to_string();
                            self.st.ch_edit_code_cache = code.clone();
                            ctx.copy_text(code.clone());
                            self.st.notify(format!("کد کانال کپی شد: {code}"), false);
                        } else if tag == "channel_find" {
                            self.st.channel_found = Some(v);
                        } else if tag == "profile" {
                            self.st.notify("پروفایل کاربری ذخیره و همگام‌سازی شد", false);
                        } else if tag == "create_group" {
                            if let Some(id) = v["id"].as_str() {
                                self.st.selected = id.to_string();
                                self.st.switch_page(Page::Chats);
                            }
                            self.st.notify("گروه با موفقیت ساخته شد", false);
                        } else if tag == "rotate" {
                            if let Some(c) = v["card"].as_str() {
                                self.st.card = c.to_string();
                            }
                            self.st.notify("کارت معرفی جدید ساخته شد", false);
                        } else if tag == "panic" {
                            std::process::exit(0);
                        } else if tag == "settings_silent" {
                            // Background preference sync; no toast needed.
                        } else if tag == "settings" {
                            if let Some(arr) = v["needs_restart"].as_array() {
                                if !arr.is_empty() {
                                    self.st.notify(
                                        crate::i18n::tr(
                                            self.st.lang,
                                            "ذخیره شد — برای اعمال کامل برنامه را مجدداً اجرا کنید",
                                            "Saved — restart the app to apply fully",
                                        ),
                                        false,
                                    );
                                    continue;
                                }
                            }
                            self.st.notify(
                                crate::i18n::tr(self.st.lang, "تنظیمات ذخیره شد", "Settings saved"),
                                false,
                            );
                        } else if tag != "send" && tag != "react" {
                            self.st.notify(
                                crate::i18n::tr(self.st.lang, "انجام شد", "Done"),
                                false,
                            );
                        }
                    }
                    Err(e) => {
                        if tag == "send" {
                            if let Some(m) = self
                                .st
                                .messages
                                .iter_mut()
                                .rev()
                                .find(|m| m["opt_pending"].as_bool().unwrap_or(false))
                            {
                                m["delivery"] = serde_json::json!("failed");
                                m["opt_pending"] = serde_json::json!(false);
                            }
                        }
                        self.st.push_diag("ERR", format!("[{tag}] {e}"));
                        self.st.notify(e, true);
                    }
                },
                ApiEvent::SafetyNumber(res) => match res {
                    Ok(num) => self.st.safety_number = Some(num),
                    Err(e) => self.st.notify(e, true),
                },
                ApiEvent::SearchResults(res) => match res {
                    Ok(hits) => self.st.search_hits = hits,
                    Err(e) => self.st.notify(e, true),
                },
                ApiEvent::MediaKey(k) => {
                    self.st.media_key = Some(k);
                }
                ApiEvent::FileDownloaded(res) => match res {
                    Ok(name) => {
                        self.st.push_diag("OK", format!("فایل دریافت و ذخیره شد: {name}"));
                        self.st.notify(format!("فایل ذخیره شد: {name}"), false);
                    }
                    Err(e) => {
                        self.st.push_diag("ERR", format!("خطای دریافت فایل: {e}"));
                        self.st.notify(format!("خطای دریافت فایل: {e}"), true);
                    }
                },
                ApiEvent::DecoyUnlocked => {
                    self.st.unlocked = true;
                    self.st.unlocking = false;
                    self.st.decoy_mode = true;
                    self.st.pw.clear();
                    self.st.chats.clear();
                    self.st.messages.clear();
                    self.st.selected.clear();
                    self.st.notify("ورود انجام شد", false);
                }
                ApiEvent::VaultStats { count, bytes } => {
                    self.st.vault_count = count;
                    self.st.vault_bytes = bytes;
                }
                ApiEvent::RelayHub(rows) => {
                    self.st.relay_health_rows = rows;
                }
                ApiEvent::BackupResult { is_restore, result } => match result {
                    Ok(msg) => {
                        self.st.notify(msg, false);
                        if is_restore {
                            self.st.restore_pw_input.clear();
                            self.st.is_new = false;
                        } else {
                            self.st.backup_pw_input.clear();
                        }
                    }
                    Err(e) => self.st.notify(e, true),
                },
                ApiEvent::V47Notice { msg, is_err } => {
                    self.st.notify(msg, is_err);
                }
            }
        }
    }
}

impl App {
    fn close_media_lightbox(&mut self) {
        if let Some((_, _, Some(mid))) = self.st.lightbox_media.take() {
            if !mid.is_empty() {
                self.st.view_once_viewed.insert(mid.clone());
                self.st.messages.retain(|m| m["id"].as_str() != Some(&mid));
                self.api.send(ApiCmd::Post {
                    endpoint: "/api/del".into(),
                    body: serde_json::json!({ "chat": self.st.selected, "mid": mid }),
                    refresh_chat: self.st.selected.clone(),
                    tag: "del".into(),
                });
                self.st.notify("تصویر یک‌بار نمایش مشاهده و حذف شد", false);
            }
        } else {
            self.st.lightbox_media = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        crate::i18n::set_active_lang(self.st.lang);
        self.process_events(ctx);
        theme::apply_compact_mode(ctx, self.st.compact_mode);
        theme::apply_font_scale(ctx, self.st.font_scale);

        let dt = ctx.input(|i| i.stable_dt).min(0.05);
        let mut animating = false;
        animating |= self.st.page_anim.step(dt);
        animating |= self.st.sidebar_anim.step(dt);
        animating |= self.st.inspector_anim.step(dt);
        animating |= self.st.search_anim.step(dt);
        animating |= self.st.toast_anim.step(dt);

        // Auto-dismiss toast after 4s
        if let Some(t) = &self.st.toast {
            if t.created.elapsed() > Duration::from_secs(4) {
                self.st.toast_anim.set(0.0);
                if self.st.toast_anim.val < 0.05 {
                    self.st.toast = None;
                }
            }
        }

        // Background status check before unlock
        if !self.st.unlocked {
            if self.st.last_status_check.elapsed() > Duration::from_millis(850) {
                self.api.send(ApiCmd::CheckStatus);
                self.st.last_status_check = Instant::now();
            }
            ui::login::render(ctx, &mut self.st, &self.api);

            let cooldown_active = self
                .st
                .unlock_cooldown_until
                .map(|t| t > Instant::now())
                .unwrap_or(false);
            let ms = if self.st.unlocking || animating {
                16
            } else if cooldown_active {
                200
            } else {
                33
            };
            ctx.request_repaint_after(Duration::from_millis(ms));
            return;
        }

        // Track real user activity (clicks, pointer movement, scrolling, keyboard/text events)
        let had_activity = ctx.input(|i| {
            i.pointer.any_click()
                || i.pointer.delta().length_sq() > 1.0
                || i.smooth_scroll_delta.length_sq() > 0.5
                || !i.keys_down.is_empty()
                || !i.events.is_empty()
        });
        if had_activity {
            self.st.last_activity = Instant::now();
        }
        if self.st.auto_lock_mins > 0
            && self.st.last_activity.elapsed() >= Duration::from_secs(self.st.auto_lock_mins * 60)
        {
            self.st.lock_session();
            self.st.custom_tracker_loaded = false;
            self.api.send(ApiCmd::Lock);
            self.st.notify("برنامه به دلیل عدم فعالیت قفل شد", false);
            ctx.request_repaint_after(Duration::from_millis(33));
            return;
        }

        // Keyboard shortcuts: Ctrl+L (Lock), Ctrl+F (In-chat search), Ctrl+K (Palette), Esc (Priority close)
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::L)) {
            self.st.lock_session();
            self.st.custom_tracker_loaded = false;
            self.api.send(ApiCmd::Lock);
            self.st.notify("برنامه قفل شد", false);
            ctx.request_repaint_after(Duration::from_millis(33));
            return;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::F))
            && self.st.page == Page::Chats
            && !self.st.selected.is_empty()
        {
            self.st.show_search = true;
            self.st.search_anim.set(1.0);
            self.st.focus_search = true;
        }
        if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(egui::Key::K)) {
            self.st.show_cmd_palette = !self.st.show_cmd_palette;
            self.st.cmd_query.clear();
        }
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.st.pending_crop.is_some() {
                self.st.pending_crop = None;
            } else if self.st.channel_profile_id.is_some() {
                self.st.channel_profile_id = None;
            } else if self.st.lightbox_avatar.is_some() {
                self.st.lightbox_avatar = None;
            } else if self.st.lightbox_media.is_some() {
                self.close_media_lightbox();
            } else if self.st.show_forward_modal {
                self.st.show_forward_modal = false;
            } else if self.st.show_gallery {
                self.st.show_gallery = false;
            } else if self.st.show_cmd_palette {
                self.st.show_cmd_palette = false;
            } else if self.st.multi_select {
                self.st.multi_select = false;
                self.st.selected_mids.clear();
            } else if self.st.show_search {
                self.st.show_search = false;
                self.st.search_anim.set(0.0);
            } else if let Some(rec) = self.st.voice_rec.take() {
                rec.cancel();
                self.st.notify("ضبط پیام صوتی لغو شد", false);
            } else if self.st.reply_to.is_some() || self.st.editing_mid.is_some() {
                self.st.reply_to = None;
                self.st.editing_mid = None;
            }
        }

        // Periodic background refresh (non-blocking)
        if self.st.last_refresh.elapsed() > Duration::from_secs(REFRESH_SECS) {
            self.api.send(ApiCmd::RefreshAll {
                selected_chat: self.st.selected.clone(),
            });
            self.st.last_refresh = Instant::now();
        }

        ui::sidebar::render(ctx, &mut self.st);

        let time_sec = ctx.input(|i| i.time);

        // Top Bar (hidden on Chats page for full-height split layout)
        if self.st.page != Page::Chats {
            egui::TopBottomPanel::top("shade_topbar")
                .exact_height(56.0)
                .frame(
                    egui::Frame::none()
                        .fill(PANEL)
                        .stroke(Stroke::new(1.0_f32, LINE_SOFT))
                        .inner_margin(egui::Margin::symmetric(22.0, 10.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_centered(|ui| {
                        let (page_icon, title) = match self.st.page {
                            Page::Chats => (NavIcon::Chats, crate::i18n::tr(self.st.lang, "گفتگوها", "Chats")),
                            Page::Contacts => (NavIcon::Contacts, crate::i18n::tr(self.st.lang, "مخاطبین", "Contacts")),
                            Page::Groups => (NavIcon::Groups, crate::i18n::tr(self.st.lang, "گروه‌ها", "Groups")),
                            Page::Channels => (NavIcon::Channels, crate::i18n::tr(self.st.lang, "کانال‌ها و پروفایل کانال", "Channels & Channel Profile")),
                            Page::Network => (NavIcon::Network, crate::i18n::tr(self.st.lang, "شبکه و ترکرها", "Network & Trackers")),
                            Page::Security => (NavIcon::Security, crate::i18n::tr(self.st.lang, "امنیت و حریم خصوصی", "Security & Privacy")),
                            Page::Settings => (NavIcon::Settings, crate::i18n::tr(self.st.lang, "تنظیمات", "Settings")),
                            Page::Profile => (NavIcon::Contacts, crate::i18n::tr(self.st.lang, "پروفایل کاربری و کارت معرفی", "Profile & Intro Card")),
                        };
                        let (ic_rect, _) =
                            ui.allocate_exact_size(Vec2::splat(22.0), egui::Sense::hover());
                        draw_vector_icon(&ui.painter(), ic_rect.center(), 17.5, page_icon, ACCENT);
                        ui.add_space(4.0);
                        ui.label(RichText::new(rtl::fa(title)).strong().size(15.5).color(TEXT));

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let online = self.st.me["tracker_ok"].as_bool().unwrap_or(false);
                            let relays = self.st.me["relays"].as_u64().unwrap_or(0);
                            let status_txt = if online {
                                match self.st.lang {
                                    crate::i18n::Lang::Fa => format!("آنلاین · {relays} رله"),
                                    crate::i18n::Lang::En => format!("Online · {relays} relays"),
                                }
                            } else {
                                crate::i18n::tr(self.st.lang, "در حال همگام‌سازی…", "Syncing…").into()
                            };
                            egui::Frame::none()
                                .fill(if online { OK_BG } else { BG_ELEVATED })
                                .rounding(Rounding::same(99.0))
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    if online {
                                        OK.linear_multiply(0.28)
                                    } else {
                                        LINE_SOFT
                                    },
                                ))
                                .inner_margin(egui::Margin::symmetric(10.0, 4.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        draw_pulse_dot(
                                            ui,
                                            if online { OK } else { MUTED },
                                            online,
                                            time_sec,
                                        );
                                        ui.label(
                                            RichText::new(rtl::fa(&status_txt))
                                                .size(11.5)
                                                .strong()
                                                .color(if online { OK } else { TEXT_SOFT }),
                                        );
                                    });
                                });
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(crate::i18n::tr_fa(self.st.lang, "Ctrl+K دسترسی سریع", "Ctrl+K Quick Actions"))
                                    .size(11.0)
                                    .color(MUTED),
                            );
                        });
                    });
                });
        }

        // Main Central Panel (edge-to-edge on Chats, comfortably padded on management pages)
        let central_margin = if self.st.page == Page::Chats { 0.0 } else { 20.0 };
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG).inner_margin(central_margin))
            .show(ctx, |ui| {
                let _ease = ease_out_cubic(self.st.page_anim.val);
                match self.st.page {
                    Page::Chats => ui::chats::render(ctx, ui, &mut self.st, &self.api),
                    Page::Contacts => ui::pages::contacts(ui, &mut self.st, &self.api),
                    Page::Groups => ui::pages::groups(ui, &mut self.st, &self.api),
                    Page::Channels => ui::pages::channels(ui, &mut self.st, &self.api),
                    Page::Network => ui::pages::network(ui, &mut self.st, &self.api),
                    Page::Security => ui::pages::security(ui, &mut self.st, &self.api),
                    Page::Settings => ui::pages::settings(ui, &mut self.st, &self.api),
                    Page::Profile => ui::pages::profile(ui, &mut self.st, &self.api),
                }
            });

        // Drag & drop image file onto window to open photo cropper
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if let Some(file) = dropped.first() {
            if let Some(path) = &file.path {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp" | "bmp") {
                    let target = if self.st.channel_profile_id.is_some() {
                        avatar::PhotoTarget::EditChannel
                    } else if self.st.page == Page::Channels {
                        avatar::PhotoTarget::NewChannel
                    } else {
                        avatar::PhotoTarget::UserProfile
                    };
                    match avatar::load_pending_crop_from_path(path, target) {
                        Ok(crop) => self.st.pending_crop = Some(crop),
                        Err(e) => self.st.notify(e, true),
                    }
                }
            }
        }

        // Channel Profile Modal
        if self.st.channel_profile_id.is_some() {
            ui::pages::render_channel_profile_modal(ctx, &mut self.st, &self.api);
        }

        // Interactive Photo Cropper Modal
        if self.st.pending_crop.is_some() {
            ui::pages::render_photo_crop_modal(ctx, &mut self.st, &self.api);
        }

        // Command Palette (Ctrl+K)
        if self.st.show_cmd_palette {
            ui::pages::render_command_palette(ctx, &mut self.st, &self.api);
        }

        // Media Attachment Lightbox Modal
        if let Some((m_name, m_tex, _)) = self.st.lightbox_media.clone() {
            let mut close_lb = false;
            egui::Area::new(egui::Id::new("shade_media_lb_bg"))
                .fixed_pos(egui::Pos2::ZERO)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    let screen = ctx.screen_rect();
                    let resp = ui.allocate_rect(screen, egui::Sense::click());
                    ui.painter().rect_filled(
                        screen,
                        Rounding::ZERO,
                        egui::Color32::from_rgba_unmultiplied(4, 6, 12, 224),
                    );
                    if resp.clicked() {
                        close_lb = true;
                    }
                });
            let win_resp = egui::Window::new(rtl::fa(&m_name))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .frame(modal_frame().inner_margin(egui::Margin::same(18.0)))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        let [tw, th] = m_tex.size();
                        let max_w = 560.0_f32;
                        let w = (tw as f32).min(max_w);
                        let h = (w * (th as f32 / (tw.max(1) as f32))).clamp(80.0, 480.0);
                        let (r, _) = ui.allocate_exact_size(Vec2::new(w, h), egui::Sense::hover());
                        ui.painter().image(
                            m_tex.id(),
                            r,
                            egui::Rect::from_min_max(egui::Pos2::ZERO, egui::Pos2::new(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                        ui.add_space(12.0);
                        if theme::ghost_btn(ui, "بستن").clicked() {
                            close_lb = true;
                        }
                    });
                });
            if let Some(wr) = win_resp {
                ctx.move_to_top(wr.response.layer_id);
            }
            if close_lb {
                self.close_media_lightbox();
            }
        }

        // Photo Lightbox Modal
        if let Some((lb_name, lb_uri)) = self.st.lightbox_avatar.clone() {
            egui::Area::new(egui::Id::new("shade_lightbox_backdrop"))
                .fixed_pos(egui::Pos2::ZERO)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    let screen = ctx.screen_rect();
                    let resp = ui.allocate_rect(screen, egui::Sense::click());
                    ui.painter().rect_filled(
                        screen,
                        Rounding::ZERO,
                        egui::Color32::from_rgba_unmultiplied(4, 6, 12, 220),
                    );
                    if resp.clicked() {
                        self.st.lightbox_avatar = None;
                    }
                });
            egui::Window::new(rtl::fa(&lb_name))
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .collapsible(false)
                .resizable(false)
                .order(egui::Order::Foreground)
                .frame(modal_frame().rounding(Rounding::same(22.0)))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        theme::draw_avatar(ui, &lb_name, &lb_name, &lb_uri, 220.0, false);
                        ui.add_space(14.0);
                        ui.label(RichText::new(rtl::fa(&lb_name)).strong().size(16.0).color(TEXT));
                        ui.add_space(10.0);
                        if theme::ghost_btn(ui, "بستن").clicked() {
                            self.st.lightbox_avatar = None;
                        }
                    });
                });
        }

        // Floating animated Toast overlay
        if let Some(t) = self.st.toast.clone() {
            let y_off = -26.0 + 40.0 * ease_out_cubic(self.st.toast_anim.val);
            let toast_max_w = (ctx.screen_rect().width() * 0.62).clamp(240.0, 520.0);
            let toast_text = if t.msg.chars().count() > 64 {
                let head: String = t.msg.chars().take(63).collect();
                format!("{head}…")
            } else {
                t.msg.clone()
            };
            egui::Area::new(egui::Id::new("shade_toast"))
                .anchor(egui::Align2::CENTER_TOP, Vec2::new(0.0, y_off))
                .order(egui::Order::Tooltip)
                .show(ctx, |ui| {
                    let (bg, fg, ic) = if t.is_err {
                        (DANGER_BG, DANGER, NavIcon::Warning)
                    } else {
                        (OK_BG, TEAL, NavIcon::Check)
                    };
                    egui::Frame::none()
                        .fill(bg)
                        .rounding(Rounding::same(12.0))
                        .stroke(Stroke::new(1.0_f32, fg.linear_multiply(0.55)))
                        .inner_margin(egui::Margin::symmetric(14.0, 9.0))
                        .shadow(egui::epaint::Shadow {
                            offset: Vec2::new(0.0, 6.0),
                            blur: 20.0,
                            spread: 0.0,
                            color: egui::Color32::from_rgba_unmultiplied(0, 0, 0, 110),
                        })
                        .show(ui, |ui| {
                            ui.set_max_width(toast_max_w);
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                let (ic_r, _) =
                                    ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                                draw_vector_icon(&ui.painter(), ic_r.center(), 14.0, ic, fg);
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(rtl::fa(&toast_text))
                                            .strong()
                                            .size(12.6)
                                            .color(fg),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(rtl::fa(&t.msg));
                                ui.add_space(6.0);
                                if icon_mini_btn(ui, NavIcon::Close, fg, "بستن").clicked() {
                                    self.st.toast = None;
                                }
                            });
                        });
                });
        }

        // Smart adaptive repaint: 60fps ONLY when animating or typing dots visible
        let has_typing = self.st.page == Page::Chats
            && self
                .st
                .chats
                .iter()
                .any(|c| c["typing"].as_bool().unwrap_or(false));

        let is_recording = self.st.voice_rec.is_some();
        if animating || has_typing {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else if is_recording {
            ctx.request_repaint_after(Duration::from_millis(60));
        } else {
            let idle = self.st.last_activity.elapsed() > Duration::from_secs(15);
            let mut ms = if idle {
                REPAINT_IDLE_MS
            } else {
                REPAINT_ACTIVE_MS
            };
            if self.st.auto_lock_mins > 0 {
                let limit = Duration::from_secs(self.st.auto_lock_mins * 60);
                let elapsed = self.st.last_activity.elapsed();
                let remaining_ms = limit.saturating_sub(elapsed).as_millis() as u64;
                ms = ms.min(remaining_ms.clamp(50, 1000));
            }
            if self.st.voice_player.is_active() && !self.st.voice_player.is_paused() {
                ms = ms.min(60);
            }
            ctx.request_repaint_after(Duration::from_millis(ms));
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.st.voice_player.stop();
        if let Some(mut k) = self.st.media_key.take() {
            crate::core::media_vault::zeroize_key(&mut k);
        }
        crate::core::media_vault::purge_all_temp_files();
        crate::avatar::clear_media_texture_cache();
    }
}

fn load_app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/icon.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1340.0, 840.0])
        .with_min_inner_size([920.0, 620.0])
        .with_decorations(true);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }
    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "S.H.A.D.E — Private Desktop",
        opts,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
