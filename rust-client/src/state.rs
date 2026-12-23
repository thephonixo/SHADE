use crate::anim::SmoothVal;
use crate::avatar::PendingPhotoCrop;
use serde_json::{json, Value};
use std::{collections::{HashMap, HashSet}, time::Instant};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Chats,
    Contacts,
    Groups,
    Channels,
    Network,
    Security,
    Settings,
    Profile,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GalleryTab {
    Photos,
    Videos,
    Files,
    Links,
}

#[derive(Clone)]
pub struct DiagEntry {
    pub ts: String,
    pub level: String,
    pub msg: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ChatFilter {
    All,
    Direct,
    Groups,
    Channels,
    Invites,
}

#[derive(Clone)]
pub struct Toast {
    pub msg: String,
    pub is_err: bool,
    pub created: Instant,
}

pub struct AppState {
    // Backend & Auth
    pub backend_ready: bool,
    pub unlocked: bool,
    pub is_new: bool,
    pub need_tracker: bool,
    pub unlocking: bool,
    pub pw: String,
    pub show_pw: bool,
    pub tracker: String,
    pub show_tracker_opt: bool,

    // Navigation & Animations
    pub page: Page,
    pub page_anim: SmoothVal,
    pub sidebar_collapsed: bool,
    pub sidebar_anim: SmoothVal,
    pub inspector_anim: SmoothVal,
    pub search_anim: SmoothVal,
    pub toast: Option<Toast>,
    pub toast_anim: SmoothVal,

    // Core data
    pub chats: Vec<Value>,
    pub trackers: Vec<Value>,
    pub messages: Vec<Value>,
    pub selected: String,
    pub me: Value,
    pub settings: Value,
    pub settings_info: Value,

    // Chat UI state
    pub chat_filter: ChatFilter,
    pub chat_query: String,
    pub draft: String,
    pub ttl_secs: u64,
    pub reply_to: Option<(String, String)>, // (id, preview)
    pub editing_mid: Option<String>,
    pub show_inspector: bool,
    pub show_search: bool,
    pub search_query: String,
    pub search_hits: Vec<Value>,
    pub safety_number: Option<String>,
    pub rename_buf: String,
    pub group_add_id: String,
    pub upload_path_buf: String,
    pub show_upload_modal: bool,
    pub react_target_mid: Option<String>,
    pub last_typing_sent: Instant,

    // Contacts form
    pub contact_card: String,
    pub contact_name: String,

    // Groups form
    pub group_name: String,
    pub group_desc: String,
    pub group_members_manual: String,
    pub group_selected: Vec<String>,

    // Channels form & Channel Photo
    pub channel_name: String,
    pub channel_id: String,
    pub channel_desc: String,
    pub channel_public: bool,
    pub channel_code: String,
    pub channel_join_code: String,
    pub channel_find_id: String,
    pub channel_found: Option<Value>,
    pub ch_new_avatar_uri: String,

    pub channel_profile_id: Option<String>,
    pub ch_edit_name: String,
    pub ch_edit_desc: String,
    pub ch_edit_public: bool,
    pub ch_edit_avatar_uri: String,
    pub ch_edit_code_cache: String,

    // Network form
    pub tracker_codes: String,
    pub bridge_line: String,

    // User Profile (Photo-only)
    pub profile_name: String,
    pub profile_bio: String,
    pub profile_avatar_uri: String,
    pub profile_avatar_synced: bool,
    pub card: String,

    // Telegram-style interactive photo crop modal & lightbox
    pub pending_crop: Option<PendingPhotoCrop>,
    pub lightbox_avatar: Option<(String, String)>,
    pub lightbox_media: Option<(String, eframe::egui::TextureHandle, Option<String>)>,

    // Signal-inspired features: View-Once, Jump-to-Message, Key Change Alert, Privacy & Compact Mode
    pub view_once_next: bool,
    pub view_once_names: HashSet<String>,
    pub view_once_viewed: HashSet<String>,
    pub jump_to_mid: Option<String>,
    pub highlight_mid: Option<(String, Instant)>,
    pub dismissed_key_alerts: HashSet<String>,
    pub send_read_receipts: bool,
    pub send_typing_ind: bool,
    pub compact_mode: bool,

    // Command Palette (Ctrl+K), Auto-Lock, Wallpapers & QR toggles
    pub show_cmd_palette: bool,
    pub cmd_query: String,
    pub auto_lock_mins: u64,
    pub chat_wallpaper: u8,
    pub show_card_qr: bool,
    pub show_safety_qr: bool,

    // Security form
    pub duress: String,
    pub confirm_wipe: bool,

    // v45.6: Media Gallery, Multi-Select/Forward, Voice UI, Pinned, Pagination, Doctor, Font & Login Limiting
    pub show_gallery: bool,
    pub gallery_tab: GalleryTab,
    pub multi_select: bool,
    pub selected_mids: HashSet<String>,
    pub show_forward_modal: bool,
    pub audio_speed: f32,
    pub pinned_mids: HashMap<String, String>,
    pub invite_expiry_label: String,
    pub visible_msg_limit: usize,
    pub focus_search: bool,
    pub font_scale: f32,
    pub diag_log: Vec<DiagEntry>,
    pub last_sync_ok: Option<Instant>,
    pub last_tracker_sync: HashMap<String, String>,
    pub failed_unlock_attempts: u32,
    pub unlock_cooldown_until: Option<Instant>,
    pub show_login_wipe_confirm: bool,
    pub voice_rec: Option<crate::voice::VoiceRecorder>,
    pub voice_player: crate::voice_player::VoicePlayer,
    pub media_key: Option<[u8; 32]>,
    // v47.0 Security, Relay Hub, Vault, Backup, Stealth & Per-Chat Inspector
    pub decoy_mode: bool,
    pub multi_hop_target: u8,
    pub allow_single_hop: bool,
    pub routing_mode: String,
    pub chat_routing_modes: HashMap<String, String>,
    pub direct_tracker_fallback: bool,
    pub random_relay_order: bool,
    pub lang: crate::i18n::Lang,
    pub theme_name: String,
    pub anti_screenshot: bool,
    pub stealth_notifications: bool,
    pub voice_scrambler: bool,
    pub image_quality: String,
    pub lan_only_mode: bool,
    pub last_route_hops: Vec<(String, bool)>,
    pub send_jitter: bool,
    pub bridge_import_buf: String,
    pub relay_health_rows: Vec<Value>,
    pub vault_cleanup_days: u64,
    pub vault_count: usize,
    pub vault_bytes: u64,
    pub show_shred_confirm: bool,
    pub decoy_pw_input: String,
    pub decoy_pw_set: bool,
    pub backup_pw_input: String,
    pub restore_pw_input: String,
    pub restore_path_buf: String,
    pub stealth_hide_previews: bool,
    pub stealth_lock_on_minimize: bool,
    pub show_chat_sec_inspector: bool,
    pub custom_tracker_enabled: bool,
    pub custom_tracker_code: String,
    pub custom_tracker_err: String,
    pub custom_tracker_loaded: bool,
    pub chat_ttl_map: HashMap<String, i64>,
    pub chat_ttl_num: String,
    pub chat_ttl_unit: u8, // 0=min, 1=hour, 2=day
    pub chat_notif_mode: HashMap<String, u8>, // 0=normal, 1=muted, 2=hidden
    pub chat_verified_manual: HashMap<String, bool>,

    // Timers
    pub last_refresh: Instant,
    pub last_status_check: Instant,
    pub last_activity: Instant,
}

impl AppState {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            backend_ready: false,
            unlocked: false,
            is_new: false,
            need_tracker: false,
            unlocking: false,
            pw: String::new(),
            show_pw: false,
            tracker: String::new(),
            show_tracker_opt: false,

            page: Page::Chats,
            page_anim: SmoothVal::new(1.0, 12.0),
            sidebar_collapsed: true,
            sidebar_anim: SmoothVal::new(0.0, 14.0),
            inspector_anim: SmoothVal::new(0.0, 14.0),
            search_anim: SmoothVal::new(0.0, 14.0),
            toast: None,
            toast_anim: SmoothVal::new(0.0, 14.0),

            chats: vec![],
            trackers: vec![],
            messages: vec![],
            selected: String::new(),
            me: json!({}),
            settings: json!({}),
            settings_info: json!({}),

            chat_filter: ChatFilter::All,
            chat_query: String::new(),
            draft: String::new(),
            ttl_secs: 0,
            reply_to: None,
            editing_mid: None,
            show_inspector: false,
            show_search: false,
            search_query: String::new(),
            search_hits: vec![],
            safety_number: None,
            rename_buf: String::new(),
            group_add_id: String::new(),
            upload_path_buf: String::new(),
            show_upload_modal: false,
            react_target_mid: None,
            last_typing_sent: now,

            contact_card: String::new(),
            contact_name: String::new(),

            group_name: String::new(),
            group_desc: String::new(),
            group_members_manual: String::new(),
            group_selected: vec![],

            channel_name: String::new(),
            channel_id: String::new(),
            channel_desc: String::new(),
            channel_public: false,
            channel_code: String::new(),
            channel_join_code: String::new(),
            channel_find_id: String::new(),
            channel_found: None,
            ch_new_avatar_uri: String::new(),

            channel_profile_id: None,
            ch_edit_name: String::new(),
            ch_edit_desc: String::new(),
            ch_edit_public: false,
            ch_edit_avatar_uri: String::new(),
            ch_edit_code_cache: String::new(),

            tracker_codes: String::new(),
            bridge_line: String::new(),

            profile_name: String::new(),
            profile_bio: String::new(),
            profile_avatar_uri: String::new(),
            profile_avatar_synced: false,
            card: String::new(),

            pending_crop: None,
            lightbox_avatar: None,
            lightbox_media: None,

            view_once_next: false,
            view_once_names: HashSet::new(),
            view_once_viewed: HashSet::new(),
            jump_to_mid: None,
            highlight_mid: None,
            dismissed_key_alerts: HashSet::new(),
            send_read_receipts: true,
            send_typing_ind: true,
            compact_mode: false,

            show_cmd_palette: false,
            cmd_query: String::new(),
            auto_lock_mins: 0,
            chat_wallpaper: 0,
            show_card_qr: false,
            show_safety_qr: false,

            duress: String::new(),
            confirm_wipe: false,

            show_gallery: false,
            gallery_tab: GalleryTab::Photos,
            multi_select: false,
            selected_mids: HashSet::new(),
            show_forward_modal: false,
            audio_speed: 1.0,
            pinned_mids: HashMap::new(),
            invite_expiry_label: "نامحدود (پیش‌فرض)".into(),
            visible_msg_limit: 80,
            focus_search: false,
            font_scale: 1.0,
            diag_log: vec![],
            last_sync_ok: None,
            last_tracker_sync: HashMap::new(),
            failed_unlock_attempts: 0,
            unlock_cooldown_until: None,
            show_login_wipe_confirm: false,
            voice_rec: None,
            voice_player: crate::voice_player::VoicePlayer::new(),
            media_key: None,
            decoy_mode: false,
            multi_hop_target: 2,
            allow_single_hop: true,
            routing_mode: "tracker_first".into(),
            chat_routing_modes: HashMap::new(),
            direct_tracker_fallback: true,
            random_relay_order: true,
            lang: crate::i18n::load_lang_pref(),
            theme_name: "obsidian_purple".into(),
            anti_screenshot: false,
            stealth_notifications: false,
            voice_scrambler: false,
            image_quality: "original".into(),
            lan_only_mode: false,
            last_route_hops: Vec::new(),
            send_jitter: false,
            bridge_import_buf: String::new(),
            relay_health_rows: Vec::new(),
            vault_cleanup_days: 0,
            vault_count: 0,
            vault_bytes: 0,
            show_shred_confirm: false,
            decoy_pw_input: String::new(),
            decoy_pw_set: crate::core::backup::has_decoy_password(&crate::core::node::data_dir()),
            backup_pw_input: String::new(),
            restore_pw_input: String::new(),
            restore_path_buf: String::new(),
            stealth_hide_previews: false,
            stealth_lock_on_minimize: false,
            show_chat_sec_inspector: false,
            custom_tracker_enabled: false,
            custom_tracker_code: String::new(),
            custom_tracker_err: String::new(),
            custom_tracker_loaded: false,
            chat_ttl_map: HashMap::new(),
            chat_ttl_num: "10".into(),
            chat_ttl_unit: 0,
            chat_notif_mode: HashMap::new(),
            chat_verified_manual: HashMap::new(),

            last_refresh: now,
            last_status_check: now,
            last_activity: now,
        }
    }

    pub fn notify(&mut self, msg: impl Into<String>, is_err: bool) {
        let raw = msg.into();
        let display = if self.stealth_notifications && !is_err {
            crate::i18n::tr(self.lang, "یک رویداد جدید", "New event").to_string()
        } else if self.lang == crate::i18n::Lang::En {
            crate::i18n::lookup_en_ui(&raw).unwrap_or(raw)
        } else {
            raw
        };
        self.toast = Some(Toast {
            msg: display,
            is_err,
            created: Instant::now(),
        });
        self.toast_anim.set(1.0);
        self.last_activity = Instant::now();
    }

    pub fn switch_page(&mut self, p: Page) {
        if self.page != p {
            self.page = p;
            self.page_anim.val = 0.0;
            self.page_anim.set(1.0);
        }
        self.last_activity = Instant::now();
    }

    pub fn push_diag(&mut self, level: &str, msg: impl Into<String>) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let h = (secs % 86400) / 3600;
        let m = (secs % 3600) / 60;
        let s = secs % 60;
        self.diag_log.push(DiagEntry {
            ts: format!("{h:02}:{m:02}:{s:02}"),
            level: level.to_string(),
            msg: msg.into(),
        });
        if self.diag_log.len() > 25 {
            let excess = self.diag_log.len() - 25;
            self.diag_log.drain(0..excess);
        }
    }

    pub fn lock_session(&mut self) {
        self.unlocked = false;
        self.decoy_mode = false;
        self.show_chat_sec_inspector = false;
        self.show_shred_confirm = false;
        self.unlocking = false;
        self.pw.clear();
        self.chats.clear();
        self.messages.clear();
        self.selected.clear();
        self.draft.clear();
        self.reply_to = None;
        self.editing_mid = None;
        self.show_cmd_palette = false;
        self.show_upload_modal = false;
        self.show_gallery = false;
        self.multi_select = false;
        self.selected_mids.clear();
        self.show_forward_modal = false;
        self.show_search = false;
        self.focus_search = false;
        self.pending_crop = None;
        self.channel_profile_id = None;
        self.lightbox_avatar = None;
        self.lightbox_media = None;
        if let Some(rec) = self.voice_rec.take() {
            rec.cancel();
        }
        self.voice_player.stop();
        if let Some(mut k) = self.media_key.take() {
            crate::core::media_vault::zeroize_key(&mut k);
        }
        crate::core::media_vault::purge_all_temp_files();
        crate::avatar::clear_media_texture_cache();
        self.last_status_check = Instant::now();
    }

    pub fn current_chat(&self) -> Option<&Value> {
        self.chats
            .iter()
            .find(|c| c["id"].as_str() == Some(self.selected.as_str()))
    }

    pub fn open_channel_profile(&mut self, chat_id: &str) {
        if let Some(ch) = self
            .chats
            .iter()
            .find(|c| c["id"].as_str() == Some(chat_id))
            .cloned()
        {
            self.ch_edit_name = ch["name"].as_str().unwrap_or("").to_string();
            self.ch_edit_desc = ch["desc"].as_str().unwrap_or("").to_string();
            self.ch_edit_public = ch["pub"].as_bool().unwrap_or(false);
            self.ch_edit_avatar_uri = ch["avatar"].as_str().unwrap_or("").to_string();
            self.ch_edit_code_cache.clear();
            self.channel_profile_id = Some(chat_id.to_string());
            self.last_activity = Instant::now();
        }
    }
}
