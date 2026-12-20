//! Lightweight zero-dependency Persian / English i18n helper.

use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};

static ACTIVE_LANG: AtomicU8 = AtomicU8::new(0); // 0 = Fa, 1 = En

pub fn set_active_lang(lang: Lang) {
    ACTIVE_LANG.store(
        match lang {
            Lang::Fa => 0,
            Lang::En => 1,
        },
        Ordering::Relaxed,
    );
}

pub fn active_lang() -> Lang {
    if ACTIVE_LANG.load(Ordering::Relaxed) == 1 {
        Lang::En
    } else {
        Lang::Fa
    }
}

pub fn lookup_en_ui(input: &str) -> Option<String> {
    crate::i18n_dict::translate_exact_or_pattern(input)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    Fa,
    En,
}

impl Lang {
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::Fa => "fa",
            Lang::En => "en",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("en") {
            Lang::En
        } else {
            Lang::Fa
        }
    }
}

/// Return the localized string without RTL shaping (safe to pass into `primary_btn`,
/// `ghost_btn`, `section_title`, or `crate::rtl::fa(...)` which passes ASCII straight through).
pub fn tr<'a>(lang: Lang, fa: &'a str, en: &'a str) -> &'a str {
    match lang {
        Lang::Fa => fa,
        Lang::En => en,
    }
}

/// Return a display-ready localized `String` (shapes Persian in `Fa` mode; keeps `En` plain LTR).
pub fn tr_fa(lang: Lang, fa: &str, en: &str) -> String {
    match lang {
        Lang::Fa => crate::rtl::fa(fa),
        Lang::En => en.to_string(),
    }
}

fn lang_pref_path() -> PathBuf {
    crate::core::node::data_dir().join("lang.txt")
}

/// True if the user has explicitly persisted a language preference in `lang.txt`.
pub fn has_lang_pref() -> bool {
    lang_pref_path().exists()
}

/// Load persisted language preference for pre-login UI (defaults to `Fa`).
pub fn load_lang_pref() -> Lang {
    let l = fs::read_to_string(lang_pref_path())
        .map(|s| Lang::from_str_lossy(&s))
        .unwrap_or(Lang::Fa);
    set_active_lang(l);
    l
}

/// Persist language preference immediately so Login/Lock screen remembers it too.
pub fn save_lang_pref(lang: Lang) {
    set_active_lang(lang);
    let p = lang_pref_path();
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&p, lang.as_str());
}

/// Sleek compact `فارسی` / `English` pill switcher. Returns `true` when changed.
pub fn lang_switcher(ui: &mut egui::Ui, lang: &mut Lang) -> bool {
    let mut changed = false;
    egui::Frame::none()
        .fill(crate::theme::BG_ELEVATED)
        .rounding(Rounding::same(16.0))
        .stroke(Stroke::new(1.0_f32, crate::theme::LINE_SOFT))
        .inner_margin(egui::Margin::symmetric(4.0, 3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(4.0, 0.0);
                for (opt, label) in [(Lang::Fa, "فارسی"), (Lang::En, "English")] {
                    let active = *lang == opt;
                    let fill = if active {
                        crate::theme::ACCENT
                    } else {
                        Color32::TRANSPARENT
                    };
                    let fg = if active {
                        Color32::WHITE
                    } else {
                        crate::theme::MUTED
                    };
                    let txt = if opt == Lang::Fa {
                        crate::rtl::fa_raw(label)
                    } else {
                        label.to_string()
                    };
                    let btn = egui::Button::new(RichText::new(txt).size(11.5).strong().color(fg))
                        .fill(fill)
                        .stroke(Stroke::NONE)
                        .rounding(Rounding::same(12.0));
                    if ui.add(btn).clicked() && !active {
                        *lang = opt;
                        save_lang_pref(opt);
                        changed = true;
                    }
                }
            });
        });
    changed
}
