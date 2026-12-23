//! Lightweight pure-Rust Persian/Arabic letter shaper + visual RTL reorderer for egui.

#[derive(Clone, Copy)]
struct Forms {
    iso: char,
    fin: char,
    ini: Option<char>,
    med: Option<char>,
}

fn glyph_forms(ch: char) -> Option<Forms> {
    let f = match ch {
        // Right-joining only
        '\u{0627}' => Forms { iso: '\u{FE8D}', fin: '\u{FE8E}', ini: None, med: None }, // ا
        '\u{0622}' => Forms { iso: '\u{FE81}', fin: '\u{FE82}', ini: None, med: None }, // آ
        '\u{0623}' => Forms { iso: '\u{FE83}', fin: '\u{FE84}', ini: None, med: None }, // أ
        '\u{0625}' => Forms { iso: '\u{FE87}', fin: '\u{FE88}', ini: None, med: None }, // إ
        '\u{0624}' => Forms { iso: '\u{FE85}', fin: '\u{FE86}', ini: None, med: None }, // ؤ
        '\u{062F}' => Forms { iso: '\u{FEA9}', fin: '\u{FEAA}', ini: None, med: None }, // د
        '\u{0630}' => Forms { iso: '\u{FEAB}', fin: '\u{FEAC}', ini: None, med: None }, // ذ
        '\u{0631}' => Forms { iso: '\u{FEAD}', fin: '\u{FEAE}', ini: None, med: None }, // ر
        '\u{0632}' => Forms { iso: '\u{FEAF}', fin: '\u{FEB0}', ini: None, med: None }, // ز
        '\u{0698}' => Forms { iso: '\u{FB8A}', fin: '\u{FB8B}', ini: None, med: None }, // ژ
        '\u{0648}' => Forms { iso: '\u{FEED}', fin: '\u{FEEE}', ini: None, med: None }, // و
        '\u{0629}' => Forms { iso: '\u{FE93}', fin: '\u{FE94}', ini: None, med: None }, // ة

        // Dual-joining
        '\u{0628}' => Forms { iso: '\u{FE8F}', fin: '\u{FE90}', ini: Some('\u{FE91}'), med: Some('\u{FE92}') }, // ب
        '\u{067E}' => Forms { iso: '\u{FB56}', fin: '\u{FB57}', ini: Some('\u{FB58}'), med: Some('\u{FB59}') }, // پ
        '\u{062A}' => Forms { iso: '\u{FE95}', fin: '\u{FE96}', ini: Some('\u{FE97}'), med: Some('\u{FE98}') }, // ت
        '\u{062B}' => Forms { iso: '\u{FE99}', fin: '\u{FE9A}', ini: Some('\u{FE9B}'), med: Some('\u{FE9C}') }, // ث
        '\u{062C}' => Forms { iso: '\u{FE9D}', fin: '\u{FE9E}', ini: Some('\u{FE9F}'), med: Some('\u{FEA0}') }, // ج
        '\u{0686}' => Forms { iso: '\u{FB7A}', fin: '\u{FB7B}', ini: Some('\u{FB7C}'), med: Some('\u{FB7D}') }, // چ
        '\u{062D}' => Forms { iso: '\u{FEA1}', fin: '\u{FEA2}', ini: Some('\u{FEA3}'), med: Some('\u{FEA4}') }, // ح
        '\u{062E}' => Forms { iso: '\u{FEA5}', fin: '\u{FEA6}', ini: Some('\u{FEA7}'), med: Some('\u{FEA8}') }, // خ
        '\u{0633}' => Forms { iso: '\u{FEB1}', fin: '\u{FEB2}', ini: Some('\u{FEB3}'), med: Some('\u{FEB4}') }, // س
        '\u{0634}' => Forms { iso: '\u{FEB5}', fin: '\u{FEB6}', ini: Some('\u{FEB7}'), med: Some('\u{FEB8}') }, // ش
        '\u{0635}' => Forms { iso: '\u{FEB9}', fin: '\u{FEBA}', ini: Some('\u{FEBB}'), med: Some('\u{FEBC}') }, // ص
        '\u{0636}' => Forms { iso: '\u{FEBD}', fin: '\u{FEBE}', ini: Some('\u{FEBF}'), med: Some('\u{FEC0}') }, // ض
        '\u{0637}' => Forms { iso: '\u{FEC1}', fin: '\u{FEC2}', ini: Some('\u{FEC3}'), med: Some('\u{FEC4}') }, // ط
        '\u{0638}' => Forms { iso: '\u{FEC5}', fin: '\u{FEC6}', ini: Some('\u{FEC7}'), med: Some('\u{FEC8}') }, // ظ
        '\u{0639}' => Forms { iso: '\u{FEC9}', fin: '\u{FECA}', ini: Some('\u{FECB}'), med: Some('\u{FECC}') }, // ع
        '\u{063A}' => Forms { iso: '\u{FECD}', fin: '\u{FECE}', ini: Some('\u{FECF}'), med: Some('\u{FED0}') }, // غ
        '\u{0641}' => Forms { iso: '\u{FED1}', fin: '\u{FED2}', ini: Some('\u{FED3}'), med: Some('\u{FED4}') }, // ف
        '\u{0642}' => Forms { iso: '\u{FED5}', fin: '\u{FED6}', ini: Some('\u{FED7}'), med: Some('\u{FED8}') }, // ق
        '\u{06A9}' => Forms { iso: '\u{FB8E}', fin: '\u{FB8F}', ini: Some('\u{FB90}'), med: Some('\u{FB91}') }, // ک
        '\u{0643}' => Forms { iso: '\u{FED9}', fin: '\u{FEDA}', ini: Some('\u{FEDB}'), med: Some('\u{FEDC}') }, // ك
        '\u{06AF}' => Forms { iso: '\u{FB92}', fin: '\u{FB93}', ini: Some('\u{FB94}'), med: Some('\u{FB95}') }, // گ
        '\u{0644}' => Forms { iso: '\u{FEDD}', fin: '\u{FEDE}', ini: Some('\u{FEDF}'), med: Some('\u{FEE0}') }, // ل
        '\u{0645}' => Forms { iso: '\u{FEE1}', fin: '\u{FEE2}', ini: Some('\u{FEE3}'), med: Some('\u{FEE4}') }, // م
        '\u{0646}' => Forms { iso: '\u{FEE5}', fin: '\u{FEE6}', ini: Some('\u{FEE7}'), med: Some('\u{FEE8}') }, // ن
        '\u{0647}' => Forms { iso: '\u{FEE9}', fin: '\u{FEEA}', ini: Some('\u{FEEB}'), med: Some('\u{FEEC}') }, // ه
        '\u{06CC}' => Forms { iso: '\u{FBFC}', fin: '\u{FBFD}', ini: Some('\u{FBFE}'), med: Some('\u{FBFF}') }, // ی
        '\u{064A}' => Forms { iso: '\u{FEF1}', fin: '\u{FEF2}', ini: Some('\u{FEF3}'), med: Some('\u{FEF4}') }, // ي
        '\u{0626}' => Forms { iso: '\u{FE89}', fin: '\u{FE8A}', ini: Some('\u{FE8B}'), med: Some('\u{FE8C}') }, // ئ
        '\u{0649}' => Forms { iso: '\u{FEEF}', fin: '\u{FEF0}', ini: Some('\u{FEF3}'), med: Some('\u{FEF4}') }, // ى
        _ => return None,
    };
    Some(f)
}

fn is_rtl_char(c: char) -> bool {
    matches!(c as u32, 0x0600..=0x06FF | 0x0750..=0x077F | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF)
}

fn is_diacritic(c: char) -> bool {
    matches!(c as u32, 0x064B..=0x065F | 0x0670 | 0x06D6..=0x06ED)
}

fn shape_arabic_word(chars: &[char]) -> String {
    let mut out = String::with_capacity(chars.len() * 3);
    let n = chars.len();
    let mut i = 0;

    while i < n {
        let ch = chars[i];
        if ch == '\u{200C}' || is_diacritic(ch) {
            i += 1;
            continue;
        }

        let Some(forms) = glyph_forms(ch) else {
            out.push(ch);
            i += 1;
            continue;
        };

        // Check previous base char (skip diacritics)
        let mut prev_joins = false;
        let mut p = i;
        while p > 0 {
            p -= 1;
            let pc = chars[p];
            if is_diacritic(pc) {
                continue;
            }
            if pc == '\u{200C}' {
                break;
            }
            if let Some(pf) = glyph_forms(pc) {
                prev_joins = pf.ini.is_some();
            }
            break;
        }

        // Lam-Alef ligature
        if ch == '\u{0644}' {
            let mut nxt = i + 1;
            while nxt < n && is_diacritic(chars[nxt]) {
                nxt += 1;
            }
            if nxt < n {
                let lig = match chars[nxt] {
                    '\u{0627}' => Some(('\u{FEFB}', '\u{FEFC}')),
                    '\u{0622}' => Some(('\u{FEF5}', '\u{FEF6}')),
                    '\u{0623}' => Some(('\u{FEF7}', '\u{FEF8}')),
                    '\u{0625}' => Some(('\u{FEF9}', '\u{FEFA}')),
                    _ => None,
                };
                if let Some((iso, fin)) = lig {
                    out.push(if prev_joins { fin } else { iso });
                    i = nxt + 1;
                    continue;
                }
            }
        }

        // Check next base char
        let mut next_joins = false;
        let mut q = i + 1;
        while q < n {
            let nc = chars[q];
            if is_diacritic(nc) {
                q += 1;
                continue;
            }
            if nc == '\u{200C}' {
                break;
            }
            if glyph_forms(nc).is_some() {
                next_joins = forms.ini.is_some();
            }
            break;
        }

        let shaped = match (prev_joins, next_joins) {
            (true, true) => forms.med.unwrap_or(forms.fin),
            (true, false) => forms.fin,
            (false, true) => forms.ini.unwrap_or(forms.iso),
            (false, false) => forms.iso,
        };
        out.push(shaped);
        i += 1;
    }

    out
}

/// Shapes Persian/Arabic text and reorders RTL segments visually for egui rendering.
/// When English mode is active, exact/patterned UI chrome strings translate cleanly to LTR English
/// while arbitrary user-typed Persian messages stay shaped in RTL.
pub fn fa(input: &str) -> String {
    if crate::i18n::active_lang() == crate::i18n::Lang::En {
        if let Some(en) = crate::i18n::lookup_en_ui(input) {
            return en;
        }
    }
    fa_raw(input)
}

/// Always shapes Persian/Arabic text without attempting UI dictionary translation.
pub fn fa_raw(input: &str) -> String {
    if !input.chars().any(is_rtl_char) {
        return input.to_string();
    }

    let mut lines_out = Vec::new();
    for line in input.split('\n') {
        if !line.chars().any(is_rtl_char) {
            lines_out.push(line.to_string());
            continue;
        }

        // Split into LTR and RTL runs
        let mut runs: Vec<(bool, String)> = Vec::new();
        let mut cur_rtl = true;
        let mut cur = String::new();

        let chars: Vec<char> = line.chars().collect();
        let mut idx = 0;
        while idx < chars.len() {
            let ch = chars[idx];
            // Keep opening bracket with an LTR run when its matching content starts with ASCII/LTR
            // (prevents `(Auto-Lock)` from splitting into `(` on RTL + `Auto-Lock)` on LTR).
            let ch_rtl = if is_rtl_char(ch) {
                Some(true)
            } else if ch.is_ascii_alphanumeric() {
                Some(false)
            } else if matches!(ch, '(' | '[' | '{') {
                let mut next_is_ltr = false;
                for &nc in &chars[idx + 1..] {
                    if is_rtl_char(nc) {
                        break;
                    }
                    if nc.is_ascii_alphanumeric() {
                        next_is_ltr = true;
                        break;
                    }
                }
                if next_is_ltr { Some(false) } else { None }
            } else {
                None
            };

            match ch_rtl {
                Some(is_r) => {
                    if !cur.is_empty() && cur_rtl != is_r {
                        runs.push((cur_rtl, std::mem::take(&mut cur)));
                    }
                    cur_rtl = is_r;
                    cur.push(ch);
                }
                None => {
                    cur.push(ch);
                }
            }
            idx += 1;
        }
        if !cur.is_empty() {
            runs.push((cur_rtl, cur));
        }

        // Reverse run order for RTL line, shape & reverse chars within RTL runs
        runs.reverse();
        let mut line_res = String::with_capacity(line.len() + 8);
        for (is_r, seg) in runs {
            if is_r {
                let chars: Vec<char> = seg.chars().collect();
                let shaped = shape_arabic_word(&chars);
                let rev: String = shaped
                    .chars()
                    .rev()
                    .map(|c| match c {
                        '(' => ')',
                        ')' => '(',
                        '[' => ']',
                        ']' => '[',
                        '{' => '}',
                        '}' => '{',
                        '«' => '»',
                        '»' => '«',
                        other => other,
                    })
                    .collect();
                line_res.push_str(&rev);
            } else {
                line_res.push_str(&seg);
            }
        }
        lines_out.push(line_res);
    }

    lines_out.join("\n")
}
