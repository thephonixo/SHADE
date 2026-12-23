//! Complete Persian → English UI chrome dictionary for S.H.A.D.E v1.01.
//! User-typed chat messages, contact names, bios, and channel posts are NOT
//! in this table and therefore remain untouched (still shaped cleanly in RTL).

pub fn translate_exact_or_pattern(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Exact static UI strings (100% coverage of src/ui/, main.rs, voice*.rs, avatar.rs, core/)
    if let Some(en) = EXACT.iter().find_map(|(fa, en)| if *fa == trimmed { Some(*en) } else { None }) {
        return Some(en.to_string());
    }

    // 2. Dynamic prefix matches (format!("prefix: {val}"))
    for (fa_pfx, en_pfx) in PREFIXES {
        if let Some(rest) = trimmed.strip_prefix(fa_pfx) {
            return Some(format!("{en_pfx}{rest}"));
        }
    }

    // 3. Dynamic suffix/number templates (format!("{n} suffix"))
    for (fa_sfx, en_sfx) in SUFFIXES {
        if let Some(num) = trimmed.strip_suffix(fa_sfx) {
            let num_t = num.trim();
            if !num_t.is_empty() && num_t.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return Some(format!("{num_t}{en_sfx}"));
            }
        }
    }

    // 4. Composite templates
    if let Some(rest) = trimmed.strip_prefix("نمایش پیام‌های قبلی (") {
        if let Some(n) = rest.strip_suffix(" باقی‌مانده)") {
            return Some(format!("Show earlier messages ({n} remaining)"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("ارسال پیام صوتی (") {
        if let Some(n) = rest.strip_suffix(" ثانیه)…") {
            return Some(format!("Sending voice note ({n}s)…"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("در حال ارسال پیام صوتی (") {
        if let Some(n) = rest.strip_suffix(" ثانیه)…") {
            return Some(format!("Sending voice note ({n}s)…"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("گروه رمزنگاری‌شده · ") {
        if let Some(n) = rest.strip_suffix(" عضو") {
            return Some(format!("Encrypted Group · {n} members"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("صبر کنید (") {
        if let Some(n) = rest.strip_suffix(" ثانیه)") {
            return Some(format!("Please wait ({n}s)"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("بکاپ ذخیره شد (") {
        if let Some(inner) = rest.strip_suffix(" کیلوبایت)") {
            if let Some((mc, kb)) = inner.split_once(" فایل مدیا، ") {
                return Some(format!("Backup saved ({mc} media files, {kb} KB)"));
            }
        }
    }
    if let Some(rest) = trimmed.strip_prefix("بازیابی موفق بود (") {
        if let Some(mc) = rest.strip_suffix(" فایل مدیا). اکنون وارد شوید.") {
            return Some(format!("Restore succeeded ({mc} media files). You can now sign in."));
        }
    }
    if let Some(rest) = trimmed.strip_suffix(" فوروارد شد") {
        if let Some((cnt, target)) = rest.split_once(" پیام به «") {
            let tname = target.trim_end_matches('»');
            return Some(format!("Forwarded {cnt} message(s) to \"{tname}\""));
        }
    }
    if let Some(cnt) = trimmed.strip_suffix(" پیام انتخاب‌شده را به کدام گفتگو ارسال کنیم؟") {
        return Some(format!("Which chat should receive these {cnt} selected message(s)?"));
    }
    if let Some(rest) = trimmed.strip_prefix("تکه #") {
        if let Some((idx, tail)) = rest.split_once(" فایل از ") {
            if let Some(tried) = tail.strip_suffix(" سرور دریافت نشد") {
                return Some(format!("Chunk #{idx} could not be fetched from {tried} server(s)"));
            }
        }
    }
    if let Some(rest) = trimmed.strip_prefix("رمزگشایی تکه #") {
        if let Some(idx) = rest.strip_suffix(" ناموفق بود") {
            return Some(format!("Failed to decrypt chunk #{idx}"));
        }
    }
    if let Some(rest) = trimmed.strip_prefix("فرمت WAV پشتیبانی نمی‌شود (") {
        return Some(format!("Unsupported WAV format ({rest}"));
    }
    if trimmed.contains(" | زیرشبکه ") && trimmed.contains(" | موفق:") {
        return Some(
            trimmed
                .replace("رله #", "Relay #")
                .replace(" | زیرشبکه ", " | subnet ")
                .replace(" | موفق:", " | ok:")
                .replace(" خطا:", " fail:")
                .replace(" | استراحت", " | cooldown")
                .replace(" | آماده", " | ready"),
        );
    }
    if let Some((removed, rest)) = trimmed.split_once(" فایل قدیمی‌تر از ") {
        if let Some(days) = rest.strip_suffix(" روز پاک شد") {
            return Some(format!("Deleted {removed} file(s) older than {days} days"));
        }
    }

    None
}

const PREFIXES: &[(&str, &str)] = &[
    ("خطا در خواندن فایل تصویر: ", "Error reading image file: "),
    ("فرمت تصویر نامعتبر یا پشتیبانی‌نشده است: ", "Invalid or unsupported image format: "),
    ("فایل تصویر یافت نشد: ", "Image file not found: "),
    ("خطا در خواندن تصویر: ", "Error reading image: "),
    ("خطا در پارامتر scrypt: ", "scrypt parameter error: "),
    ("خطا در مشتق‌سازی کلید: ", "Key derivation error: "),
    ("خطا در خواندن فایل وضعیت: ", "Error reading state file: "),
    ("خطا در بسته‌بندی بکاپ: ", "Error packaging backup: "),
    ("خطا در ذخیره فایل بکاپ: ", "Error saving backup file: "),
    ("خطا در خواندن فایل بکاپ: ", "Error reading backup file: "),
    ("خطا در ایجاد پوشه داده: ", "Error creating data folder: "),
    ("خطا در ایجاد پوشه مدیا: ", "Error creating media folder: "),
    ("خطا در نوشتن وضعیت بازیابی: ", "Error writing restored state: "),
    ("خطا در جایگزینی وضعیت: ", "Error replacing state file: "),
    ("خطا در ذخیره رمز طعمه: ", "Error saving decoy password: "),
    ("خطا در ذخیره فایل رمزنگاری‌شده: ", "Error saving encrypted file: "),
    ("خطا در خواندن فایل رسانه: ", "Error reading media file: "),
    ("خطا در ایجاد پوشه موقت: ", "Error creating temp directory: "),
    ("خطا در ایجاد فایل موقت: ", "Error creating temp file: "),
    ("خطا در خواندن فایل: ", "Error reading file: "),
    ("خطا در ذخیره فایل: ", "Error saving file: "),
    ("خطا در باز کردن مرورگر: ", "Error opening browser: "),
    ("خطا در شروع رشته ضبط صدا: ", "Error starting audio recording thread: "),
    ("خطا در ایجاد فایل WAV: ", "Error creating WAV file: "),
    ("خطا در نوشتن هدر WAV: ", "Error writing WAV header: "),
    ("خطا در نوشتن داده صوتی: ", "Error writing audio data: "),
    ("خطا در نهایی‌سازی فایل صوتی: ", "Error finalizing audio file: "),
    ("میکروفون پیدا نشد یا دسترسی رد شد: ", "Microphone not found or permission denied: "),
    ("فرمت صوتی میکروفون پشتیبانی نمی‌شود: ", "Unsupported microphone audio format: "),
    ("خطا در پیکربندی خروجی صدا: ", "Error configuring audio output: "),
    ("خطا در ساخت پخش‌کننده صدا: ", "Error creating audio player: "),
    ("خطا در شروع پخش صدا: ", "Error starting audio playback: "),
    ("خطای نمایش تصویر: ", "Image preview error: "),
    ("خطای دریافت فایل: ", "File download error: "),
    ("خطای ورود: ", "Login error: "),
    ("فایل دریافت و ذخیره شد: ", "File received and saved: "),
    ("فایل ذخیره شد: ", "File saved: "),
    ("کانال ساخته شد · کد عضویت: ", "Channel created · Invite code: "),
    ("کد کانال کپی شد: ", "Channel code copied: "),
    ("هسته شبکه: ", "Network core: "),
    ("تلاش ناموفق متوالی: ", "Consecutive failed attempts: "),
    ("پاسخ به: ", "Replying to: "),
    ("پاسخ: ", "Reply: "),
    ("چرخش کلید: ", "Key rotation: "),
    ("امضا سالم · چرخش ", "Signature valid · rotation "),
    ("آخرین همگام‌سازی موفق: ", "Last successful sync: "),
    ("تعداد رویداد ثبت‌شده: ", "Logged events: "),
    ("فایل‌های رمزنگاری‌شده: ", "Encrypted files: "),
    ("حجم مصرفی: ", "Storage used: "),
    ("گفتگو: ", "Chat: "),
    ("پروفایل: ", "Profile: "),
    ("رله #", "Relay #"),
];

const SUFFIXES: &[(&str, &str)] = &[
    (" فایل مدیای رمزنگاری‌شده با روش امن پاک‌سازی شد", " encrypted media file(s) securely shredded"),
    (" پل (Bridge) جدید افزوده شد", " new bridge(s) added"),
    (" پیام انتخاب‌شده", " message(s) selected"),
    (" پیام حذف شد", " message(s) deleted"),
    (" کانال فعال", " active channel(s)"),
    (" جدید", " new"),
    (" ثانیه پیش", "s ago"),
    (" مگابایت", " MB"),
    (" کیلوبایت", " KB"),
    (" روز", " day(s)"),
    (" ساعت", " hour(s)"),
    (" دقیقه", " min"),
];

const EXACT: &[(&str, &str)] = &[
    // General & Navigation
    ("بستن", "Close"),
    ("انصراف", "Cancel"),
    ("لغو", "Cancel"),
    ("ثبت", "Save"),
    ("اعمال", "Apply"),
    ("کپی", "Copy"),
    ("حذف", "Delete"),
    ("ویرایش", "Edit"),
    ("جستجو", "Search"),
    ("بگرد", "Search"),
    ("بازنشانی", "Reset"),
    ("پاک کردن", "Clear"),
    ("باز کردن", "Open"),
    ("ذخیره", "Save"),
    ("ذخیره شده", "Saved"),
    ("دریافت", "Download"),
    ("دریافت مجدد", "Retry download"),
    ("در حال دریافت…", "Downloading…"),
    ("پخش", "Play"),
    ("توقف", "Stop"),
    ("پخش / باز کردن", "Play / Open"),
    ("تأیید", "Verify"),
    ("تأییدشده", "Verified"),
    ("تأییدنشده", "Unverified"),
    ("مسدود", "Blocked"),
    ("فعال", "Active"),
    ("غیرفعال", "Inactive"),
    ("خاموش", "Off"),
    ("عادی", "Normal"),
    ("بی‌صدا", "Muted"),
    ("آماده", "Ready"),
    ("استراحت", "Cooldown"),
    ("آنلاین", "Online"),
    ("هشدار", "Warning"),
    ("سالم", "Valid"),
    ("همگام", "Synced"),
    ("همگام‌سازی", "Sync"),
    ("مدیریت کانال", "Manage Channel"),
    ("جزئیات گفتگو", "Chat Details"),
    ("گفتگو", "Chat"),
    ("گفتگوها", "Chats"),
    ("مخاطب", "Contact"),
    ("مخاطبین", "Contacts"),
    ("گروه", "Group"),
    ("گروه‌ها", "Groups"),
    ("کانال", "Channel"),
    ("کانال‌ها", "Channels"),
    ("مالک", "Owner"),
    ("ادمین", "Admin"),
    ("عضو", "Member"),
    ("مشترک", "Subscriber"),
    ("عمومی", "Public"),
    ("خصوصی", "Private"),
    ("امنیت", "Security"),
    ("گالری", "Gallery"),
    ("انتخاب", "Select"),
    ("لغو انتخاب", "Cancel Selection"),
    ("پین", "Pin"),
    ("لغو پین", "Unpin"),
    ("سنجاق‌شده", "Pinned"),
    ("برداشتن سنجاق", "Unpin"),
    ("پرش", "Jump"),
    ("پاسخ", "Reply"),
    ("فوروارد", "Forward"),
    ("واکنش", "React"),
    ("کوچک", "Small"),
    ("بزرگ", "Large"),
    ("روز", "days"),
    ("ساعت", "hours"),
    ("دقیقه", "minutes"),
    ("۱ دقیقه", "1 min"),
    ("۵ دقیقه", "5 min"),
    ("۱۵ دقیقه", "15 min"),
    ("۳۰ دقیقه", "30 min"),
    ("۱ ساعت", "1 hour"),
    ("۲۴ ساعت", "24 hours"),
    ("۱ روز", "1 day"),
    ("۷ روز", "7 days"),
    ("۳۰ روز", "30 days"),
    ("۹۰ روز", "90 days"),
    ("نامحدود (پیش‌فرض)", "Never (default)"),
    ("دستی:", "Custom:"),
    // Auth, Backup & Vault errors
    ("رمز عبور طعمه (Decoy) با موفقیت ذخیره شد", "Decoy password saved successfully"),
    ("رمز عبور طعمه حذف شد", "Decoy password removed"),
    ("فرمت نامعتبر: علامت # بین آدرس و کلید عمومی الزامی است", "Invalid format: # separator between address and public key is required"),
    ("آدرس یا پورت ترکر اختصاصی نامعتبر است", "Invalid custom tracker address or port"),
    ("پورت ترکر باید بین ۱ تا ۶۵۵۳۵ باشد", "Tracker port must be between 1 and 65535"),
    ("کلید عمومی ترکر باید دقیقاً ۶۴ کاراکتر هگزادسیمال باشد", "Tracker public key must be exactly 64 hex characters"),
    ("طول داده base64 نامعتبر است", "Invalid base64 data length"),
    ("کاراکتر base64 نامعتبر", "Invalid base64 character"),
    ("انتخاب عکس پروفایل", "Choose Profile Photo"),
    ("تصاویر", "Images"),
    ("فایل تصویر معتبر نیست", "Invalid image file"),
    ("حجم فایل تصویر نباید بیشتر از ۲۵ مگابایت باشد", "Image file must not exceed 25 MB"),
    ("فرمت تصویر پشتیبانی نمی‌شود (PNG, JPG, WEBP, BMP مجاز است)", "Unsupported image format (PNG, JPG, WEBP, BMP allowed)"),
    ("امکان فشرده‌سازی تصویر در حد مجاز وجود ندارد", "Unable to compress image within size limit"),
    ("فایل تصویر خالی است", "Image file is empty"),
    ("حجم تصویر بیشتر از ۲۰ مگابایت است", "Image exceeds 20 MB limit"),
    ("رمز بکاپ باید حداقل ۴ کاراکتر باشد", "Backup password must be at least 4 characters"),
    ("فایل وضعیت (shade.state) یافت نشد", "State file (shade.state) not found"),
    ("خطا در رمزنگاری فایل بکاپ", "Error encrypting backup file"),
    ("فرمت فایل بکاپ (.shdbak) نامعتبر است", "Invalid backup (.shdbak) file format"),
    ("رمز بکاپ اشتباه است یا فایل آسیب دیده (تغییری اعمال نشد)", "Wrong backup password or corrupted file (no changes made)"),
    ("ساختار داخلی فایل بکاپ نامعتبر است", "Invalid internal backup structure"),
    ("رمز طعمه باید حداقل ۴ کاراکتر باشد", "Decoy password must be at least 4 characters"),
    ("خطا در رمزنگاری فایل رسانه", "Error encrypting media file"),
    ("فرمت کانتینر رمزنگاری‌شده نامعتبر است", "Invalid encrypted container format"),
    ("رمزگشایی فایل رسانه ناموفق بود (کلید یا فایل نامعتبر)", "Failed to decrypt media file (invalid key or file)"),
    ("مسیر تک‌پله‌ای مسدود شد: کمتر از ۲ رله در دسترس است", "Single-hop blocked: fewer than 2 relays available"),
    ("رله پاسخ نداد؛ ارسال مستقیم از طریق ترکر غیرفعال است", "Relay timed out; direct tracker fallback is disabled"),
    ("رله پاسخ نداد؛ ارسال مستقیم از طریق ترکر", "Relay timed out; falling back directly to tracker"),
    ("حداقل ۲ کاراکتر وارد کنید", "Enter at least 2 characters"),
    ("اطلاعات فایل در تاریخچه یافت نشد", "File metadata not found in history"),
    ("هش نهایی فایل دریافت‌شده با مانیفست مطابقت ندارد", "Downloaded file hash does not match manifest"),
    ("ورود موفق و شروع همگام‌سازی هسته", "Signed in; starting core sync"),
    ("پروفایل کانال با موفقیت به‌روزرسانی شد", "Channel profile updated"),
    ("کلید کانال با امضای دیجیتال چرخش یافت", "Channel signing key rotated"),
    ("پروفایل کاربری ذخیره و همگام‌سازی شد", "Profile saved and synced"),
    ("ورود انجام شد", "Signed in"),
    ("تصویر یک‌بار نمایش مشاهده و حذف شد", "View-Once image viewed and deleted"),
    ("برنامه به دلیل عدم فعالیت قفل شد", "App locked due to inactivity"),
    ("برنامه قفل شد", "App locked"),
    ("ضبط پیام صوتی لغو شد", "Voice recording canceled"),
    ("خطا در تولید کد QR", "Error generating QR code"),
    ("آدرس لینک نامعتبر است", "Invalid URL"),
    ("باز کردن مرورگر در این سیستم پشتیبانی نمی‌شود", "Opening browser is not supported on this OS"),
    // Chats UI
    ("در حال رمزنگاری و ارسال فایل…", "Encrypting & sending file…"),
    ("ارسال فایل رمزنگاری‌شده", "Send Encrypted File"),
    ("فایل را از سیستم انتخاب کنید یا روی پنجره بکشید و رها کنید:", "Pick a file or drag and drop it onto the window:"),
    ("انتخاب فایل از سیستم…", "Choose File…"),
    ("انتخاب فایل برای ارسال رمزنگاری‌شده", "Choose File for Encrypted Send"),
    ("ارسال به‌صورت یک‌بار نمایش (View-Once)", "Send as View-Once"),
    ("ارسال فایل", "Send File"),
    ("در حال ارسال فایل…", "Sending file…"),
    ("گفتگویی یافت نشد", "No chats found"),
    ("فیلتر یا عبارت جستجو را تغییر دهید", "Try changing the filter or search query"),
    ("رمزنگاری سرتاسری · E2EE", "End-to-End Encrypted · E2EE"),
    ("یک گفتگو را از فهرست انتخاب کنید یا یک ارتباط امن تازه بسازید", "Select a conversation or start a new encrypted chat"),
    ("افزودن مخاطب", "Add Contact"),
    ("ساخت گروه", "Create Group"),
    ("هشدار زنجیره!", "Chain warning!"),
    ("در حال نوشتن…", "typing…"),
    ("گفتگوی خصوصی E2EE", "Private E2EE Chat"),
    ("جستجو در پیام‌ها", "Search messages"),
    ("تغییر پس‌زمینه چت", "Change chat wallpaper"),
    ("جستجو در تاریخچه پیام‌ها (حداقل ۲ حرف)…", "Search message history (min 2 chars)…"),
    ("متن پیام‌های انتخاب‌شده کپی شد", "Selected messages copied"),
    ("فقط پیام‌های ارسالی خودتان قابل حذف است", "Only your own sent messages can be deleted"),
    ("پیام‌ها با رمزنگاری سرتاسری محافظت می‌شوند", "Messages are protected with end-to-end encryption"),
    ("هشدار امنیتی: کلید عمومی یا زنجیره رمزنگاری این مخاطب تغییر کرده است", "Security alert: this contact's public key or chain changed"),
    ("تأیید مجدد کلید", "Re-verify key"),
    ("متوجه شدم", "Got it"),
    ("هنوز پیامی ارسال نشده است", "No messages yet"),
    ("اولین پیام رمزنگاری‌شده خود را بنویسید", "Write your first encrypted message"),
    ("لغو پاسخ", "Cancel reply"),
    ("در حال ویرایش پیام", "Editing message"),
    ("لغو ویرایش", "Cancel edit"),
    ("توقف و ارسال پیام صوتی", "Stop & send voice note"),
    ("ارسال فایل (انتخاب از سیستم یا کشیدن و رها کردن)", "Attach file (browse or drag & drop)"),
    ("ضبط زنده پیام صوتی با میکروفون", "Record live voice note"),
    ("زمان نابودی خودکار پیام (TTL)", "Disappearing message timer (TTL)"),
    ("عکس یک‌بار نمایش مشاهده و پاک شد", "View-Once photo viewed and deleted"),
    ("مشاهده عکس یک‌بار نمایش (View-Once)", "View View-Once photo"),
    ("در حال دریافت ویدیو…", "Downloading video…"),
    ("در حال دریافت پیام صوتی…", "Downloading voice note…"),
    ("تغییر سرعت پخش", "Toggle playback speed"),
    ("در حال دریافت فایل…", "Downloading file…"),
    ("این پیام حذف شده است", "This message was deleted"),
    ("خطای تأیید امضای زنجیره", "Chain signature verification failed"),
    ("· ویرایش‌شده", "· edited"),
    ("کپی متن", "Copy text"),
    ("متن پیام کپی شد", "Message text copied"),
    ("سنجاق کردن پیام", "Pin message"),
    ("پیام در این گفتگو سنجاق شد", "Message pinned in this chat"),
    ("انتخاب چندگانه", "Multi-select"),
    ("سنجاق کردن پیام (محلی)", "Pin message (local)"),
    ("تغییر نام نمایشی", "Rename"),
    ("شماره امنیتی (Safety Number)", "Safety Number"),
    ("مخفی کردن QR", "Hide QR"),
    ("نمایش QR Code", "Show QR Code"),
    ("نمایش شماره امنیتی", "Show Safety Number"),
    ("لغو تأیید هویت", "Revoke verification"),
    ("تأیید هویت مخاطب", "Verify contact"),
    ("رفع مسدودیت", "Unblock"),
    ("مسدود کردن مخاطب", "Block contact"),
    ("اعضای گروه", "Group Members"),
    ("افزودن عضو (شناسه)", "Add member (ID)"),
    ("افزودن به گروه", "Add to group"),
    ("خروج از گروه", "Leave group"),
    ("ویرایش و پروفایل کامل کانال", "Edit & Channel Profile"),
    ("ادمین / مالک کانال", "Admin / Channel Owner"),
    ("مدیریت لینک دعوت", "Manage Invite Link"),
    ("انتخاب مدت یادآوری انقضا (محلی):", "Expiration reminder (local):"),
    ("دریافت کد عضویت کانال", "Get Channel Invite Code"),
    ("تولید مجدد (چرخش کلید و لغو قبلی)", "Regenerate (rotate key & revoke previous)"),
    ("عضو کانال", "Channel Member"),
    ("خروج از کانال", "Leave Channel"),
    ("کلید رمزگشایی رسانه در دسترس نیست (دوباره وارد شوید)", "Media decryption key unavailable (please sign in again)"),
    ("اجرای برنامه پیش‌فرض سیستم برای باز کردن فایل ناموفق بود", "Failed to open file with system default app"),
    ("گالری رسانه و لینک‌های گفتگو", "Media & Links Gallery"),
    ("عکس‌ها", "Photos"),
    ("ویدیوها", "Videos"),
    ("فایل‌ها", "Files"),
    ("لینک‌ها", "Links"),
    ("لینک کپی شد", "Link copied"),
    ("موردی در این بخش یافت نشد", "Nothing in this section yet"),
    ("رسانه‌ها و لینک‌های ارسالی این گفتگو اینجا نمایش داده می‌شوند", "Media and links shared in this chat appear here"),
    ("فوروارد پیام به گفتگوی دیگر", "Forward to another chat"),
    ("گفتگوی دیگری یافت نشد", "No other chats found"),
    ("پیام متنی برای فوروارد انتخاب نشده است", "No text messages selected to forward"),
    ("امنیت اختصاصی این گفتگو", "Per-Chat Security"),
    ("تأیید هویت و شماره ایمنی (Safety Number)", "Identity Verification & Safety Number"),
    ("کد ایمنی مشترک:", "Shared Safety Number:"),
    ("تأیید هویت", "Verify identity"),
    ("هویت این گفتگو به‌صورت دستی تأیید شد", "Chat identity manually verified"),
    ("لغو تأیید", "Unverify"),
    ("تأیید هویت لغو شد", "Verification revoked"),
    ("پیام‌های محوشونده این چت:", "Disappearing messages for this chat:"),
    ("زمان محوشدن پیام‌های این چت تنظیم شد", "Chat disappearing timer updated"),
    ("زمان سفارشی محوشدن پیام‌ها اعمال شد", "Custom disappearing timer applied"),
    ("لطفاً عددی بزرگ‌تر از صفر وارد کنید", "Please enter a number greater than zero"),
    ("عدد واردشده نامعتبر است", "Invalid number"),
    ("حالت اعلان‌های این گفتگو:", "Notification mode for this chat:"),
    ("مخفی (بدون نام و متن)", "Hidden (no sender or preview)"),
    ("یک پیام جدید دارید", "You have a new message"),
    ("حالت اعلان این گفتگو ذخیره شد", "Chat notification mode saved"),
    ("در حالت «مخفی»، هیچ نام فرستنده یا متن پیامی در اعلان نمایش داده نمی‌شود.", "In Hidden mode, neither sender name nor message text is shown in notifications."),
    ("رمز عبور حساب خود را وارد کنید…", "Enter your account password…"),
    // Avatar
    ("کلیک کنید تا عکس انتخاب شود", "Click to choose a photo"),
    ("عکس پروفایل کانال", "Channel Photo"),
    ("عکس پروفایل کاربری", "Profile Photo"),
    ("عکس دلخواه خود را انتخاب و برش دهید (PNG / JPG / WEBP)", "Choose and crop a photo (PNG / JPG / WEBP)"),
    ("انتخاب عکس", "Choose Photo"),
    ("حذف عکس", "Remove Photo"),
    ("تنظیم و برش عکس پروفایل", "Crop Profile Photo"),
    ("عکس را بکشید یا با اسکرول بزرگ‌نمایی کنید", "Drag to reposition or scroll to zoom"),
    ("تأیید و انتخاب عکس", "Confirm Photo"),
    ("عکس کانال آماده شد", "Channel photo ready"),
    ("عکس کانال انتخاب شد (برای اعمال ذخیره کنید)", "Channel photo selected (save to apply)"),
    // Pages: Contacts, Groups, Channels, Network, Security, Settings, Profile
    ("افزودن مخاطب جدید", "Add New Contact"),
    ("کارت معرفی دوست خود را وارد کنید", "Paste your friend's intro card"),
    ("کارت معرفی", "Intro Card"),
    ("نام نمایشی (اختیاری)", "Display name (optional)"),
    ("مثلاً: علی", "e.g. Alex"),
    ("فهرست مخاطبین", "Contacts List"),
    ("برای شروع گفتگو کلیک کنید", "Click to start chatting"),
    ("هنوز مخاطبی اضافه نشده است", "No contacts added yet"),
    ("کارت معرفی دوست خود را از فرم کناری وارد کنید", "Add a contact using the form on the side"),
    ("ساخت گروه رمزنگاری‌شده", "Create Encrypted Group"),
    ("نام گروه و اعضای آن را انتخاب کنید", "Choose a group name and members"),
    ("نام گروه", "Group name"),
    ("نام گروه…", "Group name…"),
    ("توضیح (اختیاری)", "Description (optional)"),
    ("انتخاب اعضا از مخاطبین", "Select members from contacts"),
    ("مخاطبی یافت نشد.", "No contacts found."),
    ("یا شناسه اعضا با کاما (اختیاری)", "Or comma-separated member IDs (optional)"),
    ("نام گروه و حداقل یک عضو را مشخص کنید", "Specify a group name and at least one member"),
    ("کانال‌های من و اشتراک‌ها", "My Channels & Subscriptions"),
    ("برای مشاهده یا ویرایش پروفایل کانال روی «پروفایل کانال» کلیک کنید", "Click \"Channel Profile\" to view or edit a channel"),
    ("هنوز کانالی در فهرست شما نیست", "No channels yet"),
    ("یک کانال جدید بسازید یا با کد دعوت به کانال بپیوندید", "Create a new channel or join with an invite code"),
    ("هشدار زنجیره", "Chain warning"),
    ("پروفایل کانال", "Channel Profile"),
    ("کد دعوت", "Invite Code"),
    ("ساخت کانال جدید", "Create New Channel"),
    ("انتشار یک‌طرفه با زنجیره امضا و پروفایل اختصاصی", "One-way signed broadcast channel with custom profile"),
    ("نام کانال", "Channel name"),
    ("مثلاً: اخبار فناوری", "e.g. Tech News"),
    ("کانال عمومی (قابل جستجو با شناسه)", "Public channel (discoverable by handle)"),
    ("شناسه یکتا (Handle)", "Unique handle"),
    ("بیو و توضیح کانال", "Channel bio & description"),
    ("ساخت کانال", "Create Channel"),
    ("نام کانال را وارد کنید", "Enter a channel name"),
    ("کد عضویت کانال:", "Channel invite code:"),
    ("کپی کد", "Copy Code"),
    ("کد کانال کپی شد", "Channel code copied"),
    ("عضویت و همگام‌سازی", "Join & Sync"),
    ("پیوستن با کد دعوت یا یافتن پروفایل کانال عمومی", "Join with an invite code or find a public channel"),
    ("کد عضویت کانال", "Channel invite code"),
    ("عضویت در کانال", "Join Channel"),
    ("همگام‌سازی کانال‌ها", "Sync Channels"),
    ("جستجوی پروفایل کانال عمومی", "Find Public Channel"),
    ("کانالی با این شناسه پیدا نشد.", "No channel found with that handle."),
    ("تغییر عکس کانال", "Change Channel Photo"),
    ("مالک کانال", "Channel Owner"),
    ("شناسه کانال کپی شد", "Channel ID copied"),
    ("اصالت زنجیره امضا", "Signature Chain"),
    ("چرخش کلید", "Key Rotations"),
    ("شکاف پیام", "Message Gaps"),
    ("در صف انتشار", "Pending Outbox"),
    ("وضعیت همگام‌سازی", "Sync Status"),
    ("ویرایش پروفایل و تنظیمات کانال", "Edit Channel Profile & Settings"),
    ("نام، بیو، وضعیت عمومی و آواتار کانال را تغییر دهید", "Update name, bio, visibility, and channel avatar"),
    ("بیو و توضیحات کانال", "Channel bio"),
    ("کانال عمومی (قابل کشف در شبکه)", "Public channel (discoverable)"),
    ("ذخیره پروفایل کانال", "Save Channel Profile"),
    ("دریافت کد عضویت", "Get Invite Code"),
    ("چرخش کلید امضا", "Rotate Signing Key"),
    ("ورود به کانال", "Open Channel"),
    ("رله‌های فعال", "Active Relays"),
    ("صف ارسال", "Outbox Queue"),
    ("همسایه‌های LAN", "LAN Peers"),
    ("مستقیم", "Direct"),
    ("پشت NAT", "Behind NAT"),
    ("UPnP / NAT-PMP فعال", "UPnP / NAT-PMP Active"),
    ("وضعیت اتصال", "Connection Status"),
    ("ترکرها (Trackers)", "Trackers"),
    ("کد HOST:PORT#KEY را وارد کنید", "Enter HOST:PORT#KEY"),
    ("افزودن ترکر", "Add Tracker"),
    ("ترکری ثبت نشده است", "No trackers configured"),
    ("کد ترکر را در کادر بالا اضافه کنید", "Add a tracker code above"),
    ("بریج‌ها (Bridges)", "Bridges"),
    ("اتصال بدون نیاز به ترکر مرکزی", "Connect without a central tracker"),
    ("افزودن بریج", "Add Bridge"),
    ("آدرس بریج شما:", "Your bridge address:"),
    ("کپی آدرس بریج", "Copy Bridge Address"),
    ("آدرس بریج کپی شد", "Bridge address copied"),
    ("مدیریت رله‌ها و پل‌ها (Relay Hub)", "Relay Hub & Multi-Hop"),
    ("مسیریابی چندپله‌ای پیازی (Multi-Hop Onion)، امتیاز سلامت رله‌ها و واردکردن پل‌های مخفی", "Multi-hop onion routing, relay health scoring, and private bridge import"),
    ("هدف: ۱ پله", "Target: 1-hop"),
    ("هدف: ۲ پله", "Target: 2-hop"),
    ("هدف: ۳ پله", "Target: 3-hop"),
    ("Obfs: فعال", "Obfs: ON"),
    ("بروزرسانی رله‌ها", "Refresh Relays"),
    ("برای نمایش سلامت رله‌ها روی «بروزرسانی رله‌ها» کلیک کنید.", "Click \"Refresh Relays\" to view relay health."),
    ("واردکردن پل‌های مخفی (هر خط: host:port#64hexkey)", "Import private bridges (one per line: host:port#64hexkey)"),
    ("افزودن پل‌ها", "Add Bridges"),
    ("پزشک اتصال (Connection Doctor)", "Connection Doctor"),
    ("گزارش زنده خطاها و وضعیت همگام‌سازی شبکه — بدون نمایش کلید، رمز عبور یا متن پیام‌ها", "Live network diagnostics — zero keys, passwords, or message contents exposed"),
    ("هنوز ثبت نشده", "Not yet recorded"),
    ("تست اتصال", "Test Connection"),
    ("تست اتصال دستی ارسال شد", "Manual connection test sent"),
    ("در حال تست اتصال شبکه…", "Testing network connection…"),
    ("کپی گزارش تشخیصی", "Copy Diagnostics"),
    ("آخرین همگام‌سازی هر ترکر:", "Last sync per tracker:"),
    ("هنوز خطا یا رویداد تشخیصی ثبت نشده است.", "No diagnostic events or errors recorded yet."),
    ("معماری امنیتی v33", "Security Architecture"),
    ("حالت Ghost و Hive Relay به صورت اجباری و همیشگی فعال هستند", "Ghost and Hive Relay modes are always enforced"),
    ("Ghost: IP جدا از هویت", "Ghost: IP decoupled from identity"),
    ("Hive: رله اجباری ناشناس", "Hive: Mandatory anonymous relay"),
    ("رمز تحت فشار فعال", "Duress Password Active"),
    ("رمز تحت فشار (Duress Password)", "Duress Password"),
    ("در صورت ورود با این رمز، یک حساب قلابی بی‌خطر و طبیعی باز می‌شود", "Unlocking with this password opens a harmless decoy account"),
    ("حداقل ۴ کاراکتر…", "Min 4 characters…"),
    ("ثبت رمز تحت فشار", "Save Duress Password"),
    ("حذف رمز تحت فشار", "Remove Duress Password"),
    ("پاک‌سازی اضطراری (Panic Wipe)", "Emergency Panic Wipe"),
    ("تمام کلیدها، پیام‌ها، فایل‌های دانلودشده و تنظیمات را فوراً نابود می‌کند", "Immediately destroys all keys, messages, media, and settings"),
    ("پاک‌سازی کامل داده‌ها…", "Wipe All Data…"),
    ("هشدار: این عملیات غیرقابل بازگشت است و برنامه بسته می‌شود!", "Warning: irreversible action; the app will close immediately!"),
    ("تأیید و نابودی فوری", "Confirm & Destroy Now"),
    ("حریم خصوصی پیام‌رسانی", "Messaging Privacy"),
    ("کنترل ارسال رسید خوانده‌شدن و وضعیت در حال نوشتن", "Control read receipts and typing indicators"),
    ("ارسال رسید خوانده‌شدن پیام‌ها (تیک دوم)", "Send read receipts (double check)"),
    ("نمایش وضعیت «در حال نوشتن…» برای مخاطب", "Share typing indicator with contacts"),
    ("قفل خودکار جلسه (Auto-Lock)", "Auto-Lock Session"),
    ("در صورت عدم فعالیت، نشست به‌صورت خودکار قفل می‌شود و نیاز به رمز دارد", "Automatically lock the session after inactivity"),
    ("زمان قفل خودکار تنظیم شد", "Auto-lock timer updated"),
    ("قفل فوری برنامه", "Lock Now"),
    ("مدیریت گاوصندوق مدیا (Vault Storage)", "Encrypted Media Vault Storage"),
    ("تمامی تصاویر، ویدیوها و ویس‌ها با فرمت رمزنگاری‌شده SHDM روی دیسک ذخیره می‌شوند", "All images, videos, and voice notes are stored encrypted as .shdm on disk"),
    ("بروزرسانی آمار", "Refresh Stats"),
    ("پاک‌سازی خودکار فایل‌های قدیمی:", "Auto-cleanup older than:"),
    ("پاک‌سازی امن (Shred) فایل‌های مدیا", "Securely Shred Media Files"),
    ("تمام فایل‌های .shdm با صفر بازنویسی و حذف می‌شوند (پیام‌های متنی باقی می‌مانند).", "All .shdm files are overwritten with zeros and deleted (text messages remain)."),
    ("تأیید و پاک‌سازی امن", "Confirm Secure Shred"),
    ("رمز عبور طعمه (Decoy Password)", "Decoy Password"),
    ("ورود با این رمز یک جلسه کاملاً خالی و بی‌خطر باز می‌کند و به گاوصندوق اصلی دست نمی‌زند", "Opens an empty harmless session without touching the real vault"),
    ("وضعیت: فعال", "Status: Active"),
    ("وضعیت: تنظیم نشده", "Status: Not set"),
    ("رمز طعمه جدید (حداقل ۴ کاراکتر)", "New decoy password (min 4 chars)"),
    ("ذخیره رمز طعمه", "Save Decoy Password"),
    ("پشتیبان‌گیری و بازیابی رمزنگاری‌شده (.shdbak)", "Encrypted Backup & Restore (.shdbak)"),
    ("ذخیره وضعیت و مدیای رمزنگاری‌شده در یک فایل محافظت‌شده با scrypt + ChaCha20-Poly1305", "Export state and encrypted media protected with scrypt + ChaCha20-Poly1305"),
    ("رمز عبور فایل بکاپ", "Backup password"),
    ("ساخت بکاپ (.shdbak)", "Create Backup (.shdbak)"),
    ("رمز بکاپ برای بازیابی", "Backup password for restore"),
    ("بازیابی از فایل…", "Restore from File…"),
    ("ابتدا رمز فایل بکاپ را وارد کنید", "Enter the backup password first"),
    ("حالت مخفی و حریم خصوصی اعلان‌ها (Stealth Mode)", "Stealth Mode & Notification Privacy"),
    ("مخفی‌سازی پیش‌نمایش پیام‌ها در اعلان‌ها و قفل خودکار هنگام کوچک‌کردن پنجره", "Hide notification previews and auto-lock when minimized"),
    ("مخفی‌کردن پیش‌نمایش نام و متن پیام در اعلان‌ها", "Hide sender name and message previews in notifications"),
    ("قفل خودکار برنامه هنگام کوچک‌کردن پنجره", "Auto-lock app when window is minimized"),
    ("شب عمیق", "Deep Night"),
    ("الگوی مینیمال", "Minimal Pattern"),
    ("حالت ناشناس (مخفی از فهرست عمومی)", "Unlisted mode (hide from public directory)"),
    ("عملکرد به‌عنوان بریج برای دیگران", "Act as a bridge for other peers"),
    ("استفاده از بریج‌های پیش‌فرض", "Use default bridges"),
    ("ترافیک پوششی ثابت (Cover Traffic)", "Constant cover traffic"),
    ("رله دوگام (Two-Hop Onion)", "Two-hop onion relay"),
    ("استتار پروتکل به شکل TLS", "TLS protocol camouflage"),
    ("همگام‌سازی شبکه‌ای (Mesh)", "Mesh synchronization"),
    ("حالت فقط رم (بدون ذخیره روی دیسک)", "RAM-only mode (no disk writes)"),
    ("پیش‌تنظیم روزنامه‌نگار (حداکثر امنیت)", "Journalist preset (maximum security)"),
    ("کلیک کنید تا عکس پروفایل انتخاب شود", "Click to choose profile photo"),
    ("Duress آماده", "Duress Ready"),
    ("بیوگرافی تنظیم نشده است — از فرم زیر پروفایل خود را کامل کنید", "No bio set — complete your profile below"),
    ("اشتراک‌گذاری فقط از طریق کارت معرفی انجام می‌شود", "Share identity only via intro card"),
    ("هویت و استودیو پروفایل کاربر", "Identity & Profile Studio"),
    ("نام، بیوگرافی و آواتار شما برای مخاطبین همگام‌سازی می‌شود", "Your name, bio, and avatar sync with your contacts"),
    ("نام نمایشی (حداکثر ۴۰ کاراکتر)", "Display name (max 40 chars)"),
    ("نام شما…", "Your name…"),
    ("بیوگرافی (حداکثر ۲۰۰ کاراکتر)", "Bio (max 200 chars)"),
    ("درباره من…", "About me…"),
    ("ذخیره پروفایل", "Save Profile"),
    ("کارت معرفی (Intro Card)", "Intro Card"),
    ("این کارت رمزنگاری‌شده را برای دوستانی بفرستید که می‌خواهید با شما گفتگو کنند", "Send this encrypted card to friends you want to chat with"),
    ("کپی کارت معرفی", "Copy Intro Card"),
    ("کارت معرفی کپی شد", "Intro card copied"),
    ("ساخت کارت جدید (چرخش کلید)", "Generate New Card (Rotate Key)"),
    ("هیچ شناسه خامی نمایش داده نمی‌شود تا هویت شما قابل ردیابی نباشد.", "Raw user IDs are never shown in the UI to protect your privacy."),
    // Command Palette (Ctrl+K)
    ("دسترسی سریع (Ctrl+K)", "Quick Actions (Ctrl+K)"),
    ("جستجوی سریع گفتگو، مخاطب، کانال یا صفحه…", "Search chats, contacts, channels, or pages…"),
    ("Enter انتخاب  ·  Esc بستن", "Enter select  ·  Esc close"),
    ("صفحه گفتگوها", "Chats page"),
    ("صفحه مخاطبین", "Contacts page"),
    ("صفحه گروه‌ها", "Groups page"),
    ("صفحه کانال‌ها", "Channels page"),
    ("صفحه شبکه و ترکرها", "Network & Trackers page"),
    ("صفحه امنیت و قفل خودکار", "Security & Auto-Lock page"),
    ("صفحه تنظیمات", "Settings page"),
    ("صفحه پروفایل کاربری", "Profile page"),
    ("موردی یافت نشد", "No matches found"),
    ("عبارت دیگری را جستجو کنید", "Try a different search term"),
    // Voice recorder & player
    ("میکروفون پیدا نشد یا دسترسی رد شد: زمان پاسخ به پایان رسید", "Microphone not found or permission denied: timed out"),
    ("میکروفون پیدا نشد یا دسترسی رد شد: دستگاه ورودی صوتی یافت نشد", "Microphone not found or permission denied: no input device found"),
    ("خطا در ذخیره فایل صوتی: زمان پایان یافت", "Error saving voice note: timed out"),
    ("ضبط‌کننده در دسترس نیست", "Voice recorder unavailable"),
    ("خطا در خواندن بافر صدا", "Error reading audio buffer"),
    ("پیام صوتی خیلی کوتاه است (حداقل ۰.۲۵ ثانیه)", "Voice note too short (minimum 0.25s)"),
    ("فایل صوتی خالی است", "Voice note file is empty"),
    ("خروجی صدا (اسپیکر/هدفون) یافت نشد", "No audio output device found"),
    ("فرمت خروجی صوتی سیستم پشتیبانی نمی‌شود", "Unsupported system audio output format"),
    ("زمان راه‌اندازی پخش‌کننده صدا به پایان رسید", "Audio player initialization timed out"),
    ("این فایل صوتی در فرمت استاندارد WAV نیست", "Audio file is not a valid WAV"),
    ("داده صوتی (data chunk) در فایل WAV یافت نشد", "Audio data chunk not found in WAV file"),
    ("نرخ نمونه‌برداری فایل WAV نامعتبر است", "Invalid WAV sample rate"),
];
