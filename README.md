<div align="center">
  <img src="docs/assets/shade-logo.png" alt="S.H.A.D.E Logo" width="136" />
  <h1>S.H.A.D.E</h1>
  <p><strong>Decentralized, end-to-end encrypted desktop messenger in pure Rust</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Rust-Pure%20Desktop%20Client-orange?logo=rust" alt="Rust" />
    <img src="https://img.shields.io/badge/UI-egui%200.29-7c5cff" alt="egui 0.29" />
    <img src="https://img.shields.io/badge/License-MIT-22c55e" alt="MIT License" />
    <img src="https://img.shields.io/badge/Status-Alpha-f59e0b" alt="Status: Alpha" />
    <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS-38bdf8" alt="Platforms" />
  </p>
  <p>
    <a href="#english"><strong>English</strong></a> &nbsp;|&nbsp; <a href="#فارسی"><strong>فارسی</strong></a>
  </p>
</div>

<div align="center">
  <img src="docs/screenshots/app.png" alt="S.H.A.D.E Desktop Screenshot" width="900" />
</div>

## Languages & Tech Stack

<p>
  <img src="https://img.shields.io/badge/Rust-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
  <img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/JavaScript%20(ES%20Modules)-F7DF1E?style=flat-square&logo=javascript&logoColor=black" alt="JavaScript" />
  <img src="https://img.shields.io/badge/HTML5%20%2F%20CSS3-E34F26?style=flat-square&logo=html5&logoColor=white" alt="HTML/CSS" />
  <img src="https://img.shields.io/badge/Shell%20%2F%20Batch-4EAA25?style=flat-square&logo=gnu-bash&logoColor=white" alt="Shell / Batch" />
</p>

- **Rust** — `rust-client/` desktop app (`eframe`/`egui 0.29`, `tokio`, `rustls`, `cpal 0.15`) & `rust-tracker/` server
- **Python** — `shade/` & `run_tracker.py` reference tracker + CLI
- **JavaScript (ES Modules)** — `cloudflare-worker/worker.js` (Durable Object) & `worker_dashboard.js` (single-file Dashboard paste)
- **HTML / CSS** — embedded Obsidian admin web panels in `rust-tracker/` & `cloudflare-worker/`
- **Shell / Batch** — `.bat` / `.sh` quick launchers & GitHub publish helpers

---

<a id="english"></a>
## English

### Identity & Core Model
**S.H.A.D.E** (`v1.02`) is a pure-Rust (`eframe`/`egui 0.29`) desktop E2EE messenger paired with self-hostable trackers. Contacts connect strictly via opaque **`shade1:...`** intro cards — raw cryptographic user IDs remain internal and are hidden from UI views. You can create an account or unlock and **enter the app immediately with zero tracker configured**, then add TCP (`host:port#64hex`) or HTTPS Worker (`https://...#64hex`) trackers anytime from **Network & Trackers** or **Settings → Custom Tracker** (persisted across restarts and Lock/Unlock).

### Real Crypto & Media Privacy
- **Protocols in code**: `X3DH`, `Double Ratchet`, `Sealed Sender`, `Noise_XX_25519_ChaChaPoly_SHA256`, and nested onion envelopes (`x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `scrypt`, `rustls 0.23`).
- **Encrypted Media Vault (`.shdm`)**: Media files are stored encrypted at rest with ChaCha20-Poly1305 under opaque `<sha256>.shdm` names using an HKDF-derived in-memory key zeroized on lock/exit.
- **Automatic EXIF/GPS Stripping**: Outbound static images (PNG/JPEG/WebP/BMP) are decoded and re-encoded via pure Rust (`image 0.25`) before chunk hashing and encryption.
- **Temp Media Shredding**: Plaintext temp files opened externally are zero-overwritten (up to `32 MiB`) before unlinking on Lock/exit.

### Implemented Features
- **Messaging**: Direct chats, groups (pending invites with explicit **Accept & Join** / **Decline** — never silently auto-joined), and channels (invite codes & key rotation, no comment threads).
- **Rich Experience**: Media gallery, pinned messages, multi-select & forward, View-Once media, keyboard shortcuts (`Ctrl+K`, `Ctrl+F`, `Ctrl+L`, `Esc`), animated spinning arc for pending messages, **Connection Doctor**, and **Per-Chat Security Inspector** (manual QR Safety Number verification, preset + custom TTL timers, notification privacy).
- **Pure-Rust Voice Notes**: Live microphone recording and in-app WAV playback via `cpal 0.15` (pause, resume, seek, speed control).
- **Account Safety**: Secondary **decoy password** (`decoy.cfg`) and encrypted **`.shdbak` backup/restore**.
- **Bilingual UI (`v1.02`)**: Persistent **Persian / English (`فارسی` / `English`)** switcher on both the Login/Register screen and Settings (`lang.txt` + `settings.json`).

### Routing & Trackers
- **Fast Client Routing**: Instant `tokio::sync::Notify` (`outbox_notify`) wakeup on send, **1/2/3-hop** onion routing, CSPRNG **random relay order** per message, 1-hop fallback toggle, optional send jitter, **2s** per-relay timeout, and fast direct-tracker fallback.
- **Rust Tracker (`rust-tracker/`)**: Noise XX tracker with default-ON admin web panel on `127.0.0.1:7788` (printed token or `--admin-pass` / `SHADE_ADMIN_PASS`), plus `--no-panel` headless mode.
- **Python Reference Tracker (`run_tracker.py` / `shade/`)**: Full reference server, CLI, DHT/LSD/NAT helpers, and local web UI.
- **Blind Zero-Metadata Cloudflare Workers (`cloudflare-worker/`)**: `worker.js` (Durable Object + `wrangler.toml`) and `worker_dashboard.js` (single-file Dashboard paste, optional `SHADE_KV` / in-memory fallback). Neither reads client IPs, `User-Agent`, or `request.cf`, and `/panel` exposes zero peer, channel, or mailbox lists.

### Quick Start
```bash
# 1. Desktop client
cd rust-client && cargo build --release

# 2. Rust tracker (admin panel ON by default; pass --no-panel for headless)
cd rust-tracker && cargo build --release && ./target/release/shade-tracker

# 3. Python reference tracker
python3 run_tracker.py

# 4. Cloudflare Worker (Wrangler CLI / Durable Object)
cd cloudflare-worker && wrangler login && wrangler secret put ADMIN_TOKEN && wrangler deploy
```
*(Or paste `cloudflare-worker/worker_dashboard.js` directly into Cloudflare Workers Dashboard — see `cloudflare-worker/README.md`.)*

### Security Notice
S.H.A.D.E is **alpha software** and has **not** undergone an independent third-party cryptographic audit. Do not rely on it for life-critical or high-stakes operational security. Note: TCP trackers are authenticated inside Noise XX, while HTTPS Worker RPC certificate pinning against a root store is planned for a future release (currently `WorkerCertVerifier` accepts any TLS certificate). See [`SECURITY.md`](SECURITY.md) for responsible disclosure.

### Creator & License
- **GitHub**: [github.com/thephonixo/SHADE](https://github.com/thephonixo/SHADE)
- **X (Twitter)**: [x.com/thephonixo](https://x.com/thephonixo)
- **License**: [MIT](LICENSE)

---


### What's New in v1.02
- **Live Path Visualizer (`ui/chats.rs`, `core/node.rs`):** Subtle glass route strip showing anonymized hop status (`You ──●──▶ Tracker` or `You ──●──▶ Relay 1 ──●──▶ Relay 2 ──●──▶ Tracker`) with zero raw IDs or IPs.
- **Drag-and-Drop Glass Overlay (`ui/chats.rs`):** Translucent border overlay when dragging files over an active chat; dropped files route directly through `send_file_ex`.
- **3-Theme Selector (`theme.rs`, `ui/pages.rs`):** Persisted **Obsidian Purple**, **Midnight Blue**, and **OLED Black** (`#000000`) themes applied immediately.
- **Live Voice Waveform & Optional Voice Scrambler (`voice.rs`, `ui/chats.rs`):** Rolling RMS amplitude bars during recording plus optional pure-Rust granular pitch-shift DSP pass (`~1.26x`) on PCM16 WAV buffers.
- **Windows Anti-Screenshot & Stealth Notifications (`main.rs`, `state.rs`):** Win32 `SetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE = 0x11`, zero new crates; safe no-op on Linux/macOS) and neutral-text stealth toasts (`"New event"`).
- **Image Compression & Offline LAN Mode (`core/media_vault.rs`, `core/node.rs`):** Persisted `Original` / `Balanced (1600px, q80)` / `Lite (960px, q60)` image compression before EXIF stripping, plus `LAN-Only` mode suppressing external tracker RPCs.
- **Architecture Roadmap ([`ARCHITECTURE_ROADMAP.md`](ARCHITECTURE_ROADMAP.md)):** Phased design for SimpleX-style dual unidirectional queues and `OpenMLS` (RFC 9420) migration (OHTTP / RFC 9458 intentionally excluded).

### Previous Highlights (v1.01)
- **Verified HTTPS TLS Root Store & Routing Controls:** Pure-Rust `webpki-roots` (`rustls 0.23`, zero CMake/NASM) in `http_tracker.rs`; per-chat routing mode override (`Global Default` / `Tracker First` / `Relays Only`) in the Security Inspector; and tracker owner `allow_direct` / `--relays-only` toggle on `rust-tracker` and Cloudflare Workers.
- **Persistent Connection Pools & Pre-warming:** Conditional Noise XX pre-warm after unlock **only** in `tracker_first` mode (`20s` idle pool, `16` max, `TCP_NODELAY`), plus verified HTTPS keep-alive pooling (`20s` idle, `8` max, full retry on EOF/parse error).
- **Adaptive Transfers & Caching:** `128 KiB` sequential chunks in `relays_only`; `512 KiB` chunks for files > 2 MiB on TCP trackers (`256 KiB - 64 B` on HTTPS Workers/smaller files) with **6×** parallel `JoinSet` batching; `32 MiB` bounded ciphertext-only tracker hot chunk cache; `16 MiB` / `32`-item zeroized client `.shdm` LRU cache with background prefetch; and live `done/total` download progress.
- **Optimistic UI & Protocol Reliability:** Instant pending message bubbles (`0ms` perceived latency), deterministic simultaneous X3DH session init tie-breaker, atomic receive-ratchet save on `poll()`, and [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md) (`--locked --release` + SHA-256).

<a id="فارسی"></a>
<div dir="rtl">

## فارسی

### هویت و مدل اصلی
**S.H.A.D.E** (نسخه‌ی `v1.02`) یک پیام‌رسان دسکتاپ رمزگذاری‌شده‌ی سرتاسری (E2EE) با زبان خالص Rust (`eframe`/`egui 0.29`) است که با ترکرهای خودمیزبان کار می‌کند. ارتباط فقط از طریق **کارت معرفی `shade1:...`** برقرار می‌شود و شناسه‌ی خام رمزنگاری‌شده هرگز در رابط کاربری نمایش داده نمی‌شود. می‌توانید **بدون تنظیم هیچ ترکری** حساب بسازید و وارد برنامه شوید و هر زمان خواستید ترکر TCP (`host:port#64hex`) یا ترکر HTTPS Worker (`https://...#64hex`) را از بخش **شبکه و ترکرها** یا **تنظیمات ← تنظیمات متفرقه — ترکر کاستوم** اضافه کنید (به‌صورت دائمی ذخیره می‌شود).

### رمزنگاری واقعی و حریم خصوصی رسانه
- **پروتکل‌های پیاده‌سازی‌شده**: `X3DH`، `Double Ratchet`، `Sealed Sender`، `Noise_XX_25519_ChaChaPoly_SHA256` و پاکت‌های پیازی تودرتو (`x25519-dalek`، `ed25519-dalek`، `chacha20poly1305`، `hkdf`، `hmac`، `sha2`، `scrypt`، `rustls 0.23`).
- **خزانه‌ی رمزگذاری‌شده‌ی رسانه (`.shdm`)**: فایل‌ها روی دیسک با `ChaCha20-Poly1305` و نام غیرقابل‌تشخیص `<sha256>.shdm` ذخیره می‌شوند؛ کلید آن فقط در حافظه نگهداری شده و هنگام قفل یا خروج صفرسازی می‌شود.
- **حذف خودکار متادیتای EXIF/GPS**: تصاویر استاتیک ارسالی (PNG/JPEG/WebP/BMP) پیش از قطعه‌بندی و رمزنگاری با Rust خالص (`image 0.25`) بازرمزنگاری می‌شوند تا متادیتای دوربین و موقعیت مکانی پاک شود.
- **پاکسازی امن فایل‌های موقت**: فایل‌های موقت رمزگشایی‌شده برای باز کردن خارجی، هنگام قفل یا خروج تا سقف `32 MiB` با صفر بازنویسی و سپس حذف می‌شوند.

### امکانات پیاده‌سازی‌شده
- **پیام‌رسانی**: چت مستقیم، گروه (دعوت‌نامه‌ها در حالت انتظار می‌مانند و فقط با کلیک صریح **قبول و عضویت** یا **رد دعوت** پردازش می‌شوند) و کانال (کد دعوت و چرخش کلید، بدون کامنت زیر پست).
- **ابزارهای کاربردی**: گالری رسانه، پین پیام، انتخاب چندتایی و فوروارد، پیام یک‌بارمصرف (View-Once)، میانبرهای صفحه‌کلید (`Ctrl+K`، `Ctrl+F`، `Ctrl+L`، `Esc`)، نشانگر چرخان انیمیشنی در حال ارسال، **پزشک اتصال** و **بخش امنیت اختصاصی هر چت** (تأیید دستی QR Safety Number، تایمر خودتخریب دستی و آماده، تنظیم حریم خصوصی اعلان‌ها).
- **ویس خالص Rust**: ضبط زنده از میکروفون و پخش درون‌برنامه‌ای WAV با `cpal 0.15` (توقف، ادامه، جابه‌جایی زمان، سرعت پخش).
- **امنیت حساب**: **رمز فریب (Decoy Password)** (`decoy.cfg`) و **بکاپ/بازیابی رمزگذاری‌شده (`.shdbak`)**.
- **دوزبانه (`v1.02`)**: دکمه‌ی تغییر زبان دائمی **فارسی / English** هم در صفحه ورود/ثبت‌نام و هم در تنظیمات (`lang.txt` و `settings.json`).

### مسیریابی و ترکرها
- **مسیریابی سریع**: بیدارباش فوری صف ارسال با `tokio::sync::Notify` (`outbox_notify`)، انتخاب **۱ / ۲ / ۳ پله‌ای** پیازی، ترتیب تصادفی رله‌ها در هر پیام با CSPRNG، کلید اجازه‌ی مسیر تک‌پله‌ای، تأخیر تصادفی اختیاری (Jitter)، تایم‌اوت **۲ ثانیه‌ای** برای هر رله و fallback سریع مستقیم به ترکر.
- **ترکر Rust (`rust-tracker/`)**: ترکر Noise XX با پنل وب مدیریت فعال به‌صورت پیش‌فرض روی `127.0.0.1:7788` (چاپ توکن در شروع یا `--admin-pass` / `SHADE_ADMIN_PASS`) و پرچم `--no-panel` برای اجرای بدون پنل.
- **ترکر مرجع Python (`run_tracker.py` / `shade/`)**: سرور مرجع، CLI و رابط وب محلی.
- **Cloudflare Worker کور و بدون متادیتا (`cloudflare-worker/`)**: `worker.js` (مبتنی بر Durable Object) و `worker_dashboard.js` (تک‌فایل آماده پیست در داشبورد Cloudflare با پشتیبانی اختیاری `SHADE_KV` یا حافظه). هیچ‌یک IP، `User-Agent` یا `request.cf` را نمی‌خوانند و پنل `/panel` هیچ فهرستی از همتاها، کانال‌ها یا صندوق‌ها نمایش نمی‌دهد.

### شروع سریع
</div>

```bash
# 1. کلاینت دسکتاپ
cd rust-client && cargo build --release

# 2. ترکر Rust (پنل مدیریت پیش‌فرض روشن است؛ برای اجرای بدون پنل از --no-panel استفاده کنید)
cd rust-tracker && cargo build --release && ./target/release/shade-tracker

# 3. ترکر مرجع Python
python3 run_tracker.py

# 4. Cloudflare Worker (روش Wrangler CLI / Durable Object)
cd cloudflare-worker && wrangler login && wrangler secret put ADMIN_TOKEN && wrangler deploy
```

<div dir="rtl">

### هشدار امنیتی
**S.H.A.D.E** یک نرم‌افزار **آلفا** است و هنوز توسط هیچ شرکت مستقل امنیت رمزنگاری ممیزی (audit) نشده است. برای ارتباطات حساس یا حیاتی تنها به آن تکیه نکنید. توجه: ترکرهای TCP درون تونل Noise XX احراز هویت می‌شوند، اما اضافه شدن root store برای تأیید گواهی TLS در Workerهای HTTPS در نسخه‌های بعدی برنامه‌ریزی شده است (فعلاً `WorkerCertVerifier` هر گواهی را می‌پذیرد). برای گزارش مسئولانه آسیب‌پذیری‌ها [`SECURITY.md`](SECURITY.md) را ببینید.

### سازنده و لایسنس
- **گیتهاب**: [github.com/thephonixo/SHADE](https://github.com/thephonixo/SHADE)
- **شبکه X (توییتر)**: [x.com/thephonixo](https://x.com/thephonixo)
- **لایسنس**: [MIT](LICENSE)


### تازه‌های نسخه v1.02
- **نمایشگر زنده مسیر (`ui/chats.rs`, `core/node.rs`):** نوار شیشه‌ای مسیر ناشناس پیام (`شما ──●──▶ ترکر` یا `شما ──●──▶ Relay 1 ──●──▶ ترکر`) بدون نمایش هیچ شناسه خام یا IP.
- **کشیدن و رها کردن فایل با پوشش شیشه‌ای (`ui/chats.rs`):** قاب شفاف هنگام کشیدن فایل روی چت فعال و ارسال مستقیم از طریق `send_file_ex`.
- **انتخابگر ۳ تم (`theme.rs`, `ui/pages.rs`):** تم‌های **بنفش آبسیدین**، **آبی نیمه‌شب** و **مشکی خالص OLED** (`#000000`) با اعمال فوری و ذخیره دائمی.
- **موج زنده صدا و تغییر صدای اختیاری (`voice.rs`, `ui/chats.rs`):** نوارهای زنده دامنه صوتی هنگام ضبط و گزینه `Voice Scrambler` خالص Rust (`~1.26x`) روی WAV.
- **ضد اسکرین‌شات ویندوز و اعلان مخفی (`main.rs`, `state.rs`):** فراخوانی مستقیم Win32 `SetWindowDisplayAffinity` (بدون crate اضافی؛ غیرفعال امن روی لینوکس/مک) و اعلان‌های خنثی بدون پیش‌نمایش و نام.
- **فشرده‌سازی تصویر و حالت آفلاین LAN (`core/media_vault.rs`, `core/node.rs`):** انتخاب کیفیت `اصلی` / `متعادل (1600px)` / `کم‌حجم (960px)` پیش از حذف EXIF و حالت `فقط LAN`.
- **نقشه راه معماری ([`ARCHITECTURE_ROADMAP.md`](ARCHITECTURE_ROADMAP.md)):** طراحی مرحله‌ای صف‌های یک‌طرفه SimpleX و `OpenMLS` (RFC 9420).

### تازه‌های نسخه v1.01
- **تأیید واقعی TLS و کنترل مسیریابی:** استفاده از `webpki-roots` خالص Rust (`rustls 0.23` بدون CMake/NASM) در `http_tracker.rs`؛ انتخاب مستقل حالت مسیریابی برای هر گفتگو (`پیش‌فرض سراسری` / `ابتدا ترکر` / `فقط رله‌ها`) در بخش امنیت؛ و کلید `allow_direct` / `--relays-only` برای مالک ترکر در `rust-tracker` و Cloudflare Workers.
- **استخر اتصال پایدار و پیش‌گرم‌سازی شرطی:** پیش‌گرم‌سازی Noise XX پس از باز کردن قفل **فقط** در حالت `tracker_first` (۲۰ ثانیه بیکاری، حداکثر ۱۶ اتصال، `TCP_NODELAY`) و استخر keep-alive تأییدشده HTTPS (۲۰ ثانیه بیکاری، حداکثر ۸ اتصال، تلاش مجدد امن در صورت EOF/خطا).
- **انتقال تطبیقی و کش چندلایه:** تکه‌های `128 KiB` ترتیبی در `relays_only`؛ تکه‌های `512 KiB` برای فایل‌های بزرگ‌تر از ۲ MiB روی ترکرهای TCP (`256 KiB - 64 B` روی Workerهای HTTPS و فایل‌های کوچک‌تر) با پردازش موازی **۶تایی** `JoinSet`؛ کش رم داغ **۳۲ MiB** فقط برای تکه‌های رمزنگاری‌شده در ترکر؛ کش رم صفرشونده `16 MiB` / `32` آیتم `.shdm` در کلاینت با پیش‌بارگذاری پس‌زمینه؛ و نمایش زنده درصد دانلود.
- **رابط کاربری خوش‌بینانه و پایداری پروتکل:** نمایش فوری پیام‌های ارسالی (`0ms` تأخیر ظاهری)، حل تداخل هم‌زمان X3DH با tie-breaker قطعی، ذخیره اتمیک Double Ratchet پس از دریافت پیام در `poll()` و راهنمای [`REPRODUCIBLE_BUILDS.md`](REPRODUCIBLE_BUILDS.md).

</div>
