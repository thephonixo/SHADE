# S.H.A.D.E Cloudflare Worker Tracker

Choose whichever deployment option you prefer:

| File | Method | Storage | Best for |
|------|--------|---------|----------|
| **`worker_dashboard.js`** | Paste/upload in Cloudflare Dashboard (no CLI!) | `SHADE_KV` (optional) or In-Memory fallback | Fastest 3-step setup, zero migrations |
| `worker.js` + `wrangler.toml` | `wrangler deploy` CLI | Durable Object (`ShadeTrackerDO`) | Strongest consistency at scale |

---

## Option A: 3-Step Dashboard Upload (No CLI — `worker_dashboard.js`)

### English
1. **Paste `worker_dashboard.js`**: In Cloudflare Dashboard → **Workers & Pages → Create Worker → Edit code**, replace the editor content with `cloudflare-worker/worker_dashboard.js`.
2. **Set `ADMIN_TOKEN` (and optional `SHADE_KV`)**: Change `DEFAULT_ADMIN_TOKEN` at the top of the file **or** add a Secret named `ADMIN_TOKEN` in **Settings → Variables & Secrets**. For persistent storage across restarts, bind a KV namespace named `SHADE_KV` in **Settings → Bindings** (without it, the Worker still works immediately in memory).
3. **Deploy & copy tracker code**: Click **Deploy**, open `https://<your-worker>.workers.dev/panel`, copy `https://<your-worker>.workers.dev#<64-hex-key>`, and paste it into S.H.A.D.E → **Settings → تنظیمات متفرقه — ترکر کاستوم**.

### فارسی
1. **قرار دادن کد `worker_dashboard.js`**: در داشبورد Cloudflare به مسیر **Workers & Pages ← Create Worker ← Edit code** بروید و کل محتوای فایل `cloudflare-worker/worker_dashboard.js` را پیست کنید.
2. **تنظیم `ADMIN_TOKEN` (و اختیاری `SHADE_KV`)**: مقدار `DEFAULT_ADMIN_TOKEN` بالای فایل را عوض کنید **یا** در **Settings ← Variables & Secrets** یک Secret به نام `ADMIN_TOKEN` بسازید. برای ذخیره دائمی داده‌ها، یک KV Namespace با نام دقیق `SHADE_KV` در **Settings ← Bindings** متصل کنید (بدون KV هم بلافاصله به‌صورت In-Memory کار می‌کند).
3. **انتشار و کپی کد ترکر**: روی **Deploy** بزنید، آدرس `https://<your-worker>.workers.dev/panel` را باز کنید، کد `https://<your-worker>.workers.dev#<64-hex-key>` را کپی کنید و در برنامه S.H.A.D.E ← **تنظیمات ← تنظیمات متفرقه — ترکر کاستوم** قرار دهید.

---

## Option B: Wrangler CLI + Durable Object (`worker.js` + `wrangler.toml`)

```bash
npm install -g wrangler
wrangler login
cd cloudflare-worker
wrangler secret put ADMIN_TOKEN
wrangler deploy
```

`wrangler.toml` uses `new_sqlite_classes = ["ShadeTrackerDO"]` for Cloudflare Workers Free plan compatibility. Open `https://<your-worker>.workers.dev/panel` to copy the tracker code.

### RPC Notes
- Supports `POST /api/rpc` (and `POST /`) for `ping`, `whoami`, `peers`, `put`, `fetch` (Ed25519 signature + replay cache), `put_chunk`, `get_chunk`, `chan_put`, `chan_get`, `chan_meta`, and HTTPS `proxy` (with loop protection).
- Raw TCP proxy and `onion` unsealing return clean non-crashing JSON errors on Workers.
- The admin panel displays only aggregate stats, peer summaries, and public channel metadata—never private keys or decrypted message contents.
