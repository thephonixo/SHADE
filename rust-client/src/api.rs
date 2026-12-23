use crate::core::crypto::{make_profile, now_ts};
use crate::core::node::{
    data_dir, parse_trackers, read_bundled_or_here, save_settings, Node,
    EMBEDDED_DEFAULT_TRACKERS,
};
use eframe::egui;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::sync::Mutex;

pub enum ApiCmd {
    CheckStatus,
    Unlock { password: String, tracker: String },
    Lock,
    SafeWipe,
    RefreshAll { selected_chat: String },
    RefreshMessages { chat: String },
    Post {
        endpoint: String,
        body: Value,
        refresh_chat: String,
        tag: String,
    },
    GetSafety { chat: String },
    SearchChat { chat: String, query: String },
    UploadFile { chat: String, path: PathBuf, view_once: bool },
    DownloadFile { sha: String, chat: String },
    MarkRead { chat: String, upto: i64 },
    Typing { chat: String },
    RefreshVaultStats,
    ShredVault,
    CleanupVault { days: u64 },
    ImportBridges { text: String },
    RefreshRelayHub,
    SetDecoyPassword { password: String },
    ClearDecoyPassword,
    ExportBackup { password: String, path: PathBuf },
    RestoreBackup { password: String, path: PathBuf },
}

pub enum ApiEvent {
    Status {
        backend_ready: bool,
        unlocked: bool,
        is_new: bool,
        need_tracker: bool,
    },
    Unlocked(Result<(), String>),
    MediaKey([u8; 32]),
    Refreshed {
        chats: Option<Vec<Value>>,
        messages: Option<(String, Vec<Value>)>,
        trackers: Option<Vec<Value>>,
        me: Option<Value>,
        settings: Option<Value>,
        settings_info: Option<Value>,
    },
    Messages(String, Vec<Value>),
    ActionResult {
        tag: String,
        result: Result<Value, String>,
    },
    SafetyNumber(Result<String, String>),
    SearchResults(Result<Vec<Value>, String>),
    FileDownloaded(Result<String, String>),
    DecoyUnlocked,
    VaultStats { count: usize, bytes: u64 },
    RelayHub(Vec<Value>),
    BackupResult { is_restore: bool, result: Result<String, String> },
    V47Notice { msg: String, is_err: bool },
}

pub struct ApiBridge {
    tx: Sender<ApiCmd>,
    rx: Receiver<ApiEvent>,
}

impl ApiBridge {
    pub fn spawn(ctx: egui::Context) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<ApiCmd>();
        let (ev_tx, ev_rx) = mpsc::channel::<ApiEvent>();

        thread::Builder::new()
            .name("shade-core-worker".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .worker_threads(4)
                    .build()
                    .expect("tokio runtime");

                let mut node_arc: Option<Arc<Mutex<Node>>> = None;
                let mut bg_task: Option<tokio::task::JoinHandle<()>> = None;
                let outbox_notify = Arc::new(tokio::sync::Notify::new());

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        ApiCmd::CheckStatus => {
                            let dd = data_dir();
                            let state_exists = dd.join("shade.state").exists();
                            let def_txt = read_bundled_or_here(
                                "default_tracker.txt",
                                EMBEDDED_DEFAULT_TRACKERS,
                            );
                            let (_def_tr, _) = parse_trackers(&def_txt);
                            let ev = ApiEvent::Status {
                                backend_ready: true,
                                unlocked: node_arc.is_some(),
                                is_new: !state_exists,
                                need_tracker: false,
                            };
                            let _ = ev_tx.send(ev);
                        }
                        ApiCmd::Unlock { password, tracker } => {
                            let dd = data_dir();
                            if crate::core::backup::verify_decoy_password(&dd, &password) {
                                node_arc = None;
                                if let Some(old_task) = bg_task.take() {
                                    old_task.abort();
                                }
                                let _ = ev_tx.send(ApiEvent::DecoyUnlocked);
                                ctx.request_repaint();
                                continue;
                            }
                            let tr_opt = if tracker.trim().is_empty() {
                                None
                            } else {
                                Some(tracker.trim())
                            };
                            let res = match Node::open(dd, &password, tr_opt) {
                                Ok(mut n) => {
                                    rt.block_on(n.start());
                                    let arc = Arc::new(Mutex::new(n));
                                    node_arc = Some(arc.clone());
                                    // Conditional Noise XX pre-warm (strictly skipped in `relays_only` mode).
                                    let pw_arc = arc.clone();
                                    rt.spawn(async move {
                                        let target = {
                                            let guard = pw_arc.lock().await;
                                            guard.prewarm_target()
                                        };
                                        if let Some((srv, wcfg)) = target {
                                            crate::core::wire::prewarm(&srv.0, srv.1, srv.2.as_deref(), &wcfg, 5).await;
                                        }
                                    });

                                    if let Some(old_task) = bg_task.take() {
                                        old_task.abort();
                                    }
                                    // Background poll + peer refresh loop
                                    let bg_arc = arc.clone();
                                    let bg_ctx = ctx.clone();
                                    let bg_notify = outbox_notify.clone();
                                    bg_task = Some(rt.spawn(async move {
                                        let mut tick_n: u64 = 0;
                                        loop {
                                            tokio::select! {
                                                _ = tokio::time::sleep(Duration::from_secs(4)) => {}
                                                _ = bg_notify.notified() => {}
                                            }
                                            tick_n += 1;
                                            {
                                                let mut guard = bg_arc.lock().await;
                                                guard.poll().await;
                                                if tick_n % 5 == 0 {
                                                    guard.refresh_peers().await;
                                                }
                                                if tick_n % 7 == 0 {
                                                    guard.sync_channels(false).await;
                                                }
                                            }
                                            bg_ctx.request_repaint();
                                        }
                                    }));
                                    let mk = rt.block_on(async {
                                        let guard = arc.lock().await;
                                        guard.media_key()
                                    });
                                    let _ = ev_tx.send(ApiEvent::MediaKey(mk));
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            };
                            let _ = ev_tx.send(ApiEvent::Unlocked(res));
                        }
                        ApiCmd::SafeWipe => {
                            if let Some(task) = bg_task.take() {
                                task.abort();
                            }
                            node_arc = None;
                            crate::core::media_vault::purge_all_temp_files();
                            let dd = data_dir();
                            for name in ["shade.state", "shade.state.bak", "shade.state.tmp"] {
                                let p = dd.join(name);
                                if p.exists() {
                                    let _ = std::fs::remove_file(p);
                                }
                            }
                            std::process::exit(0);
                        }
                        ApiCmd::Lock => {
                            if let Some(task) = bg_task.take() {
                                task.abort();
                            }
                            if let Some(arc) = node_arc.take() {
                                rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    if !n.store.ram_only {
                                        let _ = n.save();
                                        save_settings(&n.data_dir, &n.settings);
                                    }
                                });
                            }
                            crate::core::media_vault::purge_all_temp_files();
                            let dd = data_dir();
                            let state_exists = dd.join("shade.state").exists();
                            let def_txt = read_bundled_or_here(
                                "default_tracker.txt",
                                EMBEDDED_DEFAULT_TRACKERS,
                            );
                            let (_def_tr, _) = parse_trackers(&def_txt);
                            let _ = ev_tx.send(ApiEvent::Status {
                                backend_ready: true,
                                unlocked: false,
                                is_new: !state_exists,
                                need_tracker: false,
                            });
                        }
                        ApiCmd::RefreshAll { selected_chat } => {
                            if let Some(arc) = &node_arc {
                                let ev = rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    let chats = Some(n.chats_view());
                                    let messages = if !selected_chat.is_empty() {
                                        let m = n.messages_view(&selected_chat);
                                        Some((selected_chat.clone(), m))
                                    } else {
                                        None
                                    };
                                    let trackers = Some(n.tracker_info());
                                    let me = Some(n.me_view());
                                    let si = n.settings_info();
                                    ApiEvent::Refreshed {
                                        chats,
                                        messages,
                                        trackers,
                                        me,
                                        settings: Some(si["settings"].clone()),
                                        settings_info: Some(si["info"].clone()),
                                    }
                                });
                                let _ = ev_tx.send(ev);
                            }
                        }
                        ApiCmd::RefreshMessages { chat } => {
                            if let Some(arc) = &node_arc {
                                if !chat.is_empty() {
                                    let msgs = rt.block_on(async {
                                        let mut n = arc.lock().await;
                                        n.messages_view(&chat)
                                    });
                                    let _ = ev_tx.send(ApiEvent::Messages(chat, msgs));
                                }
                            }
                        }
                        ApiCmd::Post {
                            endpoint,
                            body,
                            refresh_chat,
                            tag,
                        } => {
                            let result = if let Some(arc) = &node_arc {
                                rt.block_on(handle_post(arc, &endpoint, &body))
                            } else {
                                Err("Locked.".into())
                            };
                            let ok = result.is_ok();
                            let _ = ev_tx.send(ApiEvent::ActionResult { tag, result });
                            if ok {
                                if endpoint == "/api/send" || endpoint == "/api/send_file" || endpoint == "/api/file" || endpoint == "/api/group_send" || endpoint == "/api/chan_post" {
                                    outbox_notify.notify_one();
                                }
                                if let Some(arc) = &node_arc {
                                    let ev = rt.block_on(async {
                                        let mut n = arc.lock().await;
                                        let chats = Some(n.chats_view());
                                        let messages = if !refresh_chat.is_empty() {
                                            let m = n.messages_view(&refresh_chat);
                                            Some((refresh_chat.clone(), m))
                                        } else {
                                            None
                                        };
                                        let trackers = Some(n.tracker_info());
                                        let me = Some(n.me_view());
                                        let si = n.settings_info();
                                        ApiEvent::Refreshed {
                                            chats,
                                            messages,
                                            trackers,
                                            me,
                                            settings: Some(si["settings"].clone()),
                                            settings_info: Some(si["info"].clone()),
                                        }
                                    });
                                    let _ = ev_tx.send(ev);
                                }
                            }
                        }
                        ApiCmd::GetSafety { chat } => {
                            let res = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let n = arc.lock().await;
                                    n.safety_number(&chat)
                                })
                            } else {
                                Err("Locked.".into())
                            };
                            let _ = ev_tx.send(ApiEvent::SafetyNumber(res));
                        }
                        ApiCmd::SearchChat { chat, query } => {
                            let res = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let n = arc.lock().await;
                                    n.search(&chat, &query)
                                })
                            } else {
                                Err("Locked.".into())
                            };
                            let _ = ev_tx.send(ApiEvent::SearchResults(res));
                        }
                        ApiCmd::UploadFile { chat, path, view_once } => {
                            let res = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    n.send_file_ex(&chat, &path, view_once).await.map(|_| json!({ "ok": true }))
                                })
                            } else {
                                Err("Locked.".into())
                            };
                            let _ = ev_tx.send(ApiEvent::ActionResult {
                                tag: "upload".into(),
                                result: res,
                            });
                            if let Some(arc) = &node_arc {
                                let msgs = rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    n.messages_view(&chat)
                                });
                                let _ = ev_tx.send(ApiEvent::Messages(chat, msgs));
                            }
                        }
                        ApiCmd::DownloadFile { sha, chat } => {
                            let res = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    n.fetch_file(&sha).await
                                })
                            } else {
                                Err("Locked.".into())
                            };
                            let _ = ev_tx.send(ApiEvent::FileDownloaded(res));
                            if let Some(arc) = &node_arc {
                                let msgs = rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    n.messages_view(&chat)
                                });
                                let _ = ev_tx.send(ApiEvent::Messages(chat, msgs));
                            }
                        }
                        ApiCmd::MarkRead { chat, upto } => {
                            if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    let read_ts = now_ts().max(upto);
                                    n.read_ts.insert(chat.clone(), read_ts + 1);
                                    n.send_read(&chat, read_ts).await;
                                });
                            }
                        }
                        ApiCmd::Typing { chat } => {
                            if let Some(arc) = &node_arc {
                                if !chat.is_empty() && !chat.starts_with("ch:") {
                                    rt.block_on(async {
                                        let mut n = arc.lock().await;
                                        n.send_typing(&chat).await;
                                    });
                                }
                            }
                        }
                        ApiCmd::RefreshVaultStats => {
                            let dl = data_dir().join("downloads");
                            let (count, bytes) = crate::core::media_vault::vault_stats(&dl);
                            let _ = ev_tx.send(ApiEvent::VaultStats { count, bytes });
                        }
                        ApiCmd::ShredVault => {
                            let dl = data_dir().join("downloads");
                            let removed = crate::core::media_vault::shred_all_shdm(&dl);
                            crate::core::media_vault::purge_all_temp_files();
                            let (count, bytes) = crate::core::media_vault::vault_stats(&dl);
                            let _ = ev_tx.send(ApiEvent::VaultStats { count, bytes });
                            let _ = ev_tx.send(ApiEvent::V47Notice {
                                msg: format!("{removed} فایل مدیای رمزنگاری‌شده با روش امن پاک‌سازی شد"),
                                is_err: false,
                            });
                        }
                        ApiCmd::CleanupVault { days } => {
                            let dl = data_dir().join("downloads");
                            let removed = crate::core::media_vault::cleanup_old_shdm(&dl, days);
                            let (count, bytes) = crate::core::media_vault::vault_stats(&dl);
                            let _ = ev_tx.send(ApiEvent::VaultStats { count, bytes });
                            let _ = ev_tx.send(ApiEvent::V47Notice {
                                msg: format!("{removed} فایل قدیمی‌تر از {days} روز پاک شد"),
                                is_err: false,
                            });
                        }
                        ApiCmd::ImportBridges { text } => {
                            let added = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let mut n = arc.lock().await;
                                    n.import_bridges(&text)
                                })
                            } else {
                                0
                            };
                            let _ = ev_tx.send(ApiEvent::V47Notice {
                                msg: format!("{added} پل (Bridge) جدید افزوده شد"),
                                is_err: added == 0,
                            });
                        }
                        ApiCmd::RefreshRelayHub => {
                            let rows = if let Some(arc) = &node_arc {
                                rt.block_on(async {
                                    let n = arc.lock().await;
                                    n.relay_hub_view()
                                })
                            } else {
                                Vec::new()
                            };
                            let _ = ev_tx.send(ApiEvent::RelayHub(rows));
                        }
                        ApiCmd::SetDecoyPassword { password } => {
                            let dd = data_dir();
                            match crate::core::backup::set_decoy_password(&dd, &password) {
                                Ok(()) => {
                                    let _ = ev_tx.send(ApiEvent::V47Notice {
                                        msg: "رمز عبور طعمه (Decoy) با موفقیت ذخیره شد".into(),
                                        is_err: false,
                                    });
                                }
                                Err(e) => {
                                    let _ = ev_tx.send(ApiEvent::V47Notice { msg: e, is_err: true });
                                }
                            }
                        }
                        ApiCmd::ClearDecoyPassword => {
                            crate::core::backup::clear_decoy_password(&data_dir());
                            let _ = ev_tx.send(ApiEvent::V47Notice {
                                msg: "رمز عبور طعمه حذف شد".into(),
                                is_err: false,
                            });
                        }
                        ApiCmd::ExportBackup { password, path } => {
                            let dd = data_dir();
                            let dl = dd.join("downloads");
                            let res = crate::core::backup::export_backup(&dd, &dl, &password, &path)
                                .map(|(mc, sz)| format!("بکاپ ذخیره شد ({mc} فایل مدیا، {} کیلوبایت)", sz / 1024));
                            let _ = ev_tx.send(ApiEvent::BackupResult {
                                is_restore: false,
                                result: res,
                            });
                        }
                        ApiCmd::RestoreBackup { password, path } => {
                            let dd = data_dir();
                            let dl = dd.join("downloads");
                            let res = crate::core::backup::restore_backup(&dd, &dl, &password, &path)
                                .map(|mc| format!("بازیابی موفق بود ({mc} فایل مدیا). اکنون وارد شوید."));
                            let _ = ev_tx.send(ApiEvent::BackupResult {
                                is_restore: true,
                                result: res,
                            });
                        }
                    }
                    ctx.request_repaint();
                }
            })
            .expect("spawn core worker");

        Self {
            tx: cmd_tx,
            rx: ev_rx,
        }
    }

    pub fn send(&self, cmd: ApiCmd) {
        let _ = self.tx.send(cmd);
    }

    pub fn poll_events(&self) -> Vec<ApiEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }
}

async fn handle_post(arc: &Arc<Mutex<Node>>, endpoint: &str, d: &Value) -> Result<Value, String> {
    let mut n = arc.lock().await;
    match endpoint {
        "/api/send" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let text = d["text"].as_str().unwrap_or("");
            if text.trim().is_empty() {
                return Err("Empty message.".into());
            }
            let ttl = d["ttl"].as_i64().unwrap_or(0);
            let reply = d.get("reply").cloned().filter(|v| !v.is_null());
            if let Some(h) = cid.strip_prefix("ch:") {
                n.post_channel(h, text, reply, None).await?;
                Ok(json!({ "how": "posted" }))
            } else if n.groups.contains_key(cid) {
                let how = n.group_send(cid, text, ttl, reply).await?;
                Ok(json!({ "how": how }))
            } else {
                let how = n.send_msg(cid, text, ttl, reply).await?;
                Ok(json!({ "how": how }))
            }
        }
        "/api/edit" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let mid = d["mid"].as_str().ok_or("missing mid")?;
            let text = d["text"].as_str().unwrap_or("");
            n.edit_msg(cid, mid, text).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/del" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let mid = d["mid"].as_str().ok_or("missing mid")?;
            n.delete_msg(cid, mid).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/react" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let mid = d["mid"].as_str().unwrap_or("");
            let emoji = d["emoji"].as_str().unwrap_or("");
            let on = d["on"].as_bool().unwrap_or(true);
            n.react(cid, mid, emoji, on).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/add" => {
            let card = d["card"].as_str().unwrap_or("");
            let name = d["name"].as_str();
            let pid = n.add_contact(card, name)?;
            Ok(json!({ "id": pid }))
        }
        "/api/rename" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let name = d["name"].as_str().unwrap_or("").trim().chars().take(40).collect::<String>();
            if let Some(c) = n.contacts.get_mut(cid) {
                c["name"] = if name.is_empty() { Value::Null } else { json!(name) };
            } else if let Some(g) = n.groups.get_mut(cid) {
                g["name"] = json!(name);
            }
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/verify" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let on = d["on"].as_bool().unwrap_or(true);
            if let Some(c) = n.contacts.get_mut(cid) {
                c["verified"] = json!(on);
            }
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/block" => {
            let cid = d["chat"].as_str().ok_or("missing chat")?;
            let on = d["on"].as_bool().unwrap_or(true);
            if let Some(c) = n.contacts.get_mut(cid) {
                c["blocked"] = json!(on);
            }
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/rotate" => {
            let card = n.rotate_intro();
            Ok(json!({ "card": card }))
        }
        "/api/profile" => {
            let name = d["name"].as_str().unwrap_or("");
            let bio = d["bio"].as_str().unwrap_or("");
            let avatar = d["avatar"].as_str().unwrap_or("");
            let pf = make_profile(&n.ident, name, bio, avatar);
            n.profile = Some(pf);
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/group" => {
            let name = d["name"].as_str().unwrap_or("");
            let members: Vec<String> = d["members"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            let desc = d["desc"].as_str().unwrap_or("");
            let avatar = d["avatar"].as_str().unwrap_or("");
            let id = n.create_group(name, members, desc, avatar).await?;
            Ok(json!({ "id": id }))
        }
        "/api/invite_accept" => {
            let gid = d["chat"].as_str().unwrap_or("").trim_start_matches("inv:");
            n.accept_invite(gid).await?;
            Ok(json!({ "ok": true, "id": gid }))
        }
        "/api/invite_decline" => {
            let gid = d["chat"].as_str().unwrap_or("").trim_start_matches("inv:");
            n.decline_invite(gid).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/group_add" => {
            let gid = d["chat"].as_str().ok_or("missing chat")?;
            let pid = d["member"].as_str().ok_or("missing member")?;
            n.add_member(gid, pid).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/group_remove" => {
            let gid = d["chat"].as_str().ok_or("missing chat")?;
            let pid = d["member"].as_str().ok_or("missing member")?;
            n.remove_member(gid, pid).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/group_leave" => {
            let gid = d["chat"].as_str().unwrap_or("");
            n.groups.remove(gid);
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/channel_new" => {
            let id = d["id"].as_str().unwrap_or("");
            let name = d["name"].as_str().unwrap_or("");
            let desc = d["desc"].as_str().unwrap_or("");
            let public = d["public"].as_bool().unwrap_or(false);
            let avatar = d["avatar"].as_str().unwrap_or("");
            let code = n.create_channel(id, name, desc, public, avatar).await?;
            Ok(json!({ "code": code }))
        }
        "/api/channel_join" => {
            let code = d["code"].as_str().unwrap_or("");
            n.join_channel(code).await
        }
        "/api/channel_find" => {
            let id = d["id"].as_str().unwrap_or("");
            match n.find_channel(id).await {
                Some(m) => Ok(json!({
                    "found": true,
                    "h": m["h"],
                    "n": m["n"],
                    "d": m["d"],
                    "ts": m["ts"],
                    "pub": m.get("k").is_some(),
                    "avatar": m.get("a").cloned().unwrap_or(json!("")),
                })),
                None => Ok(json!({ "found": false })),
            }
        }
        "/api/channel_update" => {
            let cid = d["chat"].as_str().unwrap_or("").trim_start_matches("ch:");
            let name = d.get("name").and_then(|v| v.as_str());
            let desc = d.get("desc").and_then(|v| v.as_str());
            let public = d.get("public").and_then(|v| v.as_bool());
            let avatar = d.get("avatar").and_then(|v| v.as_str());
            n.update_channel(cid, name, desc, public, avatar).await?;
            Ok(json!({ "ok": true }))
        }
        "/api/channel_rotate" => {
            let cid = d["chat"].as_str().unwrap_or("").trim_start_matches("ch:");
            n.rotate_channel_key(cid).await
        }
        "/api/channel_code" => {
            let cid = d["chat"].as_str().unwrap_or("").trim_start_matches("ch:");
            let code = n
                .channels
                .get(cid)
                .and_then(|c| c["code"].as_str())
                .ok_or("Only the owner has the channel code.")?;
            Ok(json!({ "code": code }))
        }
        "/api/channel_leave" => {
            let cid = d["chat"].as_str().unwrap_or("").trim_start_matches("ch:");
            n.channels.remove(cid);
            n.save()?;
            Ok(json!({ "ok": true }))
        }
        "/api/channel_sync" => {
            let got = n.sync_channels(true).await;
            Ok(json!({ "got": got }))
        }
        "/api/tracker_add" => {
            let codes = d["codes"].as_str().unwrap_or("");
            let (good, bad) = parse_trackers(codes);
            let mut added = 0;
            let mut dup = 0;
            for t in good {
                match n.add_tracker(t) {
                    Ok("added") => added += 1,
                    Ok(_) => dup += 1,
                    Err(_) => {}
                }
            }
            if added > 0 {
                n.refresh_peers().await;
            }
            Ok(json!({ "added": added, "duplicate": dup, "invalid_count": bad.len() }))
        }
        "/api/tracker_remove" => {
            let code = d["code"].as_str().unwrap_or("");
            let (good, _) = parse_trackers(code);
            let t = good.first().ok_or("Unknown tracker.")?;
            if !n.remove_tracker(t) {
                return Err("Unknown tracker.".into());
            }
            Ok(json!({ "total": n.trackers.len() }))
        }
        "/api/bridge_add" => {
            let line = d["line"].as_str().unwrap_or("");
            let mut added = 0usize;
            let mut last_err: Option<String> = None;
            for part in line.replace(',', "\n").lines().map(|s| s.trim()).filter(|s| !s.is_empty()).take(50) {
                match n.add_seed(part) {
                    Ok(()) => added += 1,
                    Err(e) => last_err = Some(e),
                }
            }
            if added == 0 {
                return Err(last_err.unwrap_or_else(|| "Invalid bridge line.".into()));
            }
            n.refresh_peers().await;
            Ok(json!({ "ok": true, "bridges": n.seeds.len() }))
        }
        "/api/bridge_remove" => {
            let line = d["line"].as_str().unwrap_or("");
            if !n.remove_seed(line) {
                return Err("Unknown bridge.".into());
            }
            Ok(json!({ "ok": true, "bridges": n.seeds.len() }))
        }
        "/api/settings" => {
            if let Some(obj) = d.as_object() {
                if let Some(st) = n.settings.as_object_mut() {
                    for (k, v) in obj {
                        if k != "ghost" && k != "hive" && (st.contains_key(k) || k == "custom_tracker_enabled" || k == "custom_tracker_code" || k == "direct_tracker_fallback" || k == "allow_single_hop" || k == "send_jitter" || k == "random_relay_order" || k == "multi_hop_target" || k == "routing_mode" || k == "chat_routing_modes" || k == "lang" || k == "theme" || k == "anti_screenshot" || k == "stealth_notifications" || k == "voice_scrambler" || k == "image_quality" || k == "lan_only_mode") {
                            st.insert(k.clone(), v.clone());
                        }
                    }
                }
                n.rebuild_trackers();
                if !n.store.ram_only {
                    save_settings(&n.data_dir, &n.settings);
                    n.save()?;
                }
            }
            Ok(n.settings_info())
        }
        "/api/custom_tracker" => {
            let enabled = d["enabled"].as_bool().unwrap_or(false);
            let code = d["code"].as_str().unwrap_or("").trim().to_string();
            if enabled {
                if code.is_empty() {
                    return Err("کد ترکر اختصاصی نمی‌تواند خالی باشد".into());
                }
                if !code.contains('#') {
                    return Err("فرمت نامعتبر: علامت # بین آدرس و کلید عمومی الزامی است".into());
                }
                let Some(parsed) = crate::core::http_tracker::parse_tracker_addr(&code) else {
                    return Err("آدرس یا پورت ترکر اختصاصی نامعتبر است".into());
                };
                if parsed.1 == 0 {
                    return Err("پورت ترکر باید بین ۱ تا ۶۵۵۳۵ باشد".into());
                }
                let key_ok = parsed
                    .2
                    .as_deref()
                    .map(|k| k.len() == 64 && k.chars().all(|c| c.is_ascii_hexdigit()))
                    .unwrap_or(false);
                if !key_ok {
                    return Err("کلید عمومی ترکر باید دقیقاً ۶۴ کاراکتر هگزادسیمال باشد".into());
                }
                n.settings["custom_tracker_enabled"] = json!(true);
                n.settings["custom_tracker_code"] = json!(code);
            } else {
                n.settings["custom_tracker_enabled"] = json!(false);
            }
            n.rebuild_trackers();
            if !n.store.ram_only {
                save_settings(&n.data_dir, &n.settings);
                n.save()?;
            }
            Ok(json!({
                "ok": true,
                "custom_tracker_enabled": enabled,
                "custom_tracker_code": n.settings["custom_tracker_code"],
            }))
        }
        "/api/duress_setup" => {
            let pw = d["password"].as_str().unwrap_or("");
            if pw.len() < 4 {
                return Err("The duress password needs at least 4 characters.".into());
            }
            let decoy_ident = crate::core::crypto::Identity::generate();
            let decoy_chan = crate::core::crypto::Channel::new(decoy_ident.clone());
            let decoy_state = json!({
                "v": 1,
                "ident": decoy_ident.to_dict(),
                "chan": decoy_chan.to_dict(),
                "contacts": {},
                "groups": {},
                "history": [],
                "intro": [],
                "seen": [],
                "mids": [],
                "profile": Value::Null,
                "channels": {},
                "ginv": {},
                "reads": {},
                "outbox": [],
                "tk_added": [],
                "tk_removed": [],
            });
            n.store.set_duress(pw, &decoy_state)?;
            Ok(json!({ "ok": true, "has_duress": true }))
        }
        "/api/duress_remove" => {
            n.store.remove_duress()?;
            Ok(json!({ "ok": true, "has_duress": false }))
        }
        "/api/panic" => {
            let wiped = n.panic_wipe();
            Ok(json!({ "ok": true, "wiped": wiped }))
        }
        other => Err(format!("Unsupported endpoint: {other}")),
    }
}

pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
