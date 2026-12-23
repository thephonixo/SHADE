//! CLI entry point for shade-tracker (pure-Rust S.H.A.D.E tracker/relay).

mod noise;
mod onion;
mod panel;
mod server;
mod wire;

use panel::PanelConfig;
use server::{TrackerConfig, TrackerServer, DEFAULT_MAX_STORE, DEFAULT_PEER_TTL};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

struct CliOptions {
    tracker: TrackerConfig,
    panel_enabled: bool,
    panel_host: String,
    panel_port: u16,
    panel_token: Option<String>,
}

fn print_help() {
    println!(
        "shade-tracker — Pure-Rust S.H.A.D.E tracker & relay server

USAGE:
    shade-tracker [OPTIONS]

OPTIONS:
    --host <IP>              Bind address (default: 0.0.0.0)
    --port <PORT>            Listen port (default: 9000)
    --public-host <HOST>     Public IP/domain printed in tracker code (default: --host or 127.0.0.1)
    --directory-only         Only serve peer/bridge directory (no mail/chunk storage)
    --chan-store             Keep channel storage enabled even with --directory-only
    --data-dir <PATH>        Directory for persistent tracker_state.json (default: .shade_tracker)
    --seeds <LIST>           Comma-separated host:port#64hexkey initial peers
    --peer-ttl <SECS>        Peer registration lifetime in seconds (default: 86400)
    --invite-only <CODE>     Gate bridge list behind an invite code
    --invite-only-strict     Refuse peers requests without valid invite code
    --invite-relays          Gate relay list behind the invite code too
    --pow <BITS>             Require PoW (0-32) leading zero bits to list relays/bridges
    --obfs                   Enable XOR obfuscation envelope matching client --obfs
    --allow-private-proxy    Allow proxy forwarding to private/loopback IPs (for LAN tests)

ADMIN WEB PANEL (ON BY DEFAULT, USE --no-panel TO DISABLE):
    -panel, --panel          Enable the local admin web panel (default: on)
    -no-panel, --no-panel    Disable the admin web panel (headless mode)
    --panel-host <IP>        Admin panel bind address (default: 127.0.0.1)
    --panel-port <PORT>      First port to try for admin panel (default: 7788)
    --panel-token <TOKEN>    Access token/password for admin panel (alias: --admin-pass)
    --admin-pass <PASS>      Same as --panel-token (or set SHADE_ADMIN_PASS env var)

    -h, --help               Show this help message"
    );
}

fn parse_args() -> Result<CliOptions, String> {
    let mut cfg = TrackerConfig {
        host: "0.0.0.0".to_string(),
        port: 9000,
        public_host: String::new(),
        directory_only: false,
        chan_store: false,
        data_dir: PathBuf::from(".shade_tracker"),
        seeds: Vec::new(),
        peer_ttl: DEFAULT_PEER_TTL,
        max_store: DEFAULT_MAX_STORE,
        rate: 200,
        write_rate: 60,
        invite_code: None,
        invite_strict: false,
        invite_relays: false,
        pow_bits: 0,
        obfs: false,
        allow_private_proxy: false,
        relays_only: false,
    };
    let mut panel_enabled = true;
    let mut panel_host = "127.0.0.1".to_string();
    let mut panel_port: u16 = 7788;
    let mut panel_token: Option<String> = std::env::var("SHADE_ADMIN_PASS")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = |idx: &mut usize, name: &str| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match a {
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            "--host" => cfg.host = next(&mut i, a)?,
            "--port" => {
                let s = next(&mut i, a)?;
                cfg.port = s.parse::<u16>().map_err(|_| format!("invalid port: {s}"))?;
            }
            "--public-host" => cfg.public_host = next(&mut i, a)?,
            "--directory-only" => cfg.directory_only = true,
            "--chan-store" => cfg.chan_store = true,
            "--data-dir" => cfg.data_dir = PathBuf::from(next(&mut i, a)?),
            "--seeds" => {
                let s = next(&mut i, a)?;
                cfg.seeds = s
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
            }
            "--peer-ttl" => {
                let s = next(&mut i, a)?;
                cfg.peer_ttl = s
                    .parse::<f64>()
                    .map_err(|_| format!("invalid peer-ttl: {s}"))?
                    .max(60.0);
            }
            "--invite-only" => {
                let code = next(&mut i, a)?.trim().to_lowercase();
                if !code.is_empty() {
                    cfg.invite_code = Some(code);
                }
            }
            "--invite-only-strict" => cfg.invite_strict = true,
            "--invite-relays" => cfg.invite_relays = true,
            "--pow" => {
                let s = next(&mut i, a)?;
                cfg.pow_bits = s
                    .parse::<u32>()
                    .map_err(|_| format!("invalid pow bits: {s}"))?
                    .min(32);
            }
            "--obfs" => cfg.obfs = true,
            "--allow-private-proxy" => cfg.allow_private_proxy = true,
            "--relays-only" => cfg.relays_only = true,
            "-panel" | "--panel" => panel_enabled = true,
            "-no-panel" | "--no-panel" => panel_enabled = false,
            "--panel-host" => panel_host = next(&mut i, a)?,
            "--panel-port" => {
                let s = next(&mut i, a)?;
                panel_port = s
                    .parse::<u16>()
                    .map_err(|_| format!("invalid panel-port: {s}"))?;
            }
            "--panel-token" | "--admin-pass" => {
                let t = next(&mut i, a)?.trim().to_string();
                if !t.is_empty() {
                    panel_token = Some(t);
                }
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }

    if cfg.public_host.is_empty() {
        cfg.public_host = if cfg.host == "0.0.0.0" || cfg.host == "::" {
            "127.0.0.1".to_string()
        } else {
            cfg.host.clone()
        };
    }
    if cfg.invite_code.is_none() {
        cfg.invite_strict = false;
        cfg.invite_relays = false;
    }
    Ok(CliOptions {
        tracker: cfg,
        panel_enabled,
        panel_host,
        panel_port,
        panel_token,
    })
}

#[tokio::main]
async fn main() {
    let opts = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            eprintln!("run with --help for usage");
            std::process::exit(2);
        }
    };

    let bind_addr = format!("{}:{}", opts.tracker.host, opts.tracker.port);
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        }
    };
    let actual_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(opts.tracker.port);

    let mut cfg = opts.tracker;
    cfg.port = actual_port;
    let public_host = cfg.public_host.clone();
    let dir_only = cfg.directory_only;
    let obfs = cfg.obfs;
    let data_dir = cfg.data_dir.display().to_string();

    let server = match TrackerServer::new(cfg) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("failed to initialize tracker: {e}");
            std::process::exit(1);
        }
    };
    server.spawn_gc();

    println!("S.H.A.D.E pure-Rust tracker listening on {bind_addr}");
    println!("  mode:     {}", if dir_only { "directory-only" } else { "full tracker + relay" });
    println!("  obfs:     {}", if obfs { "on" } else { "off" });
    println!("  data-dir: {data_dir}");
    println!("tracker code (put it in default_tracker.txt):");
    println!("  {public_host}:{actual_port}#{}", server.spub);

    if opts.panel_enabled {
        let token_generated = opts.panel_token.is_none();
        let token = opts.panel_token.unwrap_or_else(panel::generate_token);
        match panel::bind_listener(&opts.panel_host, opts.panel_port).await {
            Ok((panel_listener, bound_port)) => {
                println!(
                    "admin panel listening on http://{}:{}/",
                    opts.panel_host, bound_port
                );
                if token_generated {
                    println!("  panel token (generated): {token}");
                } else {
                    println!("  panel token: (using --panel-token / --admin-pass / SHADE_ADMIN_PASS)");
                }
                if opts.panel_host == "127.0.0.1" || opts.panel_host == "localhost" {
                    println!(
                        "  on a headless VPS: ssh -L {bound_port}:127.0.0.1:{bound_port} user@your-vps"
                    );
                }
                let pcfg = PanelConfig {
                    host: opts.panel_host,
                    port: bound_port,
                    token,
                };
                let srv = Arc::clone(&server);
                tokio::spawn(async move {
                    panel::serve(panel_listener, srv, pcfg).await;
                });
            }
            Err(e) => {
                eprintln!("admin panel could not start ({e}); tracker keeps running.");
            }
        }
    }

    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, addr)) => {
                        let _ = stream.set_nodelay(true);
                        let srv = Arc::clone(&server);
                        tokio::spawn(async move {
                            srv.handle_conn(stream, addr).await;
                        });
                    }
                    Err(e) => {
                        eprintln!("accept error: {e}");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\nshutting down shade-tracker");
                break;
            }
        }
    }
}
