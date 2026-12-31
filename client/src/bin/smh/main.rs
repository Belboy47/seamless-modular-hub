mod config;
mod process;
mod ui;

use config::{
    default_device_id, load_config, normalize_relay_input, profile_name_from_relay, save_config,
    ManagerConfig, ServerProfile, SmhPaths, SshTunnelConfig,
};
use process::{
    format_uptime, get_status, is_local_port_open, open_browser_url, read_log_tail, start_session,
    stop_session,
};
use std::env;
use std::fs;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};
use ui::Ui;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Default)]
struct StartFlags {
    relay: Option<String>,
    name: Option<String>,
    foreground: bool,
    no_browser: bool,
}

fn parse_start_flags(args: &[String]) -> Result<StartFlags, String> {
    let mut out = StartFlags::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-f" || a == "--foreground" {
            out.foreground = true;
            i += 1;
        } else if a == "--no-browser" {
            out.no_browser = true;
            i += 1;
        } else if a == "--relay" || a == "-r" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "Missing value for --relay".to_string())?;
            out.relay = Some(val.clone());
            i += 2;
        } else if let Some(val) = a.strip_prefix("--relay=") {
            out.relay = Some(val.to_string());
            i += 1;
        } else if a == "--name" || a == "--device" || a == "-n" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("Missing value for {a}"))?;
            out.name = Some(val.clone());
            i += 2;
        } else if let Some(val) = a.strip_prefix("--name=").or_else(|| a.strip_prefix("--device=")) {
            out.name = Some(val.to_string());
            i += 1;
        } else {
            return Err(format!("Unknown flag: {a}"));
        }
    }
    Ok(out)
}

fn apply_start_flags(paths: &SmhPaths, cfg: &mut ManagerConfig, flags: &StartFlags, ui: &Ui) {
    let mut changed = false;
    if let Some(relay_raw) = flags.relay.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let (hub_address, webpki, transport) = normalize_relay_input(relay_raw);
        let prof_name = profile_name_from_relay(&hub_address);
        let device_id = flags
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                cfg.active()
                    .map(|p| p.device_id.clone())
                    .unwrap_or_else(default_device_id)
            });

        if let Some(existing) = cfg
            .profiles
            .iter_mut()
            .find(|p| p.hub_address.eq_ignore_ascii_case(&hub_address) && !p.ssh_tunnel.enabled)
        {
            existing.device_id = device_id;
            existing.webpki = webpki;
            existing.transport = transport;
            let sel = existing.name.clone();
            cfg.active_profile = sel;
        } else {
            cfg.add_or_replace_profile(ServerProfile {
                name: prof_name,
                hub_address,
                device_id,
                hub_fingerprint: String::new(),
                transport,
                webpki,
                ssh_tunnel: SshTunnelConfig::default(),
            });
        }
        changed = true;
    } else if let Some(name) = flags.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(active) = cfg.active_mut() {
            active.device_id = name.to_string();
            changed = true;
        }
    }

    if changed {
        if let Err(e) = save_config(paths, cfg) {
            ui.warn(&format!("Could not save updated profile: {e}"));
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let paths = SmhPaths::resolve();
    let ui = Ui::init();

    if args.is_empty() {
        return run_interactive(&paths, &ui);
    }

    if args[0].starts_with("--relay")
        || args[0] == "-r"
        || args[0].starts_with("--name")
        || args[0].starts_with("--device")
        || args[0] == "-n"
        || args[0] == "--no-browser"
        || args[0] == "-f"
        || args[0] == "--foreground"
    {
        let flags = match parse_start_flags(&args) {
            Ok(f) => f,
            Err(e) => {
                ui.err(&e);
                print_help();
                return ExitCode::from(2);
            }
        };
        let (mut cfg, warn) = load_config(&paths);
        if let Some(w) = warn {
            ui.warn(&w);
        }
        let has_override = flags.relay.is_some() || flags.name.is_some();
        apply_start_flags(&paths, &mut cfg, &flags, &ui);
        if has_override && get_status(&paths, &cfg).client_running {
            let out = stop_session(&paths);
            ui.info(&out.message);
        }
        return cli_start(
            &paths,
            &cfg,
            &ui,
            flags.foreground || !cfg.detach_by_default,
            !flags.no_browser,
        );
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "-V" | "--version" | "version" => {
            println!("smh {VERSION}");
            ExitCode::SUCCESS
        }
        "start" => {
            let flags = match parse_start_flags(&args[1..]) {
                Ok(f) => f,
                Err(e) => {
                    ui.err(&e);
                    print_help();
                    return ExitCode::from(2);
                }
            };
            let (mut cfg, warn) = load_config(&paths);
            if let Some(w) = warn {
                ui.warn(&w);
            }
            let has_override = flags.relay.is_some() || flags.name.is_some();
            apply_start_flags(&paths, &mut cfg, &flags, &ui);
            if has_override && get_status(&paths, &cfg).client_running {
                let out = stop_session(&paths);
                ui.info(&out.message);
            }
            cli_start(
                &paths,
                &cfg,
                &ui,
                flags.foreground || !cfg.detach_by_default,
                !flags.no_browser,
            )
        }
        "stop" => {
            let out = stop_session(&paths);
            if out.client_stopped || out.tunnel_stopped {
                ui.ok(&out.message);
            } else {
                ui.info(&out.message);
            }
            ExitCode::SUCCESS
        }
        "restart" => {
            let (cfg, warn) = load_config(&paths);
            if let Some(w) = warn {
                ui.warn(&w);
            }
            let out = stop_session(&paths);
            ui.info(&out.message);
            cli_start(&paths, &cfg, &ui, !cfg.detach_by_default, true)
        }
        "status" => {
            let (cfg, warn) = load_config(&paths);
            if let Some(w) = warn {
                ui.warn(&w);
            }
            render_status_block(&paths, &cfg, &ui);
            ExitCode::SUCCESS
        }
        "logs" => {
            let n = args.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(40);
            let client_tail = read_log_tail(&paths.client_log, n);
            println!("=== Client Log ({}) ===", paths.client_log.display());
            println!("{}", if client_tail.is_empty() { "(no client logs yet)" } else { &client_tail });
            let tunnel_tail = read_log_tail(&paths.tunnel_log, n);
            if !tunnel_tail.is_empty() {
                println!("\n=== SSH Tunnel Log ({}) ===", paths.tunnel_log.display());
                println!("{tunnel_tail}");
            }
            ExitCode::SUCCESS
        }
        "panel" => {
            let (cfg, _) = load_config(&paths);
            let Some(prof) = cfg.active() else {
                ui.warn("No relay configured yet. Run 'smh --relay <url> --name <device>' first.");
                return ExitCode::SUCCESS;
            };
            let Some(url) = prof.admin_panel_url() else {
                ui.warn("No web URL available for the active relay.");
                return ExitCode::SUCCESS;
            };
            if prof.ssh_tunnel.enabled && !is_local_port_open(prof.ssh_tunnel.admin_local_port) {
                ui.warn(&format!(
                    "Local port {} is not open yet. Start the client first.",
                    prof.ssh_tunnel.admin_local_port
                ));
            }
            match open_browser_url(&url) {
                Ok(()) => ui.ok(&format!("Opened {url}")),
                Err(e) => ui.err(&e),
            }
            ExitCode::SUCCESS
        }
        "config" => {
            let (cfg, warn) = load_config(&paths);
            if let Some(w) = warn {
                ui.warn(&w);
            }
            println!("Config path: {}", paths.config_file.display());
            if let Ok(pretty) = serde_json::to_string_pretty(&cfg) {
                println!("{pretty}");
            }
            ExitCode::SUCCESS
        }
        other => {
            ui.err(&format!("Unknown command: {other}"));
            print_help();
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!("SMH Manager v{VERSION} — Seamless Modular Hub\n");
    println!("Usage:");
    println!("  smh                                     Open interactive manager TUI");
    println!("  smh --relay <url> --name <device>       Save relay & device and connect immediately");
    println!("  smh start [--relay <url>] [--name <id>] [--no-browser] [-f]");
    println!("  smh stop                                Stop managed smh-client");
    println!("  smh restart                             Restart managed session");
    println!("  smh status                              Show live client and profile status");
    println!("  smh logs [N]                            Show last N log lines (default 40)");
    println!("  smh panel                               Open the Admin Panel in your browser");
    println!("  smh config                              Show config file path and JSON");
}

fn watch_client_startup(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui, open_browser: bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let https_prefix = format!("{}{}", "https", "://");
    let http_prefix = format!("{}{}", "http", "://");
    let mut pair_code: Option<String> = None;
    let mut pair_url: Option<String> = None;

    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&paths.client_log) {
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("ONLINE ") || trimmed == "ONLINE" {
                    ui.ok(&format!("Connected: {trimmed}"));
                    return;
                }
                if let Some(rest) = trimmed.strip_prefix("PAIR ") {
                    let code = rest.split_whitespace().next().unwrap_or("").trim();
                    if !code.is_empty() {
                        pair_code = Some(code.to_string());
                    }
                }
                if let Some(pos) = trimmed
                    .find(&https_prefix)
                    .or_else(|| trimmed.find(&http_prefix))
                {
                    let candidate = trimmed[pos..].split_whitespace().next().unwrap_or("");
                    if candidate.contains("/pair?code=") {
                        pair_url = Some(candidate.to_string());
                    }
                }
            }
            if pair_code.is_some() && pair_url.is_some() {
                break;
            }
            if !get_status(paths, cfg).client_running && !text.trim().is_empty() {
                ui.err("smh-client exited during startup:");
                println!("{}", read_log_tail(&paths.client_log, 10));
                return;
            }
        }
        thread::sleep(Duration::from_millis(200));
    }

    if let Some(code) = pair_code {
        let url = pair_url.or_else(|| {
            cfg.active()
                .and_then(|p| p.admin_panel_url())
                .map(|base| format!("{}pair?code={code}", base))
        });
        println!();
        ui.warn("Pairing required — approve this device in your browser:");
        ui.kv("Pairing Code", &ui.c(&code, "1;93"));
        if let Some(ref u) = url {
            ui.kv("Approve URL", &ui.c(u, "1;96"));
            if open_browser {
                match open_browser_url(u) {
                    Ok(()) => ui.ok("Opened approval page in your browser."),
                    Err(e) => ui.warn(&format!("Could not open browser automatically: {e}")),
                }
            }
        }
        if open_browser {
            ui.info("Waiting for approval (expires in 5 minutes; Ctrl+C to leave running in background)...");
            let approve_deadline = Instant::now() + Duration::from_secs(300);
            while Instant::now() < approve_deadline {
                thread::sleep(Duration::from_millis(400));
                if let Ok(text) = fs::read_to_string(&paths.client_log) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("ONLINE ") || trimmed == "ONLINE" {
                            ui.ok(&format!("Approved & connected: {trimmed}"));
                            return;
                        }
                    }
                }
                if !get_status(paths, cfg).client_running {
                    ui.err("smh-client stopped while waiting for approval:");
                    println!("{}", read_log_tail(&paths.client_log, 10));
                    return;
                }
            }
            ui.warn("Timed out waiting for approval. Client is still running; check 'smh status' or 'smh logs'.");
        }
    }
}

fn cli_start(
    paths: &SmhPaths,
    cfg: &ManagerConfig,
    ui: &Ui,
    foreground: bool,
    open_browser: bool,
) -> ExitCode {
    match start_session(paths, cfg, foreground) {
        Ok(out) => {
            for note in &out.notes {
                ui.info(note);
            }
            if foreground {
                ui.info(&format!("smh-client exited (code {:?}).", out.foreground_exit_code));
            } else {
                let tunnel_part = match (out.tunnel_pid, out.reused_tunnel) {
                    (Some(tpid), _) => format!(" (SSH tunnel PID {tpid})"),
                    (None, true) => " (reusing existing SSH tunnel)".to_string(),
                    (None, false) => String::new(),
                };
                ui.ok(&format!("Started smh-client (PID {}){tunnel_part}.", out.client_pid));
                watch_client_startup(paths, cfg, ui, open_browser);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            ui.err(&e);
            ExitCode::FAILURE
        }
    }
}

fn short_fp(fp: &str) -> String {
    let trimmed = fp.trim();
    if trimmed.is_empty() {
        "auto (via /info)".to_string()
    } else if trimmed.len() <= 16 {
        trimmed.to_string()
    } else {
        format!("{}...{}", &trimmed[..8], &trimmed[trimmed.len() - 8..])
    }
}

fn render_status_block(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    let st = get_status(paths, cfg);

    let client_text = if st.client_running {
        let s = st.state.as_ref().unwrap();
        ui.c(&format!("RUNNING (PID {}, uptime {})", s.client_pid, format_uptime(s.client_started_at)), "1;92")
    } else {
        ui.c("STOPPED", "1;93")
    };

    let plugins_text = if cfg.plugins.enabled.is_empty() {
        ui.c("(built-in only)", "90")
    } else {
        ui.c(&cfg.plugins.enabled.join(", "), "37")
    };

    let Some(prof) = cfg.active() else {
        ui.kv("Status", &ui.c("NOT CONFIGURED", "1;93"));
        ui.kv("Relay", &ui.c("(none — press 1 to add a relay)", "90"));
        ui.kv("Plugins", &plugins_text);
        return;
    };

    ui.kv("Profile", &ui.c(&format!("{} ({} saved)", prof.name, cfg.profiles.len()), "1;96"));
    ui.kv("Status", &client_text);
    ui.kv("Device", &ui.c(&prof.device_id, "1;97"));
    ui.kv("Relay", &ui.c(&prof.relay_display_url(), "37"));
    if prof.ssh_tunnel.enabled {
        let tunnel_text = if st.tunnel_running {
            let tpid = st.state.as_ref().and_then(|s| s.tunnel_pid).unwrap_or(0);
            ui.c(&format!("UP (PID {}, 127.0.0.1:{})", tpid, prof.ssh_tunnel.local_port), "1;92")
        } else if st.tunnel_port_open {
            ui.c(&format!("EXTERNAL (127.0.0.1:{})", prof.ssh_tunnel.local_port), "1;96")
        } else {
            let u = if prof.ssh_tunnel.user.is_empty() { "?" } else { &prof.ssh_tunnel.user };
            let h = if prof.ssh_tunnel.host.is_empty() { "?" } else { &prof.ssh_tunnel.host };
            ui.c(&format!("DOWN ({u}@{h}:{})", prof.ssh_tunnel.port), "1;93")
        };
        ui.kv("SSH Tunnel", &tunnel_text);
    }
    if !prof.hub_fingerprint.trim().is_empty() || !prof.webpki {
        ui.kv("Hub Pin", &ui.c(&short_fp(&prof.hub_fingerprint), "37"));
    }
    ui.kv("Plugins", &plugins_text);
}

fn prompt_add_relay(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) -> bool {
    println!();
    let Ok(Some(relay_raw)) = ui.ask_with_default("Relay URL or Domain", "") else {
        return false;
    };
    if relay_raw.trim().is_empty() {
        ui.warn("Relay URL cannot be empty.");
        return false;
    }
    let (hub_address, webpki, transport) = normalize_relay_input(&relay_raw);
    let name = profile_name_from_relay(&hub_address);
    let default_dev = cfg
        .active()
        .map(|p| p.device_id.clone())
        .unwrap_or_else(default_device_id);
    let device_id = ui
        .ask_with_default("Device Name", &default_dev)
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_dev);
    let profile = ServerProfile {
        name,
        hub_address,
        device_id,
        hub_fingerprint: String::new(),
        transport,
        webpki,
        ssh_tunnel: SshTunnelConfig::default(),
    };
    cfg.add_or_replace_profile(profile);
    save_with_feedback(paths, cfg, ui);
    true
}

fn run_interactive(paths: &SmhPaths, ui: &Ui) -> ExitCode {
    loop {
        let (mut cfg, warn) = load_config(paths);
        let st = get_status(paths, &cfg);
        ui.clear();
        ui.logo(VERSION);
        println!();
        if let Some(w) = warn {
            ui.warn(&w);
            println!();
        }
        render_status_block(paths, &cfg, ui);
        println!();
        println!("{}", ui.rule());
        println!();
        if st.client_running {
            ui.opt("1", "Stop Client", "disconnect smh-client");
        } else if cfg.active().is_none() {
            ui.opt("1", "Add Relay & Connect", "enter relay URL + device name and pair");
        } else {
            ui.opt("1", "Start Client", "connect to relay now");
        }
        ui.opt("2", "Relay Profiles", "switch, add, or delete saved relays");
        ui.opt("3", "Connection Settings", "edit relay URL, device name, or advanced tunnel");
        ui.opt("4", "Plugins & Scope", "toggle plugins, terminal root, detach mode");
        ui.opt("5", "Logs & Control", "logs, restart, foreground start, paths");
        println!();
        ui.opt("6", "Stop All & Exit", "disconnect and quit");
        ui.opt("0", "Exit", "leave running client active");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Select") {
            Ok(Some('1')) => {
                println!();
                if st.client_running {
                    let out = stop_session(paths);
                    ui.ok(&out.message);
                } else if cfg.active().is_none() {
                    if prompt_add_relay(paths, &mut cfg, ui) {
                        let _ = cli_start(paths, &cfg, ui, !cfg.detach_by_default, true);
                    }
                } else {
                    let _ = cli_start(paths, &cfg, ui, !cfg.detach_by_default, true);
                }
                ui.pause();
            }
            Ok(Some('2')) => menu_profiles(paths, &mut cfg, ui),
            Ok(Some('3')) => menu_connection(paths, &mut cfg, ui),
            Ok(Some('4')) => menu_plugins(paths, &mut cfg, ui),
            Ok(Some('5')) => menu_logs_and_control(paths, &cfg, ui),
            Ok(Some('6')) => {
                let out = stop_session(paths);
                if out.client_stopped || out.tunnel_stopped {
                    ui.ok(&out.message);
                } else {
                    ui.info(&out.message);
                }
                return ExitCode::SUCCESS;
            }
            Ok(Some('0')) | Ok(Some('q')) | Ok(Some('Q')) | Ok(None) => return ExitCode::SUCCESS,
            _ => {}
        }
    }
}

fn menu_profiles(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Host Profiles (Server + SSH Tunnel)");
        for (idx, p) in cfg.profiles.iter().enumerate() {
            let active_mark = if p.name == cfg.active_profile { " *ACTIVE*" } else { "" };
            let target = if p.ssh_tunnel.enabled {
                format!("ssh {}@{}:{} -> {}", p.ssh_tunnel.user, p.ssh_tunnel.host, p.ssh_tunnel.port, p.effective_hub_address())
            } else {
                p.hub_address.clone()
            };
            ui.opt(&(idx + 1).to_string(), &format!("{}{}", p.name, active_mark), &format!("{} [{}]", target, p.device_id));
        }
        println!();
        ui.opt("a", "Add New Profile", "create a new combined host + SSH tunnel profile");
        ui.opt("d", "Delete Profile", "remove a saved profile by name");
        ui.opt("0", "Back", "return to main menu");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Profile") {
            Ok(Some(ch)) if ch.is_ascii_digit() && ch != '0' => {
                let idx = (ch as u8 - b'1') as usize;
                if let Some(p) = cfg.profiles.get(idx) {
                    let name = p.name.clone();
                    cfg.select_profile(&name);
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('a')) | Ok(Some('A')) => {
                let _ = prompt_add_relay(paths, cfg, ui);
            }
            Ok(Some('d')) | Ok(Some('D')) => {
                println!();
                if let Ok(Some(name)) = ui.ask_with_default("Profile name to delete", "") {
                    if !name.trim().is_empty() {
                        match cfg.delete_profile(name.trim()) {
                            Ok(()) => {
                                save_with_feedback(paths, cfg, ui);
                                ui.ok(&format!("Deleted profile '{}'.", name.trim()));
                            }
                            Err(e) => ui.err(&e),
                        }
                        ui.pause();
                    }
                }
            }
            Ok(Some('0')) | Ok(Some('\r')) | Ok(Some('\n')) | Ok(None) => return,
            _ => {}
        }
    }
}

fn menu_connection(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        let Some(p) = cfg.active().cloned() else {
            ui.clear();
            ui.section("Connection Settings");
            ui.warn("No relay configured yet.");
            if prompt_add_relay(paths, cfg, ui) {
                continue;
            }
            ui.pause();
            return;
        };
        ui.clear();
        ui.section(&format!("Connection Settings [{}]", p.name));
        let ssh_badge = if p.ssh_tunnel.enabled { ui.c("ENABLED", "1;92") } else { ui.c("DISABLED", "90") };
        let ssh_summary = if p.ssh_tunnel.host.is_empty() {
            "(not configured)".to_string()
        } else {
            format!("{}@{}:{} (127.0.0.1:{} -> {})", p.ssh_tunnel.user, p.ssh_tunnel.host, p.ssh_tunnel.port, p.ssh_tunnel.local_port, p.ssh_tunnel.remote_port)
        };
        ui.opt("1", "Device Name", &p.device_id);
        ui.opt("2", "Hub SHA-256 Pin", &short_fp(&p.hub_fingerprint));
        ui.opt("3", "Relay Address", &p.relay_display_url());
        ui.opt("4", "Toggle SSH Tunnel", &ssh_badge);
        ui.opt("5", "Configure SSH Tunnel", &ssh_summary);
        ui.opt("6", "SSH Identity Key", p.ssh_tunnel.identity_file.as_deref().unwrap_or("(default / password)"));
        println!();
        ui.opt("0", "Back", "return to main menu");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Edit") {
            Ok(Some('1')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Device Name", &p.device_id) {
                    if !v.trim().is_empty() {
                        if let Some(active) = cfg.active_mut() {
                            active.device_id = v.trim().to_string();
                        }
                        save_with_feedback(paths, cfg, ui);
                    }
                }
            }
            Ok(Some('2')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Hub SHA-256 Fingerprint", &p.hub_fingerprint) {
                    if let Some(active) = cfg.active_mut() {
                        active.hub_fingerprint = v.trim().to_string();
                    }
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('3')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Relay URL or Address", &p.relay_display_url()) {
                    if !v.trim().is_empty() {
                        let (addr, webpki, transport) = normalize_relay_input(&v);
                        if let Some(active) = cfg.active_mut() {
                            active.hub_address = addr;
                            active.webpki = webpki;
                            active.transport = transport;
                            if webpki {
                                active.hub_fingerprint.clear();
                                active.ssh_tunnel.enabled = false;
                            }
                        }
                        save_with_feedback(paths, cfg, ui);
                    }
                }
            }
            Ok(Some('4')) => {
                if let Some(active) = cfg.active_mut() {
                    active.ssh_tunnel.enabled = !p.ssh_tunnel.enabled;
                }
                save_with_feedback(paths, cfg, ui);
            }
            Ok(Some('5')) => {
                println!();
                if let Some(active) = cfg.active_mut() {
                    let t = &mut active.ssh_tunnel;
                    if let Ok(Some(v)) = ui.ask_with_default("SSH Host", &t.host) { t.host = v.trim().to_string(); }
                    if let Ok(Some(v)) = ui.ask_with_default("SSH User", &t.user) { t.user = v.trim().to_string(); }
                    if let Ok(Some(v)) = ui.ask_with_default("SSH Port", &t.port.to_string()) { if let Ok(n) = v.parse() { t.port = n; } }
                    if let Ok(Some(v)) = ui.ask_with_default("Local Port", &t.local_port.to_string()) { if let Ok(n) = v.parse() { t.local_port = n; } }
                    if let Ok(Some(v)) = ui.ask_with_default("Remote Port", &t.remote_port.to_string()) { if let Ok(n) = v.parse() { t.remote_port = n; } }
                    t.enabled = !t.host.is_empty();
                }
                save_with_feedback(paths, cfg, ui);
            }
            Ok(Some('6')) => {
                println!();
                ui.info("Enter key path, Enter to keep, or '-' to clear.");
                let cur = p.ssh_tunnel.identity_file.as_deref().unwrap_or("");
                if let Ok(Some(v)) = ui.ask_with_default("SSH Identity File", cur) {
                    if let Some(active) = cfg.active_mut() {
                        active.ssh_tunnel.identity_file = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
                    }
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('0')) | Ok(Some('\r')) | Ok(Some('\n')) | Ok(None) => return,
            _ => {}
        }
    }
}

fn menu_plugins(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Plugins & Scope");
        let badge = |on: bool| if on { ui.c("ENABLED", "1;92") } else { ui.c("DISABLED", "90") };
        ui.opt("1", "terminal", &badge(cfg.is_plugin_enabled("terminal")));
        ui.opt("2", "windows_gui_read", &badge(cfg.is_plugin_enabled("windows_gui_read")));
        ui.opt("3", "windows_gui_input", &badge(cfg.is_plugin_enabled("windows_gui_input")));
        ui.opt("4", "GUI Desktop Scope", &badge(cfg.plugins.gui_desktop_scope));
        ui.opt("5", "Detach by Default", &badge(cfg.detach_by_default));
        ui.opt("6", "Terminal Root", cfg.plugins.terminal_root.as_deref().unwrap_or("(default)"));
        ui.opt("7", "Plugin Directory", cfg.plugins.plugin_dir.as_deref().unwrap_or("(auto-detect)"));
        println!();
        ui.opt("0", "Back", "return to main menu");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Toggle/Edit") {
            Ok(Some('1')) => { cfg.toggle_plugin("terminal"); save_with_feedback(paths, cfg, ui); }
            Ok(Some('2')) => { cfg.toggle_plugin("windows_gui_read"); save_with_feedback(paths, cfg, ui); }
            Ok(Some('3')) => { cfg.toggle_plugin("windows_gui_input"); save_with_feedback(paths, cfg, ui); }
            Ok(Some('4')) => { cfg.plugins.gui_desktop_scope = !cfg.plugins.gui_desktop_scope; save_with_feedback(paths, cfg, ui); }
            Ok(Some('5')) => { cfg.detach_by_default = !cfg.detach_by_default; save_with_feedback(paths, cfg, ui); }
            Ok(Some('6')) => {
                let cur = cfg.plugins.terminal_root.as_deref().unwrap_or("");
                if let Ok(Some(v)) = ui.ask_with_default("Terminal Root ('-' to clear)", cur) {
                    cfg.plugins.terminal_root = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('7')) => {
                let cur = cfg.plugins.plugin_dir.as_deref().unwrap_or("");
                if let Ok(Some(v)) = ui.ask_with_default("Plugin Dir ('-' for auto)", cur) {
                    cfg.plugins.plugin_dir = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('0')) | Ok(Some('\r')) | Ok(Some('\n')) | Ok(None) => return,
            _ => {}
        }
    }
}

fn menu_logs_and_control(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Logs & Control");
        ui.kv("Config File", &paths.config_file.display().to_string());
        ui.kv("Client Log", &paths.client_log.display().to_string());
        ui.kv("Tunnel Log", &paths.tunnel_log.display().to_string());
        println!();
        ui.opt("1", "Restart Client", "stop then start active profile");
        ui.opt("2", "Start Foreground", "run attached in this terminal (Ctrl+C stops)");
        ui.opt("3", "View Client Log", "last 30 lines of client.log");
        ui.opt("4", "View Tunnel Log", "last 20 lines of tunnel.log");
        println!();
        ui.opt("0", "Back", "return to main menu");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Action") {
            Ok(Some('1')) => {
                println!();
                let out = stop_session(paths);
                ui.info(&out.message);
                let _ = cli_start(paths, cfg, ui, !cfg.detach_by_default, true);
                ui.pause();
            }
            Ok(Some('2')) => {
                println!();
                ui.info("Running in foreground — press Ctrl+C to stop.");
                let _ = cli_start(paths, cfg, ui, true, false);
                ui.pause();
            }
            Ok(Some('3')) => {
                println!();
                let tail = read_log_tail(&paths.client_log, 30);
                println!("{}", if tail.is_empty() { "(empty)" } else { &tail });
                ui.pause();
            }
            Ok(Some('4')) => {
                println!();
                let tail = read_log_tail(&paths.tunnel_log, 20);
                println!("{}", if tail.is_empty() { "(empty)" } else { &tail });
                ui.pause();
            }
            Ok(Some('0')) | Ok(Some('\r')) | Ok(Some('\n')) | Ok(None) => return,
            _ => {}
        }
    }
}

fn save_with_feedback(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    if let Err(e) = save_config(paths, cfg) {
        ui.err(&format!("Failed to save config: {e}"));
        ui.pause();
    }
}