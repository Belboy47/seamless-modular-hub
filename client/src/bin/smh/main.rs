mod config;
mod process;
mod ui;

use config::{
    default_device_id, load_config, normalize_relay_input, profile_name_from_relay, save_config,
    ManagerConfig, PluginConfig, ServerProfile, SmhPaths, SshTunnelConfig,
};
use process::{
    check_latest_release, clear_local_keys, detect_relay_state_from_log, format_uptime, get_status,
    has_local_keys, launch_self_update, open_browser_url, read_log_tail, resolve_plugin_dir,
    start_session, stop_session,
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
            cfg.open_browser && !flags.no_browser,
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
                cfg.open_browser && !flags.no_browser,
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
            apply_start_flags(&paths, &mut cfg, &flags, &ui);
            let out = stop_session(&paths);
            ui.info(&out.message);
            cli_start(
                &paths,
                &cfg,
                &ui,
                flags.foreground || !cfg.detach_by_default,
                cfg.open_browser && !flags.no_browser,
            )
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
            println!(
                "{}",
                if client_tail.is_empty() {
                    "(no client logs yet)"
                } else {
                    &client_tail
                }
            );
            let tunnel_tail = read_log_tail(&paths.tunnel_log, n);
            if !tunnel_tail.is_empty() {
                println!("\n=== SSH Tunnel Log ({}) ===", paths.tunnel_log.display());
                println!("{tunnel_tail}");
            }
            ExitCode::SUCCESS
        }
        "update" | "--update" => {
            let force = args.iter().skip(1).any(|a| a == "--force" || a == "-f");
            cli_update(&paths, &ui, force)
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
    println!("  smh restart [--no-browser] [-f]         Restart managed session");
    println!("  smh status                              Show live agent & relay status");
    println!("  smh logs [N]                            Show last N log lines (default 40)");
    println!("  smh update [--force]                    Check GitHub Releases and self-update");
    println!("  smh config                              Show config file path and JSON");
}

fn cli_update(paths: &SmhPaths, ui: &Ui, force: bool) -> ExitCode {
    ui.info(&format!("Checking GitHub Releases (installed: v{VERSION})..."));
    match check_latest_release(VERSION) {
        Ok(check) => {
            ui.kv("Installed", &check.installed_version);
            ui.kv("Latest", &ui.c(&check.latest_tag, "1;96"));
            if !check.update_available && !force {
                ui.ok("SMH is already up to date.");
                return ExitCode::SUCCESS;
            }
            if !check.update_available && force {
                ui.info("Reinstalling latest version (--force)...");
            }
            let out = stop_session(paths);
            if out.client_stopped || out.tunnel_stopped {
                ui.info(&out.message);
            }
            match launch_self_update() {
                Ok(msg) => {
                    ui.ok(&msg);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    ui.err(&e);
                    ExitCode::from(1)
                }
            }
        }
        Err(e) => {
            ui.err(&e);
            ExitCode::from(1)
        }
    }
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
            ui.info(
                "Waiting for approval (expires in 5 minutes; Ctrl+C to leave running in background)...",
            );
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
            ui.warn(
                "Timed out waiting for approval. Client is still running; check 'smh status' or 'smh logs'.",
            );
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
                ui.info(&format!(
                    "smh-client exited (code {:?}).",
                    out.foreground_exit_code
                ));
            } else {
                let tunnel_part = match (out.tunnel_pid, out.reused_tunnel) {
                    (Some(tpid), _) => format!(" (SSH tunnel PID {tpid})"),
                    (None, true) => " (reusing existing SSH tunnel)".to_string(),
                    (None, false) => String::new(),
                };
                ui.ok(&format!(
                    "Started smh-client (PID {}){tunnel_part}.",
                    out.client_pid
                ));
                watch_client_startup(paths, cfg, ui, open_browser);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            ui.err(&e);
            ExitCode::from(1)
        }
    }
}

fn confirm_yn(ui: &Ui, prompt: &str) -> bool {
    match ui.ask_line(&format!("{prompt} [y/N]:")) {
        Ok(Some(ans)) => matches!(ans.trim().to_ascii_lowercase().as_str(), "y" | "yes"),
        _ => false,
    }
}

fn offer_controlled_restart(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    if !get_status(paths, cfg).client_running {
        return;
    }
    println!();
    if confirm_yn(ui, "Agent is currently running. Restart now to apply changes?") {
        let out = stop_session(paths);
        ui.info(&out.message);
        let _ = cli_start(paths, cfg, ui, !cfg.detach_by_default, cfg.open_browser);
    } else {
        ui.info("Changes saved. Restart the agent later from Agent Control to apply.");
    }
}

fn formatted_relay_state(paths: &SmhPaths, client_running: bool, ui: &Ui) -> String {
    if !client_running {
        return ui.c("disconnected", "90");
    }
    match detect_relay_state_from_log(paths).as_str() {
        "connected" => ui.c("connected", "1;92"),
        "pairing" => ui.c("pairing (approval pending)", "1;93"),
        "reconnecting" => ui.c("reconnecting", "1;93"),
        "error" => ui.c("error (check logs)", "1;91"),
        other => ui.c(other, "1;93"),
    }
}

fn render_dashboard(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    let status = get_status(paths, cfg);
    ui.clear();
    ui.logo(VERSION);
    println!();

    let agent_badge = if status.client_running {
        let (pid, up) = status
            .state
            .as_ref()
            .map(|s| (s.client_pid, format_uptime(s.client_started_at)))
            .unwrap_or((0, "0s".to_string()));
        ui.c(&format!("● RUNNING (PID {pid}, up {up})"), "1;92")
    } else {
        ui.c("○ STOPPED", "1;93")
    };

    let relay_badge = formatted_relay_state(paths, status.client_running, ui);
    let plugins = if cfg.plugins.enabled.is_empty() {
        ui.c("(none)", "90")
    } else {
        cfg.plugins.enabled.join(", ")
    };
    let exec_mode = if cfg.detach_by_default {
        "detached (background)"
    } else {
        "foreground (interactive)"
    };

    ui.kv("Agent State", &agent_badge);
    ui.kv("Relay Status", &relay_badge);
    if let Some(prof) = cfg.active() {
        ui.kv("Device Name", &ui.c(&prof.device_id, "1;97"));
        ui.kv("Relay Address", &ui.c(&prof.relay_display_url(), "1;96"));
        if prof.ssh_tunnel.enabled {
            let tunnel_badge = if status.tunnel_running {
                ui.c("active (managed)", "1;92")
            } else if status.tunnel_port_open {
                ui.c("listening (external)", "1;93")
            } else {
                ui.c("stopped", "90")
            };
            ui.kv("SSH Tunnel", &tunnel_badge);
        }
    } else {
        ui.kv("Device Name", &ui.c("(not configured)", "1;93"));
        ui.kv(
            "Relay Address",
            &ui.c("(not configured — open 2) Connection & Identity)", "1;93"),
        );
    }
    ui.kv("Plugins", &plugins);
    ui.kv("Execution Mode", exec_mode);
    println!("{}", ui.rule());
}

fn render_status_block(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    let status = get_status(paths, cfg);
    ui.section("Agent Status");

    let agent_badge = if status.client_running {
        let (pid, up) = status
            .state
            .as_ref()
            .map(|s| (s.client_pid, format_uptime(s.client_started_at)))
            .unwrap_or((0, "0s".to_string()));
        ui.c(&format!("● RUNNING (PID {pid}, up {up})"), "1;92")
    } else {
        ui.c("○ STOPPED", "1;93")
    };
    ui.kv("Agent State", &agent_badge);
    ui.kv(
        "Relay Status",
        &formatted_relay_state(paths, status.client_running, ui),
    );
    if let Some(prof) = cfg.active() {
        ui.kv("Device Name", &prof.device_id);
        ui.kv("Relay Address", &prof.relay_display_url());
        ui.kv("Transport", &format!("{} (webpki={})", prof.transport, prof.webpki));
    } else {
        ui.kv("Relay Address", "(not configured)");
    }
    ui.kv(
        "Plugins",
        &if cfg.plugins.enabled.is_empty() {
            "(none)".to_string()
        } else {
            cfg.plugins.enabled.join(", ")
        },
    );
    ui.kv(
        "Pairing Keys",
        if has_local_keys(paths) {
            "present"
        } else {
            "none (will pair on next start)"
        },
    );
    ui.kv("Config File", &paths.config_file.display().to_string());
    ui.kv("Client Log", &paths.client_log.display().to_string());
}

fn run_interactive(paths: &SmhPaths, ui: &Ui) -> ExitCode {
    let (mut cfg, warn) = load_config(paths);
    if let Some(w) = warn {
        ui.warn(&w);
        ui.pause();
    }

    loop {
        render_dashboard(paths, &cfg, ui);
        let running = get_status(paths, &cfg).client_running;
        println!();
        ui.opt("1", "Agent Control", "Start, stop, restart, status & logs");
        ui.opt("2", "Connection & Identity", "Relay address, device name & pairing");
        ui.opt("3", "Features & Modes", "Plugins, browser pairing & execution mode");
        ui.opt("4", "Permitted Directories", "Terminal root, files & plugin folders");
        ui.opt("5", "Updates & Maintenance", "Check for updates & self-update SMH");
        if running {
            ui.opt("6", "Stop Agent & Exit", "Stop background client and close manager");
        }
        ui.opt("0", "Exit", "Close manager (agent keeps running)");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            break;
        };
        match ch {
            '1' => menu_agent_control(paths, &mut cfg, ui),
            '2' => menu_connection_identity(paths, &mut cfg, ui),
            '3' => menu_features_modes(paths, &mut cfg, ui),
            '4' => menu_permitted_directories(paths, &mut cfg, ui),
            '5' => {
                if menu_updates_maintenance(paths, &cfg, ui) {
                    return ExitCode::SUCCESS;
                }
            }
            '6' if running => {
                let out = stop_session(paths);
                ui.ok(&out.message);
                return ExitCode::SUCCESS;
            }
            '0' | 'q' | 'Q' => return ExitCode::SUCCESS,
            _ => {}
        }
    }
    ExitCode::SUCCESS
}

fn menu_agent_control(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        let status = get_status(paths, cfg);
        ui.clear();
        ui.section("Agent Control");

        let agent_badge = if status.client_running {
            let (pid, up) = status
                .state
                .as_ref()
                .map(|s| (s.client_pid, format_uptime(s.client_started_at)))
                .unwrap_or((0, "0s".to_string()));
            ui.c(&format!("● RUNNING (PID {pid}, up {up})"), "1;92")
        } else {
            ui.c("○ STOPPED", "1;93")
        };
        ui.kv("Agent State", &agent_badge);
        ui.kv(
            "Relay Status",
            &formatted_relay_state(paths, status.client_running, ui),
        );
        if let Some(prof) = cfg.active() {
            ui.kv("Device Name", &prof.device_id);
            ui.kv("Relay Address", &prof.relay_display_url());
        } else {
            ui.kv("Relay Address", &ui.c("(not configured)", "1;93"));
        }
        println!();

        ui.opt("1", "Start Agent", "Launch smh-client and connect to relay");
        ui.opt("2", "Stop Agent", "Stop running smh-client (and SSH tunnel)");
        ui.opt("3", "Restart Agent", "Stop and start with current configuration");
        ui.opt("4", "Detailed Status", "Show full runtime, paths & key status");
        ui.opt("5", "View Recent Logs", "Show last 40 lines of client.log");
        ui.opt("6", "Run in Foreground", "Attach directly to console (Ctrl+C stops)");
        ui.opt("0", "Back", "Return to main dashboard");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            return;
        };
        match ch {
            '1' => {
                if cfg.active().is_none() {
                    ui.warn("No relay configured yet. Let's set your Relay Address first.");
                    if !prompt_configure_relay(paths, cfg, ui) {
                        ui.pause();
                        continue;
                    }
                }
                let _ = cli_start(paths, cfg, ui, !cfg.detach_by_default, cfg.open_browser);
                ui.pause();
            }
            '2' => {
                let out = stop_session(paths);
                if out.client_stopped || out.tunnel_stopped {
                    ui.ok(&out.message);
                } else {
                    ui.info(&out.message);
                }
                ui.pause();
            }
            '3' => {
                if cfg.active().is_none() {
                    ui.warn("No relay configured yet. Open Connection & Identity first.");
                    ui.pause();
                    continue;
                }
                let out = stop_session(paths);
                ui.info(&out.message);
                let _ = cli_start(paths, cfg, ui, !cfg.detach_by_default, cfg.open_browser);
                ui.pause();
            }
            '4' => {
                ui.clear();
                render_status_block(paths, cfg, ui);
                ui.pause();
            }
            '5' => {
                ui.clear();
                ui.section("Recent Logs");
                let tail = read_log_tail(&paths.client_log, 40);
                println!(
                    "{}",
                    if tail.is_empty() {
                        "(no client logs yet)"
                    } else {
                        &tail
                    }
                );
                let ttail = read_log_tail(&paths.tunnel_log, 20);
                if !ttail.is_empty() {
                    ui.section("SSH Tunnel Log");
                    println!("{ttail}");
                }
                ui.pause();
            }
            '6' => {
                if cfg.active().is_none() {
                    ui.warn("No relay configured yet. Open Connection & Identity first.");
                    ui.pause();
                    continue;
                }
                if get_status(paths, cfg).client_running {
                    let out = stop_session(paths);
                    ui.info(&out.message);
                }
                let _ = cli_start(paths, cfg, ui, true, cfg.open_browser);
                ui.pause();
            }
            '0' | 'b' | 'B' | 'q' | 'Q' => return,
            _ => {}
        }
    }
}

fn prompt_configure_relay(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) -> bool {
    let cur_relay = cfg
        .active()
        .map(|p| p.relay_display_url())
        .unwrap_or_default();
    let cur_device = cfg
        .active()
        .map(|p| p.device_id.clone())
        .unwrap_or_else(default_device_id);

    let Some(relay_input) = ui
        .ask_with_default("Relay Address (domain or host:port)", &cur_relay)
        .ok()
        .flatten()
    else {
        return false;
    };
    let relay_trimmed = relay_input.trim();
    if relay_trimmed.is_empty() {
        ui.warn("Relay Address cannot be empty.");
        return false;
    }

    let Some(device_input) = ui
        .ask_with_default("Device Name", &cur_device)
        .ok()
        .flatten()
    else {
        return false;
    };
    let device_id = if device_input.trim().is_empty() {
        default_device_id()
    } else {
        device_input.trim().to_string()
    };

    let (hub_address, webpki, transport) = normalize_relay_input(relay_trimmed);
    let prof_name = profile_name_from_relay(&hub_address);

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

    match save_config(paths, cfg) {
        Ok(()) => {
            ui.ok("Saved Relay Address and Device Name.");
            true
        }
        Err(e) => {
            ui.err(&format!("Failed to save config: {e}"));
            false
        }
    }
}

fn menu_connection_identity(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Connection & Identity");

        if let Some(prof) = cfg.active() {
            ui.kv("Relay Address", &ui.c(&prof.relay_display_url(), "1;96"));
            ui.kv("Device Name", &ui.c(&prof.device_id, "1;97"));
        } else {
            ui.kv("Relay Address", &ui.c("(not configured)", "1;93"));
            ui.kv("Device Name", &ui.c("(not configured)", "1;93"));
        }
        ui.kv("Saved Relays", &cfg.profiles.len().to_string());
        ui.kv(
            "Pairing Keys",
            if has_local_keys(paths) {
                "present"
            } else {
                "none (will pair on next start)"
            },
        );
        println!();

        ui.opt("1", "Configure Relay & Device", "Set or update Relay Address & Device Name");
        ui.opt("2", "Saved Relays", "Switch, add, or delete saved relay profiles");
        ui.opt("3", "Rename This Device", "Change the Device Name shown on the hub");
        ui.opt("4", "Forget Pairing", "Clear local keys to re-pair in browser");
        ui.opt("5", "Advanced Connection", "Custom TLS pin / SSH tunnel settings");
        ui.opt("0", "Back", "Return to main dashboard");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            return;
        };
        match ch {
            '1' => {
                println!();
                if prompt_configure_relay(paths, cfg, ui) {
                    offer_controlled_restart(paths, cfg, ui);
                }
                ui.pause();
            }
            '2' => menu_switch_saved_relays(paths, cfg, ui),
            '3' => {
                let Some(active) = cfg.active().cloned() else {
                    ui.warn("Configure a Relay Address first (option 1).");
                    ui.pause();
                    continue;
                };
                println!();
                if let Ok(Some(new_name)) = ui.ask_with_default("New Device Name", &active.device_id) {
                    let trimmed = new_name.trim();
                    if !trimmed.is_empty() && trimmed != active.device_id {
                        if let Some(m) = cfg.active_mut() {
                            m.device_id = trimmed.to_string();
                        }
                        if let Err(e) = save_config(paths, cfg) {
                            ui.err(&format!("Failed to save config: {e}"));
                        } else {
                            ui.ok(&format!("Device Name updated to '{trimmed}'."));
                            offer_controlled_restart(paths, cfg, ui);
                        }
                    }
                }
                ui.pause();
            }
            '4' => {
                println!();
                if !has_local_keys(paths) {
                    ui.info("No local pairing keys found.");
                    ui.pause();
                    continue;
                }
                if confirm_yn(
                    ui,
                    "Stop agent (if running) and clear local pairing keys? You will re-pair on next start.",
                ) {
                    if get_status(paths, cfg).client_running {
                        let out = stop_session(paths);
                        ui.info(&out.message);
                    }
                    match clear_local_keys(paths) {
                        Ok(n) => ui.ok(&format!("Cleared {n} local key file(s). Start the agent to pair again.")),
                        Err(e) => ui.err(&format!("Failed to clear keys: {e}")),
                    }
                }
                ui.pause();
            }
            '5' => menu_advanced_connection(paths, cfg, ui),
            '0' | 'b' | 'B' | 'q' | 'Q' => return,
            _ => {}
        }
    }
}

fn menu_switch_saved_relays(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Saved Relays");

        if cfg.profiles.is_empty() {
            ui.info("No saved relays yet.");
        } else {
            for (idx, p) in cfg.profiles.iter().enumerate() {
                let marker = if p.name == cfg.active_profile {
                    ui.c("*", "1;92")
                } else {
                    " ".to_string()
                };
                println!(
                    " {marker} {}) {}  {}  [{}]",
                    ui.c(&(idx + 1).to_string(), "1;96"),
                    ui.c(&p.name, "1;97"),
                    ui.c(&p.relay_display_url(), "90"),
                    p.device_id
                );
            }
        }
        println!();
        ui.opt("a", "Add New Relay", "Add another relay address");
        ui.opt("d", "Delete Relay", "Remove a saved relay profile");
        ui.opt("0", "Back", "Return to Connection & Identity");
        println!();

        let Some(input) = ui.ask_line("Select number, 'a', 'd', or '0':").ok().flatten() else {
            return;
        };
        let t = input.trim();
        if t.is_empty() || t == "0" || t.eq_ignore_ascii_case("b") || t.eq_ignore_ascii_case("q") {
            return;
        }
        if t.eq_ignore_ascii_case("a") {
            if prompt_configure_relay(paths, cfg, ui) {
                offer_controlled_restart(paths, cfg, ui);
            }
            ui.pause();
            continue;
        }
        if t.eq_ignore_ascii_case("d") {
            if cfg.profiles.is_empty() {
                ui.info("Nothing to delete.");
                ui.pause();
                continue;
            }
            if let Ok(Some(num_str)) = ui.ask_line("Enter number of relay to delete:") {
                if let Ok(idx) = num_str.trim().parse::<usize>() {
                    if idx >= 1 && idx <= cfg.profiles.len() {
                        let name = cfg.profiles[idx - 1].name.clone();
                        if confirm_yn(ui, &format!("Delete saved relay '{name}'?")) {
                            match cfg.delete_profile(&name) {
                                Ok(()) => {
                                    let _ = save_config(paths, cfg);
                                    ui.ok(&format!("Deleted relay '{name}'."));
                                    offer_controlled_restart(paths, cfg, ui);
                                }
                                Err(e) => ui.err(&e),
                            }
                        }
                    }
                }
            }
            ui.pause();
            continue;
        }
        if let Ok(idx) = t.parse::<usize>() {
            if idx >= 1 && idx <= cfg.profiles.len() {
                let name = cfg.profiles[idx - 1].name.clone();
                if cfg.select_profile(&name) {
                    if let Err(e) = save_config(paths, cfg) {
                        ui.err(&format!("Failed to save config: {e}"));
                    } else {
                        ui.ok(&format!("Switched active relay to '{name}'."));
                        offer_controlled_restart(paths, cfg, ui);
                    }
                }
                ui.pause();
            }
        }
    }
}

fn menu_advanced_connection(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    loop {
        ui.clear();
        ui.section("Advanced Connection");

        let Some(prof) = cfg.active().cloned() else {
            ui.warn("Configure a Relay Address first.");
            ui.pause();
            return;
        };

        ui.kv("Hub Address", &prof.hub_address);
        ui.kv("Transport", &prof.transport);
        ui.kv("WebPKI TLS", if prof.webpki { "ON" } else { "OFF" });
        ui.kv(
            "TLS Pin (SHA-256)",
            if prof.hub_fingerprint.is_empty() {
                "(none)"
            } else {
                &prof.hub_fingerprint
            },
        );
        ui.kv(
            "SSH Tunnel",
            if prof.ssh_tunnel.enabled {
                "ENABLED"
            } else {
                "OFF"
            },
        );
        if prof.ssh_tunnel.enabled {
            ui.kv(
                "SSH Target",
                &format!(
                    "{}@{}:{} (L {} -> R {})",
                    prof.ssh_tunnel.user,
                    prof.ssh_tunnel.host,
                    prof.ssh_tunnel.port,
                    prof.ssh_tunnel.local_port,
                    prof.ssh_tunnel.remote_port
                ),
            );
        }
        println!();

        ui.opt("1", "Toggle WebPKI TLS", "Use system CA roots (ON for public HTTPS/WSS)");
        ui.opt("2", "Set Hub Fingerprint", "SHA-256 pin for self-signed hubs ('-' to clear)");
        ui.opt("3", "Toggle Transport", "Switch between 'ws' and 'tls'");
        ui.opt("4", "Toggle SSH Tunnel", "Forward hub port over SSH");
        ui.opt("5", "Configure SSH Tunnel", "Set SSH host, port, user & key");
        ui.opt("0", "Back", "Return to Connection & Identity");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            return;
        };
        let mut changed = false;
        match ch {
            '1' => {
                if let Some(m) = cfg.active_mut() {
                    m.webpki = !m.webpki;
                    changed = true;
                }
            }
            '2' => {
                if let Ok(Some(fp)) =
                    ui.ask_with_default("Hub SHA-256 Fingerprint ('-' to clear)", &prof.hub_fingerprint)
                {
                    if let Some(m) = cfg.active_mut() {
                        m.hub_fingerprint = fp.trim().to_string();
                        changed = true;
                    }
                }
            }
            '3' => {
                if let Some(m) = cfg.active_mut() {
                    m.transport = if m.transport == "ws" {
                        "tls".to_string()
                    } else {
                        "ws".to_string()
                    };
                    changed = true;
                }
            }
            '4' => {
                if let Some(m) = cfg.active_mut() {
                    m.ssh_tunnel.enabled = !m.ssh_tunnel.enabled;
                    changed = true;
                }
            }
            '5' => {
                let mut t = prof.ssh_tunnel.clone();
                if let Ok(Some(h)) = ui.ask_with_default("SSH Host", &t.host) {
                    t.host = h;
                }
                if let Ok(Some(u)) = ui.ask_with_default("SSH User", &t.user) {
                    t.user = u;
                }
                if let Ok(Some(p)) = ui.ask_with_default("SSH Port", &t.port.to_string()) {
                    if let Ok(v) = p.parse::<u16>() {
                        t.port = v;
                    }
                }
                if let Ok(Some(lp)) = ui.ask_with_default("Local Hub Port", &t.local_port.to_string()) {
                    if let Ok(v) = lp.parse::<u16>() {
                        t.local_port = v;
                    }
                }
                if let Ok(Some(rp)) = ui.ask_with_default("Remote Hub Port", &t.remote_port.to_string()) {
                    if let Ok(v) = rp.parse::<u16>() {
                        t.remote_port = v;
                    }
                }
                let cur_key = t.identity_file.clone().unwrap_or_default();
                if let Ok(Some(k)) = ui.ask_with_default("SSH Identity File ('-' to clear)", &cur_key) {
                    t.identity_file = if k.trim().is_empty() { None } else { Some(k) };
                }
                if let Some(m) = cfg.active_mut() {
                    m.ssh_tunnel = t;
                    changed = true;
                }
            }
            '0' | 'b' | 'B' | 'q' | 'Q' => return,
            _ => {}
        }

        if changed {
            if let Err(e) = save_config(paths, cfg) {
                ui.err(&format!("Failed to save config: {e}"));
                ui.pause();
            } else {
                offer_controlled_restart(paths, cfg, ui);
            }
        }
    }
}

fn on_off(ui: &Ui, flag: bool) -> String {
    if flag {
        ui.c("ON", "1;92")
    } else {
        ui.c("OFF", "90")
    }
}

fn menu_features_modes(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    let mut dirty = false;
    loop {
        ui.clear();
        ui.section("Features & Modes");

        ui.kv(
            "Execution Mode",
            if cfg.detach_by_default {
                "detached (background)"
            } else {
                "foreground (interactive)"
            },
        );
        ui.kv("Auto-Open Browser", &on_off(ui, cfg.open_browser));
        ui.kv("Plugin: terminal", &on_off(ui, cfg.is_plugin_enabled("terminal")));
        ui.kv(
            "Plugin: gui_read",
            &on_off(ui, cfg.is_plugin_enabled("windows_gui_read")),
        );
        ui.kv(
            "Plugin: gui_input",
            &on_off(ui, cfg.is_plugin_enabled("windows_gui_input")),
        );
        ui.kv("GUI Desktop Scope", &on_off(ui, cfg.plugins.gui_desktop_scope));
        ui.kv("Plugin Timeout", &format!("{} ms", cfg.plugins.plugin_timeout_ms));
        println!();

        ui.opt("1", "Toggle Execution Mode", "Switch detached vs foreground start");
        ui.opt("2", "Toggle Browser Pairing", "Auto-open approval page in browser");
        ui.opt("3", "Toggle terminal", "Enable/disable remote shell plugin");
        ui.opt("4", "Toggle windows_gui_read", "Enable/disable screen & UIA inspection");
        ui.opt("5", "Toggle windows_gui_input", "Enable/disable mouse/keyboard/UIA input");
        ui.opt("6", "Toggle GUI Desktop Scope", "Allow GUI actions across full desktop");
        ui.opt("7", "Set Plugin Timeout", "Configure per-tool execution timeout (ms)");
        ui.opt("8", "Restore Defaults", "Reset features & plugins to defaults");
        ui.opt("0", "Back", "Return to main dashboard");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            break;
        };
        let mut changed = false;
        match ch {
            '1' => {
                cfg.detach_by_default = !cfg.detach_by_default;
                changed = true;
            }
            '2' => {
                cfg.open_browser = !cfg.open_browser;
                changed = true;
            }
            '3' => {
                cfg.toggle_plugin("terminal");
                changed = true;
            }
            '4' => {
                cfg.toggle_plugin("windows_gui_read");
                changed = true;
            }
            '5' => {
                cfg.toggle_plugin("windows_gui_input");
                changed = true;
            }
            '6' => {
                cfg.plugins.gui_desktop_scope = !cfg.plugins.gui_desktop_scope;
                changed = true;
            }
            '7' => {
                println!();
                if let Ok(Some(val)) = ui.ask_with_default(
                    "Plugin Timeout (ms)",
                    &cfg.plugins.plugin_timeout_ms.to_string(),
                ) {
                    if let Ok(ms) = val.trim().parse::<u64>() {
                        if ms >= 1_000 {
                            cfg.plugins.plugin_timeout_ms = ms;
                            changed = true;
                        } else {
                            ui.warn("Timeout must be at least 1000 ms.");
                            ui.pause();
                        }
                    }
                }
            }
            '8' => {
                println!();
                if confirm_yn(ui, "Restore Features & Modes to defaults?") {
                    cfg.detach_by_default = true;
                    cfg.open_browser = true;
                    let saved_term = cfg.plugins.terminal_root.clone();
                    let saved_allow = cfg.plugins.allow_dir.clone();
                    let saved_pdir = cfg.plugins.plugin_dir.clone();
                    cfg.plugins = PluginConfig::default();
                    cfg.plugins.terminal_root = saved_term;
                    cfg.plugins.allow_dir = saved_allow;
                    cfg.plugins.plugin_dir = saved_pdir;
                    changed = true;
                }
            }
            '0' | 'b' | 'B' | 'q' | 'Q' => break,
            _ => {}
        }

        if changed {
            if let Err(e) = save_config(paths, cfg) {
                ui.err(&format!("Failed to save config: {e}"));
                ui.pause();
            } else {
                dirty = true;
            }
        }
    }

    if dirty {
        offer_controlled_restart(paths, cfg, ui);
    }
}

fn menu_permitted_directories(paths: &SmhPaths, cfg: &mut ManagerConfig, ui: &Ui) {
    let mut dirty = false;
    loop {
        ui.clear();
        ui.section("Permitted Directories");

        let term_root = cfg
            .plugins
            .terminal_root
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(default: user home)");
        let allow_dir = cfg
            .plugins
            .allow_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(not set)");
        let pdir_display = match cfg
            .plugins
            .plugin_dir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(p) => p.to_string(),
            None => resolve_plugin_dir(cfg)
                .map(|p| format!("(auto: {})", p.display()))
                .unwrap_or_else(|| "(auto: none found)".to_string()),
        };

        ui.kv("Terminal Root", term_root);
        ui.kv("Files Allow Dir", allow_dir);
        ui.kv("Plugin Directory", &pdir_display);
        println!();

        ui.opt("1", "Set Terminal Root", "Root folder for terminal plugin ('-' to reset)");
        ui.opt("2", "Set Files Allow Dir", "Approved folder for files plugin ('-' to clear)");
        ui.opt("3", "Set Plugin Directory", "Custom external plugins folder ('-' for auto)");
        ui.opt("4", "Clear All Custom Paths", "Reset all directory overrides to defaults");
        ui.opt("0", "Back", "Return to main dashboard");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            break;
        };
        let mut changed = false;
        match ch {
            '1' => {
                println!();
                let cur = cfg.plugins.terminal_root.clone().unwrap_or_default();
                if let Ok(Some(val)) =
                    ui.ask_with_default("Terminal Root path ('-' for default)", &cur)
                {
                    cfg.plugins.terminal_root = if val.trim().is_empty() { None } else { Some(val) };
                    changed = true;
                }
            }
            '2' => {
                println!();
                let cur = cfg.plugins.allow_dir.clone().unwrap_or_default();
                if let Ok(Some(val)) =
                    ui.ask_with_default("Files Allow Dir path ('-' to clear)", &cur)
                {
                    cfg.plugins.allow_dir = if val.trim().is_empty() { None } else { Some(val) };
                    changed = true;
                }
            }
            '3' => {
                println!();
                let cur = cfg.plugins.plugin_dir.clone().unwrap_or_default();
                if let Ok(Some(val)) =
                    ui.ask_with_default("Plugin Directory path ('-' for auto)", &cur)
                {
                    cfg.plugins.plugin_dir = if val.trim().is_empty() { None } else { Some(val) };
                    changed = true;
                }
            }
            '4' => {
                println!();
                if confirm_yn(ui, "Clear all custom directory overrides?") {
                    cfg.plugins.terminal_root = None;
                    cfg.plugins.allow_dir = None;
                    cfg.plugins.plugin_dir = None;
                    changed = true;
                }
            }
            '0' | 'b' | 'B' | 'q' | 'Q' => break,
            _ => {}
        }

        if changed {
            if let Err(e) = save_config(paths, cfg) {
                ui.err(&format!("Failed to save config: {e}"));
                ui.pause();
            } else {
                dirty = true;
            }
        }
    }

    if dirty {
        offer_controlled_restart(paths, cfg, ui);
    }
}

fn menu_updates_maintenance(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) -> bool {
    loop {
        ui.clear();
        ui.section("Updates & Maintenance");

        ui.kv("Installed Version", &ui.c(&format!("v{VERSION}"), "1;97"));
        ui.kv("Config File", &paths.config_file.display().to_string());
        ui.kv("Key Directory", &paths.key_dir.display().to_string());
        ui.kv("Logs Directory", &paths.logs_dir.display().to_string());
        println!();

        ui.opt("1", "Check for Updates", "Query GitHub Releases & install if newer");
        ui.opt("2", "Force Reinstall / Update", "Run latest installer now");
        ui.opt("3", "Clear Log Files", "Truncate client.log and tunnel.log");
        ui.opt("4", "View Config JSON", "Print current manager.json");
        ui.opt("0", "Back", "Return to main dashboard");
        println!();

        let Some(ch) = ui.read_key("Select").ok().flatten() else {
            return false;
        };
        match ch {
            '1' => {
                println!();
                ui.info(&format!("Checking GitHub Releases (installed: v{VERSION})..."));
                match check_latest_release(VERSION) {
                    Ok(check) => {
                        ui.kv("Installed", &check.installed_version);
                        ui.kv("Latest", &ui.c(&check.latest_tag, "1;96"));
                        if !check.update_available {
                            ui.ok("SMH is already up to date.");
                            ui.pause();
                        } else if confirm_yn(
                            ui,
                            &format!("Update SMH from {} to {} now?", check.installed_version, check.latest_tag),
                        ) {
                            let out = stop_session(paths);
                            if out.client_stopped || out.tunnel_stopped {
                                ui.info(&out.message);
                            }
                            match launch_self_update() {
                                Ok(msg) => {
                                    ui.ok(&msg);
                                    return true;
                                }
                                Err(e) => {
                                    ui.err(&e);
                                    ui.pause();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        ui.err(&e);
                        ui.pause();
                    }
                }
            }
            '2' => {
                println!();
                if confirm_yn(ui, "Stop agent (if running) and reinstall latest SMH now?") {
                    let out = stop_session(paths);
                    if out.client_stopped || out.tunnel_stopped {
                        ui.info(&out.message);
                    }
                    match launch_self_update() {
                        Ok(msg) => {
                            ui.ok(&msg);
                            return true;
                        }
                        Err(e) => {
                            ui.err(&e);
                            ui.pause();
                        }
                    }
                }
            }
            '3' => {
                let _ = fs::write(&paths.client_log, "");
                let _ = fs::write(&paths.tunnel_log, "");
                ui.ok("Cleared client.log and tunnel.log.");
                ui.pause();
            }
            '4' => {
                ui.clear();
                ui.section("Config JSON");
                if let Ok(pretty) = serde_json::to_string_pretty(cfg) {
                    println!("{pretty}");
                }
                ui.pause();
            }
            '0' | 'b' | 'B' | 'q' | 'Q' => return false,
            _ => {}
        }
    }
}
