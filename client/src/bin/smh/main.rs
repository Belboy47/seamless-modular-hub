mod config;
mod process;
mod ui;

use config::{load_config, save_config, ManagerConfig, ServerProfile, SmhPaths, SshTunnelConfig};
use process::{format_uptime, get_status, is_local_port_open, open_browser_url, read_log_tail, start_session, stop_session};
use std::env;
use std::process::ExitCode;
use ui::Ui;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let paths = SmhPaths::resolve();
    let ui = Ui::init();

    if args.is_empty() {
        return run_interactive(&paths, &ui);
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
            let fg = args.iter().any(|a| a == "--foreground" || a == "-f");
            let (cfg, warn) = load_config(&paths);
            if let Some(w) = warn {
                ui.warn(&w);
            }
            cli_start(&paths, &cfg, &ui, fg || !cfg.detach_by_default)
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
            cli_start(&paths, &cfg, &ui, !cfg.detach_by_default)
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
            let prof = cfg.active();
            let Some(url) = prof.admin_panel_url() else {
                ui.warn("Admin panel is disabled for the active profile.");
                return ExitCode::SUCCESS;
            };
            if prof.ssh_tunnel.enabled && !is_local_port_open(prof.ssh_tunnel.admin_local_port) {
                ui.warn(&format!(
                    "Admin panel port {} is not open yet. Start client with SSH tunnel + Admin Panel enabled first.",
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
    println!("  smh                   Open interactive manager TUI");
    println!("  smh start [-f]        Start active profile (SSH tunnel + smh-client)");
    println!("  smh stop              Stop managed smh-client and SSH tunnel");
    println!("  smh restart           Restart managed session");
    println!("  smh status            Show live client, tunnel, and profile status");
    println!("  smh logs [N]          Show last N log lines (default 40)");
    println!("  smh panel             Open the forwarded Admin Panel in your browser");
    println!("  smh config            Show config file path and JSON");
}

fn cli_start(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui, foreground: bool) -> ExitCode {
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
        "(not set)".to_string()
    } else if trimmed.len() <= 16 {
        trimmed.to_string()
    } else {
        format!("{}...{}", &trimmed[..8], &trimmed[trimmed.len() - 8..])
    }
}

fn render_status_block(paths: &SmhPaths, cfg: &ManagerConfig, ui: &Ui) {
    let st = get_status(paths, cfg);
    let prof = cfg.active();

    let client_text = if st.client_running {
        let s = st.state.as_ref().unwrap();
        ui.c(&format!("RUNNING (PID {}, uptime {})", s.client_pid, format_uptime(s.client_started_at)), "1;92")
    } else {
        ui.c("STOPPED", "1;93")
    };

    let tunnel_text = if !prof.ssh_tunnel.enabled {
        ui.c("direct (SSH tunnel off)", "90")
    } else if st.tunnel_running {
        let tpid = st.state.as_ref().and_then(|s| s.tunnel_pid).unwrap_or(0);
        ui.c(&format!("UP (PID {}, 127.0.0.1:{})", tpid, prof.ssh_tunnel.local_port), "1;92")
    } else if st.tunnel_port_open {
        ui.c(&format!("EXTERNAL (127.0.0.1:{})", prof.ssh_tunnel.local_port), "1;96")
    } else {
        let u = if prof.ssh_tunnel.user.is_empty() { "?" } else { &prof.ssh_tunnel.user };
        let h = if prof.ssh_tunnel.host.is_empty() { "?" } else { &prof.ssh_tunnel.host };
        ui.c(&format!("DOWN ({u}@{h}:{})", prof.ssh_tunnel.port), "1;93")
    };

    let plugins_text = if cfg.plugins.enabled.is_empty() {
        ui.c("(built-in only)", "90")
    } else {
        ui.c(&cfg.plugins.enabled.join(", "), "37")
    };

    ui.kv("Profile", &ui.c(&format!("{} ({} saved)", prof.name, cfg.profiles.len()), "1;96"));
    ui.kv("Client State", &client_text);
    ui.kv("SSH Tunnel", &tunnel_text);
    ui.kv("Device ID", &ui.c(&prof.device_id, "1;97"));
    ui.kv("Hub Address", &ui.c(&prof.effective_hub_address(), "37"));
    ui.kv("Hub Pin", &ui.c(&short_fp(&prof.hub_fingerprint), "37"));
    let panel_text = match prof.admin_panel_url() {
        None => ui.c("disabled (toggle in menu 3)", "90"),
        Some(url) if !prof.ssh_tunnel.enabled => ui.c(&format!("DIRECT ({url})"), "1;92"),
        Some(url) if is_local_port_open(prof.ssh_tunnel.admin_local_port) => {
            ui.c(&format!("UP ({url})"), "1;92")
        }
        Some(url) => ui.c(&format!("enabled ({url} on start)"), "37"),
    };
    ui.kv("Admin Panel", &panel_text);
    ui.kv("Plugins", &plugins_text);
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
            ui.opt("1", "Stop Client", "stop smh-client + managed SSH tunnel");
        } else {
            ui.opt("1", "Start Client", "connect SSH tunnel + smh-client now");
        }
        ui.opt("2", "Host Profiles", "switch, add, or delete saved server profiles");
        ui.opt("3", "Connection & SSH Tunnel", "edit active profile host, tunnel, pin, device");
        ui.opt("4", "Plugins & Scope", "toggle plugins, terminal root, detach mode");
        ui.opt("5", "Logs & Control", "logs, restart, foreground start, paths");
        ui.opt("p", "Open Admin Panel", "open forwarded admin panel in browser");
        println!();
        ui.opt("6", "Stop All & Exit", "stop client + managed tunnel then quit");
        ui.opt("0", "Exit", "leave running client active");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Select") {
            Ok(Some('1')) => {
                println!();
                if st.client_running {
                    let out = stop_session(paths);
                    ui.ok(&out.message);
                } else {
                    let _ = cli_start(paths, &cfg, ui, !cfg.detach_by_default);
                }
                ui.pause();
            }
            Ok(Some('2')) => menu_profiles(paths, &mut cfg, ui),
            Ok(Some('3')) => menu_connection(paths, &mut cfg, ui),
            Ok(Some('4')) => menu_plugins(paths, &mut cfg, ui),
            Ok(Some('5')) => menu_logs_and_control(paths, &cfg, ui),
            Ok(Some('p')) | Ok(Some('P')) => {
                println!();
                let prof = cfg.active();
                match prof.admin_panel_url() {
                    None => ui.warn("Admin panel is disabled for the active profile."),
                    Some(_url)
                        if prof.ssh_tunnel.enabled
                            && !is_local_port_open(prof.ssh_tunnel.admin_local_port) =>
                    {
                        ui.warn(&format!(
                            "Port {} is not listening yet — enable Admin Panel (menu 3) and Start Client first.",
                            prof.ssh_tunnel.admin_local_port
                        ));
                    }
                    Some(url) => match open_browser_url(&url) {
                        Ok(()) => ui.ok(&format!("Opened {url}")),
                        Err(e) => ui.err(&e),
                    },
                }
                ui.pause();
            }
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
                println!();
                let Ok(Some(name)) = ui.ask_with_default("Profile Name", "new-host") else { continue };
                let name = name.trim().to_string();
                if name.is_empty() { continue; }
                let cur = cfg.active().clone();
                let device_id = ui.ask_with_default("Device ID", &cur.device_id).ok().flatten().unwrap_or(cur.device_id);
                let hub_fp = ui.ask_with_default("Hub SHA-256 Pin", &cur.hub_fingerprint).ok().flatten().unwrap_or_default();
                let ssh_host = ui.ask_with_default("SSH Host (blank for direct)", "").ok().flatten().unwrap_or_default();
                let profile = if ssh_host.trim().is_empty() {
                    let hub_addr = ui.ask_with_default("Direct Hub Address", "smh.palang-soorati.ir:443").ok().flatten().unwrap_or_else(|| "smh.palang-soorati.ir:443".to_string());
                    let is_https = hub_addr.ends_with(":443");
                    ServerProfile { name, hub_address: hub_addr, device_id, hub_fingerprint: hub_fp, transport: if is_https { "ws" } else { "tls" }.to_string(), webpki: is_https, ssh_tunnel: SshTunnelConfig::default() }
                } else {
                    let ssh_user = ui.ask_with_default("SSH User", "root").ok().flatten().unwrap_or_else(|| "root".to_string());
                    let ssh_port = ui.ask_with_default("SSH Port", "22").ok().flatten().and_then(|s| s.parse().ok()).unwrap_or(22);
                    let local_port = ui.ask_with_default("Local Port", "17878").ok().flatten().and_then(|s| s.parse().ok()).unwrap_or(17878);
                    let remote_port = ui.ask_with_default("Remote Port", "17878").ok().flatten().and_then(|s| s.parse().ok()).unwrap_or(17878);
                    ServerProfile {
                        name,
                        hub_address: format!("127.0.0.1:{local_port}"),
                        device_id,
                        hub_fingerprint: hub_fp,
                        transport: "tls".to_string(),
                        webpki: false,
                        ssh_tunnel: SshTunnelConfig { enabled: true, host: ssh_host, port: ssh_port, user: ssh_user, local_port, remote_port, identity_file: None, forward_admin_panel: true, admin_local_port: 8787, admin_remote_port: 8787 },
                    }
                };
                cfg.add_or_replace_profile(profile);
                save_with_feedback(paths, cfg, ui);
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
        let p = cfg.active().clone();
        ui.clear();
        ui.section(&format!("Connection & SSH Tunnel [{}]", p.name));
        let ssh_badge = if p.ssh_tunnel.enabled { ui.c("ENABLED", "1;92") } else { ui.c("DISABLED", "90") };
        let ssh_summary = if p.ssh_tunnel.host.is_empty() {
            "(not configured)".to_string()
        } else {
            format!("{}@{}:{} (127.0.0.1:{} -> {})", p.ssh_tunnel.user, p.ssh_tunnel.host, p.ssh_tunnel.port, p.ssh_tunnel.local_port, p.ssh_tunnel.remote_port)
        };
        ui.opt("1", "Device ID", &p.device_id);
        ui.opt("2", "Hub SHA-256 Pin", &short_fp(&p.hub_fingerprint));
        ui.opt("3", "Direct Hub Address", &p.hub_address);
        ui.opt("4", "Toggle SSH Tunnel", &ssh_badge);
        ui.opt("5", "Configure SSH Tunnel", &ssh_summary);
        ui.opt("6", "SSH Identity Key", p.ssh_tunnel.identity_file.as_deref().unwrap_or("(default / password)"));
        let panel_badge = if p.ssh_tunnel.forward_admin_panel {
            ui.c(&format!("ENABLED (127.0.0.1:{} -> {})", p.ssh_tunnel.admin_local_port, p.ssh_tunnel.admin_remote_port), "1;92")
        } else {
            ui.c("DISABLED", "90")
        };
        ui.opt("7", "Admin Panel Forward", &panel_badge);
        println!();
        ui.opt("0", "Back", "return to main menu");
        println!();
        println!("{}", ui.rule());

        match ui.read_key("Edit") {
            Ok(Some('1')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Device ID", &p.device_id) {
                    if !v.trim().is_empty() { cfg.active_mut().device_id = v.trim().to_string(); save_with_feedback(paths, cfg, ui); }
                }
            }
            Ok(Some('2')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Hub SHA-256 Fingerprint", &p.hub_fingerprint) {
                    cfg.active_mut().hub_fingerprint = v.trim().to_string(); save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('3')) => {
                if let Ok(Some(v)) = ui.ask_with_default("Direct Hub Address", &p.hub_address) {
                    if !v.trim().is_empty() { cfg.active_mut().hub_address = v.trim().to_string(); save_with_feedback(paths, cfg, ui); }
                }
            }
            Ok(Some('4')) => {
                cfg.active_mut().ssh_tunnel.enabled = !p.ssh_tunnel.enabled;
                save_with_feedback(paths, cfg, ui);
            }
            Ok(Some('5')) => {
                println!();
                let t = &mut cfg.active_mut().ssh_tunnel;
                if let Ok(Some(v)) = ui.ask_with_default("SSH Host", &t.host) { t.host = v.trim().to_string(); }
                if let Ok(Some(v)) = ui.ask_with_default("SSH User", &t.user) { t.user = v.trim().to_string(); }
                if let Ok(Some(v)) = ui.ask_with_default("SSH Port", &t.port.to_string()) { if let Ok(n) = v.parse() { t.port = n; } }
                if let Ok(Some(v)) = ui.ask_with_default("Local Port", &t.local_port.to_string()) { if let Ok(n) = v.parse() { t.local_port = n; } }
                if let Ok(Some(v)) = ui.ask_with_default("Remote Port", &t.remote_port.to_string()) { if let Ok(n) = v.parse() { t.remote_port = n; } }
                t.enabled = !t.host.is_empty();
                save_with_feedback(paths, cfg, ui);
            }
            Ok(Some('6')) => {
                println!();
                ui.info("Enter key path, Enter to keep, or '-' to clear.");
                let cur = p.ssh_tunnel.identity_file.as_deref().unwrap_or("");
                if let Ok(Some(v)) = ui.ask_with_default("SSH Identity File", cur) {
                    cfg.active_mut().ssh_tunnel.identity_file = if v.trim().is_empty() { None } else { Some(v.trim().to_string()) };
                    save_with_feedback(paths, cfg, ui);
                }
            }
            Ok(Some('7')) => {
                cfg.active_mut().ssh_tunnel.forward_admin_panel = !p.ssh_tunnel.forward_admin_panel;
                save_with_feedback(paths, cfg, ui);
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
                let _ = cli_start(paths, cfg, ui, !cfg.detach_by_default);
                ui.pause();
            }
            Ok(Some('2')) => {
                println!();
                ui.info("Running in foreground — press Ctrl+C to stop.");
                let _ = cli_start(paths, cfg, ui, true);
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