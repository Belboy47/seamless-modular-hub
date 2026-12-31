use crate::config::{write_atomic, ManagerConfig, SmhPaths, SshTunnelConfig};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs::{self, OpenOptions};
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeState {
    pub client_pid: u32,
    pub client_started_at: u64,
    pub client_creation_time_100ns: Option<u64>,
    pub tunnel_pid: Option<u32>,
    pub tunnel_started_at: Option<u64>,
    pub tunnel_creation_time_100ns: Option<u64>,
    pub tunnel_local_addr: Option<String>,
    #[serde(default)]
    pub profile_name: String,
    pub device_id: String,
    pub hub_address: String,
    pub plugins: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StatusSnapshot {
    pub client_running: bool,
    pub tunnel_running: bool,
    pub tunnel_port_open: bool,
    pub state: Option<RuntimeState>,
}

#[derive(Debug, Clone)]
pub struct StartOutcome {
    pub client_pid: u32,
    pub tunnel_pid: Option<u32>,
    pub reused_tunnel: bool,
    pub foreground_exit_code: Option<i32>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct StopOutcome {
    pub client_stopped: bool,
    pub tunnel_stopped: bool,
    pub message: String,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn format_uptime(started_at: u64) -> String {
    let elapsed = now_unix_secs().saturating_sub(started_at);
    let days = elapsed / 86_400;
    let hours = (elapsed % 86_400) / 3_600;
    let mins = (elapsed % 3_600) / 60;
    let secs = elapsed % 60;
    if days > 0 {
        format!("{days}d {hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

pub fn find_client_binary() -> Result<PathBuf, String> {
    let exe = env::current_exe().map_err(|e| format!("failed to locate current exe: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| "current exe has no parent directory".to_string())?;
    #[cfg(windows)]
    let name = "smh-client.exe";
    #[cfg(not(windows))]
    let name = "smh-client";

    let candidate = dir.join(name);
    if candidate.is_file() {
        return Ok(candidate);
    }
    Err(format!(
        "could not find {name} next to {} (expected {})",
        exe.display(),
        candidate.display()
    ))
}

pub fn resolve_plugin_dir(cfg: &ManagerConfig) -> Option<PathBuf> {
    if let Some(dir) = cfg
        .plugins
        .plugin_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(dir));
    }
    let exe = env::current_exe().ok()?;
    let bin_dir = exe.parent()?;
    if let Some(root) = bin_dir.parent() {
        let sibling = root.join("plugins");
        if sibling.is_dir() {
            return Some(sibling);
        }
    }
    let same_dir = bin_dir.join("plugins");
    if same_dir.is_dir() {
        return Some(same_dir);
    }
    None
}

pub fn build_ssh_args(tunnel: &SshTunnelConfig, detached: bool) -> Vec<String> {
    let mut args = vec![
        "-N".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
    ];
    if detached && tunnel.identity_file.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        args.push("-o".to_string());
        args.push("BatchMode=yes".to_string());
    }
    args.push("-p".to_string());
    args.push(tunnel.port.to_string());
    args.push("-L".to_string());
    args.push(format!(
        "127.0.0.1:{}:127.0.0.1:{}",
        tunnel.local_port, tunnel.remote_port
    ));
    if tunnel.forward_admin_panel
        && tunnel.admin_local_port > 0
        && tunnel.admin_remote_port > 0
        && tunnel.admin_local_port != tunnel.local_port
    {
        args.push("-L".to_string());
        args.push(format!(
            "127.0.0.1:{}:127.0.0.1:{}",
            tunnel.admin_local_port, tunnel.admin_remote_port
        ));
    }
    if let Some(key) = tunnel
        .identity_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("-i".to_string());
        args.push(key.to_string());
    }
    args.push(format!("{}@{}", tunnel.user.trim(), tunnel.host.trim()));
    args
}

pub fn build_client_args(cfg: &ManagerConfig, plugin_dir: Option<&Path>) -> Vec<String> {
    let Some(prof) = cfg.active() else {
        return Vec::new();
    };
    let mut args = vec![
        prof.effective_hub_address(),
        prof.device_id.trim().to_string(),
    ];
    let fp = prof.hub_fingerprint.trim();
    if !fp.is_empty() {
        args.push("--hub-fingerprint".to_string());
        args.push(fp.to_string());
    }
    if prof.webpki {
        args.push("--webpki".to_string());
    }
    let transport = prof.transport.trim();
    if !transport.is_empty() && transport != "tls" {
        args.push("--transport".to_string());
        args.push(transport.to_string());
    }
    if let Some(allow_dir) = cfg
        .plugins
        .allow_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--allow-dir".to_string());
        args.push(allow_dir.to_string());
    }
    if let Some(pdir) = plugin_dir {
        args.push("--plugin-dir".to_string());
        args.push(pdir.to_string_lossy().into_owned());
    }
    for plug in &cfg.plugins.enabled {
        let p = plug.trim();
        if !p.is_empty() {
            args.push("--enable-plugin".to_string());
            args.push(p.to_string());
        }
    }
    args
}

pub fn is_local_port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

pub fn load_state(paths: &SmhPaths) -> Option<RuntimeState> {
    let raw = fs::read_to_string(&paths.state_file).ok()?;
    serde_json::from_str::<RuntimeState>(&raw).ok()
}

fn save_state(paths: &SmhPaths, state: &RuntimeState) -> io::Result<()> {
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic(&paths.state_file, format!("{json}\n").as_bytes())
}

pub fn get_status(paths: &SmhPaths, cfg: &ManagerConfig) -> StatusSnapshot {
    let tunnel_port_open = cfg
        .active()
        .filter(|p| p.ssh_tunnel.enabled)
        .is_some_and(|p| is_local_port_open(p.ssh_tunnel.local_port));

    let Some(state) = load_state(paths) else {
        return StatusSnapshot {
            client_running: false,
            tunnel_running: false,
            tunnel_port_open,
            state: None,
        };
    };

    let client_running = is_process_alive(state.client_pid, state.client_creation_time_100ns);
    let tunnel_running = state
        .tunnel_pid
        .is_some_and(|pid| is_process_alive(pid, state.tunnel_creation_time_100ns));

    if !client_running && !tunnel_running {
        let _ = fs::remove_file(&paths.state_file);
        let _ = fs::remove_file(&paths.gui_owner_file);
        return StatusSnapshot {
            client_running: false,
            tunnel_running: false,
            tunnel_port_open,
            state: None,
        };
    }

    StatusSnapshot {
        client_running,
        tunnel_running,
        tunnel_port_open,
        state: Some(state),
    }
}
pub fn start_session(
    paths: &SmhPaths,
    cfg: &ManagerConfig,
    foreground: bool,
) -> Result<StartOutcome, String> {
    let prof = cfg
        .active()
        .ok_or_else(|| "No relay configured yet. Run 'smh --relay <url> --name <device>' or add a relay in the menu.".to_string())?;
    prof.validate_for_start()?;
    paths
        .ensure_dirs()
        .map_err(|e| format!("failed to prepare {}: {e}", paths.home.display()))?;

    let status = get_status(paths, cfg);
    if status.client_running {
        let pid = status.state.map(|s| s.client_pid).unwrap_or(0);
        return Err(format!("SMH client is already running (PID {pid})."));
    }

    let client_bin = find_client_binary()?;
    let plugin_dir = resolve_plugin_dir(cfg);
    let detached = !foreground;
    let mut notes = Vec::new();

    if plugin_dir.is_none() && !cfg.plugins.enabled.is_empty() {
        notes.push(
            "No plugins directory auto-detected; built-in plugins will still work (set plugin_dir in menu 3 if needed)."
                .to_string(),
        );
    }

    let mut tunnel_child: Option<Child> = None;
    let mut tunnel_pid: Option<u32> = None;
    let mut tunnel_creation: Option<u64> = None;
    let mut tunnel_started_at: Option<u64> = None;
    let mut reused_tunnel = false;

    if prof.ssh_tunnel.enabled {
        let local_port = prof.ssh_tunnel.local_port;
        if is_local_port_open(local_port) {
            reused_tunnel = true;
            notes.push(format!(
                "Reusing existing listener on 127.0.0.1:{local_port}."
            ));
        } else {
            let ssh_args = build_ssh_args(&prof.ssh_tunnel, detached);
            let mut cmd = Command::new("ssh");
            cmd.args(&ssh_args);
            let ssh_interactive = prof.ssh_tunnel.identity_file.as_deref().map(str::trim).unwrap_or("").is_empty();
            if detached && !ssh_interactive {
                let log_file = open_log_truncate(&paths.tunnel_log)?;
                let log_err = log_file
                    .try_clone()
                    .map_err(|e| format!("failed to clone tunnel log handle: {e}"))?;
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::from(log_file))
                    .stderr(Stdio::from(log_err));
                configure_detached(&mut cmd);
            } else {
                if detached {
                    configure_new_console(&mut cmd);
                } else {
                    cmd.stdin(Stdio::inherit())
                        .stdout(Stdio::inherit())
                        .stderr(Stdio::inherit());
                }
            }

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("failed to spawn ssh tunnel: {e}"))?;
            let pid = child.id();
            let creation = get_process_creation_time(pid);

            let deadline = Instant::now() + Duration::from_secs(45);
            let mut ready = false;
            while Instant::now() < deadline {
                if let Ok(Some(exit)) = child.try_wait() {
                    let tail = read_log_tail(&paths.tunnel_log, 8);
                    let detail = if tail.trim().is_empty() {
                        format!("ssh exited early ({exit}). Check key/agent auth or try foreground mode.")
                    } else {
                        format!("ssh exited early ({exit}):\n{}", tail.trim())
                    };
                    return Err(detail);
                }
                let hub_ready = is_local_port_open(local_port);
                let admin_ready = !prof.ssh_tunnel.forward_admin_panel
                    || prof.ssh_tunnel.admin_local_port == 0
                    || is_local_port_open(prof.ssh_tunnel.admin_local_port);
                if hub_ready && admin_ready {
                    thread::sleep(Duration::from_millis(200));
                    if child.try_wait().ok().flatten().is_none() {
                        ready = true;
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(150));
            }
            if !ready {
                let _ = child.kill();
                let _ = child.wait();
                let tail = read_log_tail(&paths.tunnel_log, 8);
                return Err(format!(
                    "timed out waiting for SSH tunnel on 127.0.0.1:{local_port}.{}",
                    if tail.trim().is_empty() {
                        String::new()
                    } else {
                        format!("\n{}", tail.trim())
                    }
                ));
            }

            tunnel_pid = Some(pid);
            tunnel_creation = creation;
            tunnel_started_at = Some(now_unix_secs());
            tunnel_child = Some(child);
        }
    }

    let client_args = build_client_args(cfg, plugin_dir.as_deref());
    let mut cmd = Command::new(&client_bin);
    cmd.args(&client_args);
    cmd.env("SMH_KEY_DIR", &paths.key_dir);
    cmd.env(
        "SMH_PLUGIN_TIMEOUT_MS",
        cfg.plugins.plugin_timeout_ms.to_string(),
    );

    if cfg.is_plugin_enabled("terminal") {
        cmd.env("SMH_TERMINAL_ENABLE", "1");
        if let Some(root) = cfg
            .plugins
            .terminal_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd.env("SMH_TERMINAL_ROOT", root);
        }
    }

    let gui_enabled = cfg.is_plugin_enabled("windows_gui_input");
    if gui_enabled {
        let _ = fs::remove_file(&paths.gui_stop_file);
        let _ = fs::remove_file(&paths.gui_owner_file);
        cmd.env(
            "SMH_GUI_INPUT_SCOPE",
            if cfg.plugins.gui_desktop_scope {
                "desktop"
            } else {
                "window"
            },
        );
        cmd.env("SMH_GUI_INPUT_CONSENT", "1");
        cmd.env("SMH_GUI_INPUT_ALLOW_NATIVE", "1");
        cmd.env("SMH_GUI_INPUT_STOP_FILE", &paths.gui_stop_file);
        cmd.env("SMH_GUI_INPUT_SESSION_OWNER_FILE", &paths.gui_owner_file);
    }

    if detached {
        let log_file = open_log_truncate(&paths.client_log)?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("failed to clone client log handle: {e}"))?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err));
        configure_detached(&mut cmd);
    } else {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    }

    let mut client_child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(mut tc) = tunnel_child {
                let _ = tc.kill();
                let _ = tc.wait();
            }
            return Err(format!("failed to spawn {}: {e}", client_bin.display()));
        }
    };

    let client_pid = client_child.id();
    let client_creation = get_process_creation_time(client_pid);
    let started_at = now_unix_secs();

    if gui_enabled {
        if let Some(creation_100ns) = client_creation {
            let owner_json = serde_json::json!({
                "version": 1,
                "mode": "owner_bound",
                "owner_pid": client_pid,
                "owner_creation_time_100ns": creation_100ns,
                "started_at": started_at
            });
            let _ = write_atomic(
                &paths.gui_owner_file,
                format!("{owner_json}\n").as_bytes(),
            );
        }
    }

    let runtime = RuntimeState {
        client_pid,
        client_started_at: started_at,
        client_creation_time_100ns: client_creation,
        tunnel_pid,
        tunnel_started_at,
        tunnel_creation_time_100ns: tunnel_creation,
        tunnel_local_addr: if prof.ssh_tunnel.enabled {
            Some(format!("127.0.0.1:{}", prof.ssh_tunnel.local_port))
        } else {
            None
        },
        profile_name: prof.name.clone(),
        device_id: prof.device_id.clone(),
        hub_address: prof.effective_hub_address(),
        plugins: cfg.plugins.enabled.clone(),
    };

    save_state(paths, &runtime).map_err(|e| format!("failed to write runtime state: {e}"))?;

    if foreground {
        let exit = client_child
            .wait()
            .map_err(|e| format!("failed waiting for smh-client: {e}"))?;
        if let Some(mut tc) = tunnel_child {
            let _ = tc.kill();
            let _ = tc.wait();
        }
        let _ = fs::remove_file(&paths.state_file);
        let _ = fs::remove_file(&paths.gui_owner_file);
        return Ok(StartOutcome {
            client_pid,
            tunnel_pid,
            reused_tunnel,
            foreground_exit_code: exit.code(),
            notes,
        });
    }

    thread::sleep(Duration::from_millis(400));
    if let Ok(Some(exit)) = client_child.try_wait() {
        if let Some(mut tc) = tunnel_child {
            let _ = tc.kill();
            let _ = tc.wait();
        }
        let _ = fs::remove_file(&paths.state_file);
        let _ = fs::remove_file(&paths.gui_owner_file);
        let tail = read_log_tail(&paths.client_log, 10);
        return Err(format!(
            "smh-client exited immediately ({exit}).{}",
            if tail.trim().is_empty() {
                String::new()
            } else {
                format!("\n{}", tail.trim())
            }
        ));
    }

    Ok(StartOutcome {
        client_pid,
        tunnel_pid,
        reused_tunnel,
        foreground_exit_code: None,
        notes,
    })
}

pub fn stop_session(paths: &SmhPaths) -> StopOutcome {
    let Some(state) = load_state(paths) else {
        let _ = fs::remove_file(&paths.gui_owner_file);
        return StopOutcome {
            client_stopped: false,
            tunnel_stopped: false,
            message: "No managed SMH session is currently running.".to_string(),
        };
    };

    let client_stopped =
        terminate_process(state.client_pid, state.client_creation_time_100ns);
    let tunnel_stopped = state
        .tunnel_pid
        .is_some_and(|pid| terminate_process(pid, state.tunnel_creation_time_100ns));

    let _ = fs::remove_file(&paths.state_file);
    let _ = fs::remove_file(&paths.gui_owner_file);
    let _ = fs::remove_file(&paths.gui_stop_file);

    let msg = match (client_stopped, tunnel_stopped) {
        (true, true) => format!(
            "Stopped smh-client (PID {}) and managed SSH tunnel (PID {}).",
            state.client_pid,
            state.tunnel_pid.unwrap_or(0)
        ),
        (true, false) => format!("Stopped smh-client (PID {}).", state.client_pid),
        (false, true) => format!(
            "Client was already stopped; closed managed SSH tunnel (PID {}).",
            state.tunnel_pid.unwrap_or(0)
        ),
        (false, false) => {
            "Cleaned up stale session state (processes were already exited).".to_string()
        }
    };

    StopOutcome {
        client_stopped,
        tunnel_stopped,
        message: msg,
    }
}

pub fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(content) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn open_log_truncate(path: &Path) -> Result<fs::File, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create log dir {}: {e}", parent.display()))?;
    }
    OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| format!("failed to open log {}: {e}", path.display()))
}
#[cfg(windows)]
fn configure_detached(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
}

#[cfg(not(windows))]
fn configure_detached(_cmd: &mut Command) {}

#[cfg(windows)]
fn configure_new_console(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
    cmd.creation_flags(CREATE_NEW_CONSOLE);
}

#[cfg(not(windows))]
fn configure_new_console(_cmd: &mut Command) {}

pub fn open_browser_url(url: &str) -> Result<(), String> {
    #[cfg(windows)]
    let status = Command::new("cmd")
        .args(["/C", "start", "", url])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    #[cfg(target_os = "macos")]
    let status = Command::new("open")
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = Command::new("xdg-open")
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("browser opener exited with {s}")),
        Err(e) => Err(format!("failed to open browser: {e}")),
    }
}

#[cfg(windows)]
mod win_proc {
    use std::ffi::c_void;

    type Handle = *mut c_void;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const STILL_ACTIVE: u32 = 259;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    pub fn creation_time(pid: u32) -> Option<u64> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut c = FileTime::default();
            let mut e = FileTime::default();
            let mut k = FileTime::default();
            let mut u = FileTime::default();
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(((c.high as u64) << 32) | (c.low as u64))
        }
    }

    pub fn is_alive(pid: u32, expected_creation: Option<u64>) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let code_ok = GetExitCodeProcess(h, &mut code) != 0;
            let mut creation_match = true;
            if let Some(exp) = expected_creation {
                let mut c = FileTime::default();
                let mut e = FileTime::default();
                let mut k = FileTime::default();
                let mut u = FileTime::default();
                if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 {
                    let actual = ((c.high as u64) << 32) | (c.low as u64);
                    creation_match = actual == exp;
                } else {
                    creation_match = false;
                }
            }
            CloseHandle(h);
            code_ok && code == STILL_ACTIVE && creation_match
        }
    }

    pub fn terminate(pid: u32, expected_creation: Option<u64>) -> bool {
        if !is_alive(pid, expected_creation) {
            return false;
        }
        unsafe {
            let h = OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            );
            if h.is_null() {
                return false;
            }
            let ok = TerminateProcess(h, 0) != 0;
            CloseHandle(h);
            ok
        }
    }
}

pub fn get_process_creation_time(pid: u32) -> Option<u64> {
    #[cfg(windows)]
    {
        win_proc::creation_time(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

pub fn is_process_alive(pid: u32, expected_creation: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        win_proc::is_alive(pid, expected_creation)
    }
    #[cfg(not(windows))]
    {
        let _ = expected_creation;
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

pub fn terminate_process(pid: u32, expected_creation: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        win_proc::terminate(pid, expected_creation)
    }
    #[cfg(not(windows))]
    {
        if !is_process_alive(pid, expected_creation) {
            return false;
        }
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[derive(Debug, Clone)]
pub struct UpdateCheck {
    pub installed_version: String,
    pub latest_tag: String,
    pub update_available: bool,
}

pub fn detect_relay_state_from_log(paths: &SmhPaths) -> String {
    let Ok(text) = fs::read_to_string(&paths.client_log) else {
        return "starting".to_string();
    };
    let mut state = "connecting";
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("ONLINE ") || t == "ONLINE" {
            state = "connected";
        } else if t.starts_with("PAIR ") {
            state = "pairing";
        } else if t.starts_with("OFFLINE ") {
            state = "reconnecting";
        } else if t.starts_with("Error:") {
            state = "error";
        }
    }
    state.to_string()
}

pub fn has_local_keys(paths: &SmhPaths) -> bool {
    fs::read_dir(&paths.key_dir)
        .ok()
        .map(|mut rd| rd.any(|e| e.ok().is_some_and(|f| f.path().is_file())))
        .unwrap_or(false)
}

pub fn clear_local_keys(paths: &SmhPaths) -> io::Result<usize> {
    let mut removed = 0;
    if let Ok(rd) = fs::read_dir(&paths.key_dir) {
        for entry in rd.flatten() {
            if entry.path().is_file() && fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

pub fn check_latest_release(current_version: &str) -> Result<UpdateCheck, String> {
    let url = format!(
        "{}://api.github.com/repos/Belboy47/seamless-modular-hub/releases?per_page=10",
        "https"
    );
    #[cfg(windows)]
    let curl = "curl.exe";
    #[cfg(not(windows))]
    let curl = "curl";

    let out = Command::new(curl)
        .args(["-fsSL", "-A", "smh-updater", &url])
        .output()
        .map_err(|e| format!("failed to run {curl}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("GitHub API request failed: {}", err.trim()));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let releases: Vec<serde_json::Value> = serde_json::from_str(&body)
        .map_err(|e| format!("failed to parse GitHub releases JSON: {e}"))?;
    let latest = releases
        .into_iter()
        .find(|r| !r.get("draft").and_then(|v| v.as_bool()).unwrap_or(false))
        .ok_or_else(|| "no published release found on GitHub".to_string())?;
    let latest_tag = latest
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "release missing tag_name".to_string())?
        .to_string();
    let installed_norm = current_version.trim().trim_start_matches('v');
    let latest_norm = latest_tag.trim().trim_start_matches('v');
    Ok(UpdateCheck {
        installed_version: format!("v{installed_norm}"),
        latest_tag: latest_tag.clone(),
        update_available: installed_norm != latest_norm,
    })
}

pub fn launch_self_update() -> Result<String, String> {
    let script_url = format!(
        "{}://raw.githubusercontent.com/Belboy47/seamless-modular-hub/feat/smh-manager/install.ps1",
        "https"
    );
    #[cfg(windows)]
    {
        let tmp = env::temp_dir().join(format!("smh-self-update-{}.ps1", std::process::id()));
        let ps = format!(
            "Start-Sleep -Milliseconds 1200\r\n\
             $ErrorActionPreference='Stop'\r\n\
             $dst=Join-Path $env:TEMP 'smh-install-latest.ps1'\r\n\
             & curl.exe -fSL --retry 3 -A 'smh-updater' -o $dst '{script_url}'\r\n\
             & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $dst\r\n\
             Write-Host ''\r\n\
             Write-Host 'Update complete. Press any key to close...' -ForegroundColor Green\r\n\
             $null = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown')\r\n"
        );
        fs::write(&tmp, ps).map_err(|e| format!("failed to write updater script: {e}"))?;
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &tmp.to_string_lossy(),
        ]);
        configure_new_console(&mut cmd);
        cmd.spawn()
            .map_err(|e| format!("failed to launch updater window: {e}"))?;
        Ok("Launched updater in a new PowerShell window — this SMH manager will now exit so smh.exe can be replaced cleanly.".to_string())
    }
    #[cfg(not(windows))]
    {
        Err(format!("Automatic self-update is currently Windows-only; re-download from {script_url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_args_include_forwarding_and_batch_when_detached() {
        let tunnel = SshTunnelConfig {
            enabled: true,
            host: "server.example.com".to_string(),
            port: 1376,
            user: "alice".to_string(),
            local_port: 17878,
            remote_port: 17878,
            identity_file: Some("/home/alice/.ssh/id_ed25519".to_string()),
            forward_admin_panel: true,
            admin_local_port: 8787,
            admin_remote_port: 8787,
        };
        let detached = build_ssh_args(&tunnel, true);
        assert!(detached.contains(&"BatchMode=yes".to_string()));
        assert!(detached.contains(&"127.0.0.1:17878:127.0.0.1:17878".to_string()));
        assert_eq!(
            detached
                .iter()
                .filter(|a| a.as_str() == "127.0.0.1:8787:127.0.0.1:8787")
                .count(),
            1
        );
        assert!(detached.contains(&"alice@server.example.com".to_string()));

        let fg = build_ssh_args(&tunnel, false);
        assert!(!fg.contains(&"BatchMode=yes".to_string()));
    }

    #[test]
    fn client_args_include_fingerprint_and_plugins() {
        let mut cfg = ManagerConfig::default();
        cfg.add_or_replace_profile(crate::config::ServerProfile {
            name: "stage".to_string(),
            hub_address: "127.0.0.1:17878".to_string(),
            device_id: "windows-laptop-stage".to_string(),
            hub_fingerprint: "deadbeef".to_string(),
            transport: "tls".to_string(),
            webpki: false,
            ssh_tunnel: SshTunnelConfig::default(),
        });

        cfg.plugins.enabled = vec!["terminal".to_string(), "windows_gui_input".to_string()];
        let args = build_client_args(&cfg, Some(Path::new("C:\\smh\\plugins")));
        assert_eq!(args[0], "127.0.0.1:17878");
        assert_eq!(args[1], "windows-laptop-stage");
        assert!(args.contains(&"--hub-fingerprint".to_string()));
        assert!(args.contains(&"deadbeef".to_string()));
        assert!(args.contains(&"--plugin-dir".to_string()));
        assert!(args.contains(&"windows_gui_input".to_string()));
    }
}
