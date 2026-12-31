use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SshTunnelConfig {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub identity_file: Option<String>,
    pub forward_admin_panel: bool,
    pub admin_local_port: u16,
    pub admin_remote_port: u16,
}

impl Default for SshTunnelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            host: String::new(),
            port: 22,
            user: String::new(),
            local_port: 17878,
            remote_port: 17878,
            identity_file: None,
            forward_admin_panel: true,
            admin_local_port: 8787,
            admin_remote_port: 8787,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServerProfile {
    pub name: String,
    pub hub_address: String,
    pub device_id: String,
    pub hub_fingerprint: String,
    pub transport: String,
    pub webpki: bool,
    pub ssh_tunnel: SshTunnelConfig,
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            name: "smh-cpanel".to_string(),
            hub_address: "smh.palang-soorati.ir:443".to_string(),
            device_id: default_device_id(),
            hub_fingerprint: String::new(),
            transport: "ws".to_string(),
            webpki: true,
            ssh_tunnel: SshTunnelConfig::default(),
        }
    }
}

pub fn normalize_relay_input(raw: &str) -> (String, bool, String) {
    let mut s = raw.trim().to_string();
    let https_prefix = format!("{}{}", "https", "://");
    let wss_prefix = format!("{}{}", "wss", "://");
    let http_prefix = format!("{}{}", "http", "://");
    let ws_prefix = format!("{}{}", "ws", "://");

    let explicit_tls = if let Some(rest) = s.strip_prefix(&https_prefix) {
        s = rest.to_string();
        Some(true)
    } else if let Some(rest) = s.strip_prefix(&wss_prefix) {
        s = rest.to_string();
        Some(true)
    } else if let Some(rest) = s.strip_prefix(&http_prefix) {
        s = rest.to_string();
        Some(false)
    } else if let Some(rest) = s.strip_prefix(&ws_prefix) {
        s = rest.to_string();
        Some(false)
    } else {
        None
    };

    if let Some((host_port, _)) = s.split_once('/') {
        s = host_port.to_string();
    }
    let s = s.trim().trim_end_matches('/').to_string();

    if let Some(is_tls) = explicit_tls {
        let addr = if s.contains(':') {
            s
        } else if is_tls {
            format!("{s}:443")
        } else {
            format!("{s}:80")
        };
        return (addr, is_tls, "ws".to_string());
    }

    let is_local = s.starts_with("127.0.0.1") || s.starts_with("localhost");
    if is_local {
        let addr = if s.contains(':') {
            s
        } else {
            format!("{s}:17878")
        };
        return (addr, false, "tls".to_string());
    }

    let addr = if s.contains(':') {
        s
    } else {
        format!("{s}:443")
    };
    let webpki = addr.ends_with(":443");
    let transport = if webpki { "ws" } else { "tls" }.to_string();
    (addr, webpki, transport)
}

pub fn profile_name_from_relay(hub_address: &str) -> String {
    let host = hub_address
        .trim()
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(hub_address.trim());
    let cleaned: String = host
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "relay".to_string()
    } else {
        cleaned
    }
}

impl ServerProfile {
    pub fn effective_hub_address(&self) -> String {
        if self.ssh_tunnel.enabled {
            format!("127.0.0.1:{}", self.ssh_tunnel.local_port)
        } else {
            self.hub_address.clone()
        }
    }

    pub fn relay_display_url(&self) -> String {
        if self.ssh_tunnel.enabled {
            format!(
                "ssh {}@{}:{} -> 127.0.0.1:{}",
                self.ssh_tunnel.user,
                self.ssh_tunnel.host,
                self.ssh_tunnel.port,
                self.ssh_tunnel.local_port
            )
        } else if self.webpki {
            let host = self
                .hub_address
                .trim()
                .strip_suffix(":443")
                .unwrap_or(self.hub_address.trim());
            format!("{}://{host}", "https")
        } else {
            self.hub_address.clone()
        }
    }

    pub fn admin_panel_url(&self) -> Option<String> {
        if !self.ssh_tunnel.enabled && self.webpki {
            let host = self
                .hub_address
                .trim()
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(self.hub_address.trim());
            if host.is_empty() {
                return None;
            }
            return Some(format!("{}://{host}/", "https"));
        }
        if self.ssh_tunnel.enabled && self.ssh_tunnel.forward_admin_panel {
            return Some(format!(
                "{}://127.0.0.1:{}",
                "http", self.ssh_tunnel.admin_local_port
            ));
        }
        None
    }

    pub fn validate_for_start(&self) -> Result<(), String> {
        if self.device_id.trim().is_empty() {
            return Err("Device ID is empty. Set it in Connection & SSH Tunnel.".to_string());
        }
        if self.ssh_tunnel.enabled {
            if self.ssh_tunnel.host.trim().is_empty() || self.ssh_tunnel.user.trim().is_empty() {
                return Err(
                    "SSH tunnel is enabled, but SSH host or user is empty. Configure it in menu 3."
                        .to_string(),
                );
            }
            if self.ssh_tunnel.port == 0
                || self.ssh_tunnel.local_port == 0
                || self.ssh_tunnel.remote_port == 0
            {
                return Err("SSH tunnel ports must be non-zero.".to_string());
            }
        } else if self.hub_address.trim().is_empty() {
            return Err("Hub address is empty. Set it in Connection & SSH Tunnel.".to_string());
        }
        if !self.webpki && self.hub_fingerprint.trim().is_empty() {
            return Err(
                "Hub SHA-256 fingerprint is empty. Set it in Connection & SSH Tunnel.".to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PluginConfig {
    pub plugin_dir: Option<String>,
    pub enabled: Vec<String>,
    pub terminal_root: Option<String>,
    pub allow_dir: Option<String>,
    pub gui_desktop_scope: bool,
    pub plugin_timeout_ms: u64,
}

impl Default for PluginConfig {
    fn default() -> Self {
        #[cfg(windows)]
        let default_enabled = vec![
            "terminal".to_string(),
            "windows_gui_read".to_string(),
            "windows_gui_input".to_string(),
        ];
        #[cfg(not(windows))]
        let default_enabled = vec!["terminal".to_string()];

        Self {
            plugin_dir: None,
            enabled: default_enabled,
            terminal_root: None,
            allow_dir: None,
            gui_desktop_scope: true,
            plugin_timeout_ms: 55_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ManagerConfig {
    pub active_profile: String,
    pub profiles: Vec<ServerProfile>,
    pub plugins: PluginConfig,
    pub detach_by_default: bool,
}

impl Default for ManagerConfig {
    fn default() -> Self {
        let p = ServerProfile::default();
        Self {
            active_profile: p.name.clone(),
            profiles: vec![p],
            plugins: PluginConfig::default(),
            detach_by_default: true,
        }
    }
}

impl ManagerConfig {
    pub fn ensure_valid_profiles(&mut self) {
        if self.profiles.is_empty() {
            let p = ServerProfile::default();
            self.active_profile = p.name.clone();
            self.profiles.push(p);
        }
        if !self.profiles.iter().any(|p| p.name == self.active_profile) {
            self.active_profile = self.profiles[0].name.clone();
        }
    }

    pub fn active(&self) -> &ServerProfile {
        self.profiles
            .iter()
            .find(|p| p.name == self.active_profile)
            .unwrap_or(&self.profiles[0])
    }

    pub fn active_mut(&mut self) -> &mut ServerProfile {
        self.ensure_valid_profiles();
        let idx = self
            .profiles
            .iter()
            .position(|p| p.name == self.active_profile)
            .unwrap_or(0);
        &mut self.profiles[idx]
    }

    pub fn select_profile(&mut self, name: &str) -> bool {
        if self.profiles.iter().any(|p| p.name == name) {
            self.active_profile = name.to_string();
            true
        } else {
            false
        }
    }

    pub fn add_or_replace_profile(&mut self, profile: ServerProfile) {
        let name = profile.name.clone();
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.name == name) {
            *existing = profile;
        } else {
            self.profiles.push(profile);
        }
        self.active_profile = name;
    }

    pub fn delete_profile(&mut self, name: &str) -> Result<(), String> {
        if self.profiles.len() <= 1 {
            return Err("Cannot delete the last remaining profile.".to_string());
        }
        let Some(pos) = self.profiles.iter().position(|p| p.name == name) else {
            return Err(format!("Profile '{name}' not found."));
        };
        self.profiles.remove(pos);
        self.ensure_valid_profiles();
        Ok(())
    }

    pub fn toggle_plugin(&mut self, name: &str) -> bool {
        if let Some(pos) = self.plugins.enabled.iter().position(|p| p == name) {
            self.plugins.enabled.remove(pos);
            false
        } else {
            self.plugins.enabled.push(name.to_string());
            true
        }
    }

    pub fn is_plugin_enabled(&self, name: &str) -> bool {
        self.plugins.enabled.iter().any(|p| p == name)
    }
}

#[derive(Debug, Clone)]
pub struct SmhPaths {
    pub home: PathBuf,
    pub config_file: PathBuf,
    pub key_dir: PathBuf,
    pub run_dir: PathBuf,
    pub state_file: PathBuf,
    pub gui_owner_file: PathBuf,
    pub gui_stop_file: PathBuf,
    pub logs_dir: PathBuf,
    pub client_log: PathBuf,
    pub tunnel_log: PathBuf,
}

impl SmhPaths {
    pub fn resolve() -> Self {
        let home = env::var_os("SMH_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(default_smh_home);
        Self::from_home(home)
    }

    pub fn from_home(home: PathBuf) -> Self {
        let run_dir = home.join("run");
        let logs_dir = home.join("logs");
        let key_dir = env::var_os("SMH_KEY_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("keys"));
        Self {
            config_file: home.join("manager.json"),
            key_dir,
            state_file: run_dir.join("state.json"),
            gui_owner_file: run_dir.join("gui-owner.json"),
            gui_stop_file: run_dir.join("gui-stop.flag"),
            client_log: logs_dir.join("client.log"),
            tunnel_log: logs_dir.join("tunnel.log"),
            run_dir,
            logs_dir,
            home,
        }
    }

    pub fn ensure_dirs(&self) -> io::Result<()> {
        fs::create_dir_all(&self.home)?;
        fs::create_dir_all(&self.key_dir)?;
        fs::create_dir_all(&self.run_dir)?;
        fs::create_dir_all(&self.logs_dir)?;
        Ok(())
    }
}

fn default_smh_home() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join(".smh");
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile).join(".smh");
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".smh");
        }
    }
    PathBuf::from(".smh")
}

fn default_device_id() -> String {
    let raw = env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .unwrap_or_else(|_| "smh-device".to_string());
    let cleaned: String = raw
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "smh-device".to_string()
    } else {
        cleaned
    }
}

pub fn load_config(paths: &SmhPaths) -> (ManagerConfig, Option<String>) {
    if !paths.config_file.exists() {
        return (ManagerConfig::default(), None);
    }
    match fs::read_to_string(&paths.config_file) {
        Ok(raw) => match serde_json::from_str::<ManagerConfig>(&raw) {
            Ok(mut cfg) => {
                cfg.ensure_valid_profiles();
                (cfg, None)
            }
            Err(e) => (
                ManagerConfig::default(),
                Some(format!("Config parse error ({e}); using defaults.")),
            ),
        },
        Err(e) => (
            ManagerConfig::default(),
            Some(format!("Could not read config ({e}); using defaults.")),
        ),
    }
}

pub fn save_config(paths: &SmhPaths, cfg: &ManagerConfig) -> io::Result<()> {
    paths.ensure_dirs()?;
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic(&paths.config_file, format!("{json}\n").as_bytes())
}

pub fn write_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = target.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    if target.exists() {
        let _ = fs::remove_file(target);
    }
    fs::rename(&tmp, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roundtrip_and_crud() {
        let dir = env::temp_dir().join(format!("smh-mgr-prof-{}", std::process::id()));
        let paths = SmhPaths::from_home(dir.clone());
        let mut cfg = ManagerConfig::default();
        cfg.add_or_replace_profile(ServerProfile {
            name: "staging".to_string(),
            hub_address: "127.0.0.1:17878".to_string(),
            device_id: "windows-laptop-stage".to_string(),
            hub_fingerprint: "abcd1234".to_string(),
            transport: "tls".to_string(),
            webpki: false,
            ssh_tunnel: SshTunnelConfig {
                enabled: true,
                host: "example.invalid".to_string(),
                port: 1376,
                user: "alice".to_string(),
                local_port: 17878,
                remote_port: 17878,
                identity_file: None,
                forward_admin_panel: true,
                admin_local_port: 8787,
                admin_remote_port: 8787,
            },
        });
        save_config(&paths, &cfg).expect("save");
        let (mut loaded, warn) = load_config(&paths);
        assert!(warn.is_none());
        assert_eq!(loaded.active().name, "staging");
        assert_eq!(loaded.active().effective_hub_address(), "127.0.0.1:17878");
        assert!(loaded.active().validate_for_start().is_ok());
        assert!(loaded.delete_profile("smh-cpanel").is_ok());
        assert!(loaded.delete_profile("staging").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}