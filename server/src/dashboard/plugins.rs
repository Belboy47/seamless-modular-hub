use super::DB;
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::io;
use std::sync::{LazyLock, Mutex};

pub const KNOWN_PLUGINS: &[&str] = &["files", "sysinfo"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncStatus {
    Pending,
    Synced,
    LocalOverride,
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct PluginRuntimeState {
    pub local_enabled: Option<bool>,
    pub actual_enabled: Option<bool>,
    pub sync_status: SyncStatus,
}

impl Default for PluginRuntimeState {
    fn default() -> Self {
        Self {
            local_enabled: None,
            actual_enabled: None,
            sync_status: SyncStatus::Pending,
        }
    }
}

#[derive(Deserialize)]
struct DevicePluginReply {
    ok: bool,
    result: Option<DevicePluginStatus>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct DevicePluginStatus {
    local_enabled: bool,
    hub_enabled: bool,
    enabled: bool,
}

#[derive(Deserialize)]
struct DeviceListPluginsReply {
    ok: bool,
    result: Option<Vec<DiscoveredPluginEntry>>,
}

#[derive(Deserialize)]
struct DiscoveredPluginEntry {
    name: String,
}

static RUNTIME: LazyLock<Mutex<HashMap<(String, String), PluginRuntimeState>>> =
    LazyLock::new(Default::default);
static DISCOVERED: LazyLock<Mutex<HashMap<String, Vec<String>>>> = LazyLock::new(Default::default);

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_plugins(device TEXT NOT NULL, plugin TEXT NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY(device, plugin))",
    )
    .map_err(io::Error::other)
}

pub fn is_valid_plugin(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 48
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Sensitive capabilities (such as GUI capture or future GUI input) are never
/// implicitly granted by legacy wildcard ACLs or default-enabled hub policy.
pub fn requires_explicit_opt_in(name: &str) -> bool {
    name == "windows_gui_read" || name.starts_with("windows_gui_") || name.starts_with("gui_")
}

fn device_plugins_for(device: &str) -> Vec<String> {
    let mut list: Vec<String> = KNOWN_PLUGINS.iter().map(|s| (*s).to_string()).collect();
    if let Some(extra) = DISCOVERED.lock().unwrap().get(device) {
        for p in extra {
            if is_valid_plugin(p) && !list.iter().any(|x| x == p) {
                list.push(p.clone());
            }
        }
    }
    list
}

/// Returns the hub's persisted desired state for `(device, plugin)`.
pub fn desired_enabled(device: &str, plugin: &str) -> io::Result<bool> {
    let db = DB.get().unwrap().lock().unwrap();
    desired_enabled_in(&db, device, plugin)
}

fn desired_enabled_or_default(res: io::Result<bool>, plugin: &str) -> bool {
    res.unwrap_or_else(|_| !requires_explicit_opt_in(plugin))
}

fn desired_enabled_in(db: &Connection, device: &str, plugin: &str) -> io::Result<bool> {
    let mut stmt = db
        .prepare("SELECT enabled FROM device_plugins WHERE device=?1 AND plugin=?2")
        .map_err(io::Error::other)?;
    let mut rows = stmt
        .query(params![device, plugin])
        .map_err(io::Error::other)?;
    if let Some(row) = rows.next().map_err(io::Error::other)? {
        let val: i64 = row.get(0).map_err(io::Error::other)?;
        Ok(val != 0)
    } else {
        Ok(!requires_explicit_opt_in(plugin))
    }
}

fn set_desired_in(db: &Connection, device: &str, plugin: &str, enabled: bool) -> io::Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO device_plugins(device, plugin, enabled) VALUES (?1, ?2, ?3)",
        params![device, plugin, i64::from(enabled)],
    )
    .map_err(io::Error::other)?;
    Ok(())
}

pub fn runtime_state(device: &str, plugin: &str) -> PluginRuntimeState {
    RUNTIME
        .lock()
        .unwrap()
        .get(&(device.to_string(), plugin.to_string()))
        .cloned()
        .unwrap_or_default()
}

pub fn device_status_json(device: &str) -> serde_json::Value {
    let plugins = device_plugins_for(device);
    let items: Vec<serde_json::Value> = plugins
        .iter()
        .map(|plugin| {
            let rt = runtime_state(device, plugin);
            let sync = match rt.sync_status {
                SyncStatus::Pending => "pending".to_string(),
                SyncStatus::Synced => "synced".to_string(),
                SyncStatus::LocalOverride => "local_override".to_string(),
                SyncStatus::Failed(ref msg) => format!("failed: {msg}"),
            };
            json!({
                "plugin": plugin,
                "local_enabled": rt.local_enabled,
                "actual_enabled": rt.actual_enabled,
                "sync_status": sync,
            })
        })
        .collect();
    serde_json::Value::Array(items)
}

pub fn mark_offline(device: &str) {
    let plugins = device_plugins_for(device);
    let mut map = RUNTIME.lock().unwrap();
    for plugin in plugins {
        map.insert((device.to_string(), plugin), PluginRuntimeState::default());
    }
}

pub fn clear_device(device: &str) {
    RUNTIME.lock().unwrap().retain(|(d, _), _| d != device);
    DISCOVERED.lock().unwrap().remove(device);
}

fn update_runtime(device: &str, plugin: &str, state: PluginRuntimeState) {
    RUNTIME
        .lock()
        .unwrap()
        .insert((device.to_string(), plugin.to_string()), state);
}

fn evaluate_sync(desired: bool, status: &DevicePluginStatus) -> PluginRuntimeState {
    let sync_status = if status.hub_enabled != desired {
        SyncStatus::Failed("device reported mismatched hub state".to_string())
    } else if desired && !status.local_enabled {
        SyncStatus::LocalOverride
    } else {
        SyncStatus::Synced
    };
    PluginRuntimeState {
        local_enabled: Some(status.local_enabled),
        actual_enabled: Some(status.enabled),
        sync_status,
    }
}

/// Pushes one plugin's desired state to an online device and records explicit sync outcome.
pub fn sync_one(device: &str, plugin: &str, desired: bool) {
    if !super::pair::active(device) {
        update_runtime(device, plugin, PluginRuntimeState::default());
        return;
    }
    match super::pair::call_device_op(
        device,
        "set_plugin",
        json!({ "plugin": plugin, "enabled": desired }),
    ) {
        Ok(raw) => match serde_json::from_slice::<DevicePluginReply>(&raw) {
            Ok(reply) if reply.ok => {
                if let Some(status) = reply.result {
                    update_runtime(device, plugin, evaluate_sync(desired, &status));
                } else {
                    update_runtime(
                        device,
                        plugin,
                        PluginRuntimeState {
                            sync_status: SyncStatus::Failed("empty sync response".to_string()),
                            ..Default::default()
                        },
                    );
                }
            }
            Ok(reply) => {
                update_runtime(
                    device,
                    plugin,
                    PluginRuntimeState {
                        sync_status: SyncStatus::Failed(
                            reply.error.unwrap_or_else(|| "device rejected sync".into()),
                        ),
                        ..Default::default()
                    },
                );
            }
            Err(_) => {
                update_runtime(
                    device,
                    plugin,
                    PluginRuntimeState {
                        sync_status: SyncStatus::Failed("invalid sync response".to_string()),
                        ..Default::default()
                    },
                );
            }
        },
        Err(err) => {
            update_runtime(
                device,
                plugin,
                PluginRuntimeState {
                    sync_status: SyncStatus::Failed(err),
                    ..Default::default()
                },
            );
        }
    }
}

/// Discovers and synchronizes all built-in and external plugin desired states to a newly connected device.
pub fn spawn_sync(device: String) {
    let _ = std::thread::Builder::new()
        .name(format!("plugin-sync-{device}"))
        .spawn(move || {
            if let Ok(raw) = super::pair::call_device_op(&device, "list_plugins", json!({})) {
                if let Ok(reply) = serde_json::from_slice::<DeviceListPluginsReply>(&raw) {
                    if reply.ok {
                        if let Some(entries) = reply.result {
                            let names: Vec<String> = entries
                                .into_iter()
                                .map(|e| e.name)
                                .filter(|n| is_valid_plugin(n))
                                .collect();
                            DISCOVERED.lock().unwrap().insert(device.clone(), names);
                        }
                    }
                }
            }
            for plugin in device_plugins_for(&device) {
                if !super::pair::active(&device) {
                    mark_offline(&device);
                    break;
                }
                let desired = desired_enabled_or_default(desired_enabled(&device, &plugin), &plugin);
                sync_one(&device, &plugin, desired);
            }
        });
}

pub fn set_enabled(device: &str, plugin: &str, enabled: bool) -> io::Result<bool> {
    if !crate::valid_id(device) || !is_valid_plugin(plugin) {
        return Ok(false);
    }
    {
        let db = DB.get().unwrap().lock().unwrap();
        let paired: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM paired WHERE name=?1)",
                [device],
                |r| r.get(0),
            )
            .map_err(io::Error::other)?;
        if !paired {
            return Ok(false);
        }
        set_desired_in(&db, device, plugin, enabled)?;
    }
    sync_one(device, plugin, enabled);
    let rt = runtime_state(device, plugin);
    let outcome = match rt.sync_status {
        SyncStatus::Synced => "ok",
        SyncStatus::LocalOverride => "local_override",
        SyncStatus::Failed(_) => "sync_failed",
        SyncStatus::Pending => "pending",
    };
    super::audit::record(
        "admin",
        "plugin_toggle",
        device,
        outcome,
        &format!("{plugin}={}", if enabled { "on" } else { "off" }),
    );
    Ok(true)
}

fn sync_badge(desired: bool, rt: &PluginRuntimeState) -> &'static str {
    match &rt.sync_status {
        SyncStatus::Pending => "pending",
        SyncStatus::Synced => {
            if desired {
                "synced:on"
            } else {
                "synced:off"
            }
        }
        SyncStatus::LocalOverride => "local-disabled",
        SyncStatus::Failed(_) => "sync-failed",
    }
}

pub fn controls(device: &str) -> String {
    let paired = DB
        .get()
        .and_then(|db| {
            db.lock()
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM paired WHERE name=?1)",
                    [device],
                    |r| r.get::<_, bool>(0),
                )
                .ok()
        })
        .unwrap_or(false);
    if !paired {
        return String::new();
    }
    let mut out = String::new();
    for plugin in device_plugins_for(device) {
        let desired = desired_enabled_or_default(desired_enabled(device, &plugin), &plugin);
        let rt = runtime_state(device, &plugin);
        let badge = sync_badge(desired, &rt);
        let actual = match rt.actual_enabled {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        };
        let local = match rt.local_enabled {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        };
        let next = if desired { "0" } else { "1" };
        let label = if desired {
            format!("Disable {plugin}")
        } else {
            format!("Enable {plugin}")
        };
        out.push_str(&format!(
            "<span class='plug' data-plugin='{plugin}' data-sync='{badge}' data-actual='{actual}' data-local='{local}'>{plugin}:{badge}</span> <form method=\"post\" action=\"/plugins/toggle\" style=\"display:inline;margin-right:6px\"><input type=\"hidden\" name=\"device\" value=\"{device}\"><input type=\"hidden\" name=\"plugin\" value=\"{plugin}\"><input type=\"hidden\" name=\"enabled\" value=\"{next}\"><button>{label}</button></form>"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_plugin_desired_state() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        assert!(desired_enabled_in(&db, "office", "files").unwrap());
        set_desired_in(&db, "office", "files", false).unwrap();
        assert!(!desired_enabled_in(&db, "office", "files").unwrap());
        assert!(desired_enabled_in(&db, "office", "sysinfo").unwrap());
        set_desired_in(&db, "office", "files", true).unwrap();
        assert!(desired_enabled_in(&db, "office", "files").unwrap());
    }

    #[test]
    fn distinguishes_synced_and_local_override() {
        let local_blocked = evaluate_sync(
            true,
            &DevicePluginStatus {
                local_enabled: false,
                hub_enabled: true,
                enabled: false,
            },
        );
        assert_eq!(local_blocked.sync_status, SyncStatus::LocalOverride);
        assert_eq!(local_blocked.local_enabled, Some(false));
        assert_eq!(local_blocked.actual_enabled, Some(false));

        let synced_on = evaluate_sync(
            true,
            &DevicePluginStatus {
                local_enabled: true,
                hub_enabled: true,
                enabled: true,
            },
        );
        assert_eq!(synced_on.sync_status, SyncStatus::Synced);
        assert_eq!(synced_on.actual_enabled, Some(true));
    }

    #[test]
    fn validates_builtin_and_external_plugin_ids() {
        assert!(is_valid_plugin("files"));
        assert!(is_valid_plugin("sysinfo"));
        assert!(is_valid_plugin("demo-echo"));
        assert!(is_valid_plugin("custom_plugin_v2"));
        assert!(!is_valid_plugin(""));
        assert!(!is_valid_plugin("bad plugin"));
        assert!(!is_valid_plugin("../escape"));
        assert!(!is_valid_plugin(&"a".repeat(49)));
    }

    #[test]
    fn db_error_fails_closed_for_explicit_opt_in_plugins() {
        let err = || Err(io::Error::other("simulated db failure"));
        assert!(!desired_enabled_or_default(err(), "windows_gui_read"));
        assert!(!desired_enabled_or_default(err(), "windows_gui_input"));
        assert!(!desired_enabled_or_default(err(), "gui_custom"));
        assert!(desired_enabled_or_default(err(), "files"));
        assert!(desired_enabled_or_default(err(), "sysinfo"));
        assert!(desired_enabled_or_default(Ok(true), "windows_gui_read"));
        assert!(!desired_enabled_or_default(Ok(false), "files"));
    }
}
