use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

pub mod external;
pub mod files;
pub mod sysinfo;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub api_version: u32,
    pub min_hub_version: String,
    pub description: String,
    pub runtime: String,
    pub operations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginHealth {
    pub status: String,
    pub detail: String,
}

pub trait Plugin {
    fn name(&self) -> &'static str;
    fn operations(&self) -> &'static [&'static str];
    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String>;

    fn manifest(&self) -> PluginManifest {
        PluginManifest {
            id: self.name().to_string(),
            version: "0.1.0".to_string(),
            api_version: external::SUPPORTED_PLUGIN_API_VERSION,
            min_hub_version: "0.1.0".to_string(),
            description: format!("Built-in SMH plugin '{}'", self.name()),
            runtime: "builtin_rust".to_string(),
            operations: self.operations().iter().map(|s| (*s).to_string()).collect(),
        }
    }

    fn validate_config(&self, _config: &Value) -> Result<(), String> {
        Ok(())
    }

    fn init(&mut self, config: &Value) -> Result<(), String> {
        self.validate_config(config)
    }

    fn shutdown(&mut self) {}

    fn health(&self) -> PluginHealth {
        PluginHealth {
            status: "healthy".into(),
            detail: "ok".into(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginStatus {
    pub name: String,
    pub local_enabled: bool,
    pub hub_enabled: bool,
    pub enabled: bool,
    pub operations: Vec<String>,
    pub manifest: PluginManifest,
    pub health: PluginHealth,
}

struct RegisteredPlugin {
    plugin: Box<dyn Plugin>,
    local_enabled: bool,
    hub_enabled: bool,
    isolated_error: Option<String>,
}

impl RegisteredPlugin {
    fn effective_enabled(&self) -> bool {
        self.local_enabled && self.hub_enabled
    }

    fn status(&self) -> PluginStatus {
        let health = if let Some(ref err) = self.isolated_error {
            PluginHealth {
                status: "unhealthy".into(),
                detail: err.clone(),
            }
        } else {
            self.plugin.health()
        };
        PluginStatus {
            name: self.plugin.name().to_string(),
            local_enabled: self.local_enabled,
            hub_enabled: self.hub_enabled,
            enabled: self.effective_enabled(),
            operations: self
                .plugin
                .operations()
                .iter()
                .map(|op| (*op).to_string())
                .collect(),
            manifest: self.plugin.manifest(),
            health,
        }
    }
}

pub struct PluginRegistry {
    plugins: Vec<RegisteredPlugin>,
    load_errors: Vec<external::PluginLoadError>,
}

#[derive(Deserialize)]
struct RpcRequest {
    id: u64,
    op: String,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    args: Value,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Serialize)]
struct RpcResponse {
    id: u64,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
            load_errors: Vec::new(),
        }
    }

    pub fn register(&mut self, mut plugin: Box<dyn Plugin>, local_enabled: bool) {
        let init_err = plugin.init(&json!({})).err();
        self.plugins.push(RegisteredPlugin {
            plugin,
            local_enabled,
            hub_enabled: true,
            isolated_error: init_err,
        });
    }

    pub fn load_external_dir(&mut self, dir: &Path) -> Vec<external::PluginLoadError> {
        let (loaded, errs) = external::discover_plugins(dir);
        for plugin in loaded {
            if self
                .plugins
                .iter()
                .any(|p| p.plugin.name() == plugin.name())
            {
                self.load_errors.push(external::PluginLoadError {
                    path: dir.display().to_string(),
                    error: format!("duplicate plugin id: {}", plugin.name()),
                });
                continue;
            }
            self.register(plugin, true);
        }
        self.load_errors.extend(errs.clone());
        errs
    }

    pub fn load_errors(&self) -> &[external::PluginLoadError] {
        &self.load_errors
    }

    pub fn set_local_enabled(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        let Some(entry) = self.plugins.iter_mut().find(|p| p.plugin.name() == name) else {
            return Err(format!("unknown plugin: {name}"));
        };
        entry.local_enabled = enabled;
        Ok(())
    }

    pub fn set_hub_enabled(&mut self, name: &str, enabled: bool) -> Result<PluginStatus, String> {
        let Some(entry) = self.plugins.iter_mut().find(|p| p.plugin.name() == name) else {
            return Err(format!("unknown plugin: {name}"));
        };
        entry.hub_enabled = enabled;
        Ok(entry.status())
    }

    pub fn list(&self) -> Vec<PluginStatus> {
        self.plugins.iter().map(RegisteredPlugin::status).collect()
    }

    pub fn shutdown_all(&mut self) {
        for entry in &mut self.plugins {
            entry.plugin.shutdown();
        }
    }
}

impl Drop for PluginRegistry {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl PluginRegistry {
    pub fn handle_request(&mut self, raw: &[u8]) -> Vec<u8> {
        let req: RpcRequest = match serde_json::from_slice(raw) {
            Ok(r) => r,
            Err(_) => {
                return serde_json::to_vec(&RpcResponse {
                    id: 0,
                    ok: false,
                    result: None,
                    error: Some("invalid request payload".into()),
                })
                .unwrap();
            }
        };
        let mut args = match req.args {
            Value::Null => json!({}),
            other => other,
        };
        if let Some(path) = req.path {
            if let Some(obj) = args.as_object_mut() {
                obj.entry("path".to_string()).or_insert(Value::String(path));
            }
        }
        let outcome = match req.op.as_str() {
            "list_plugins" => serde_json::to_value(self.list())
                .map_err(|_| "failed to serialize plugins".to_string()),
            "plugin_load_errors" => serde_json::to_value(self.load_errors())
                .map_err(|_| "failed to serialize load errors".to_string()),
            "set_plugin" => {
                let plugin = args.get("plugin").and_then(Value::as_str).unwrap_or("");
                let enabled = args.get("enabled").and_then(Value::as_bool);
                match enabled {
                    Some(flag) => self.set_hub_enabled(plugin, flag).and_then(|status| {
                        serde_json::to_value(status)
                            .map_err(|_| "failed to serialize status".to_string())
                    }),
                    None => Err("missing required boolean: enabled".to_string()),
                }
            }
            op => self.dispatch(req.plugin.as_deref(), op, &args),
        };
        let resp = match outcome {
            Ok(result) => RpcResponse {
                id: req.id,
                ok: true,
                result: Some(result),
                error: None,
            },
            Err(error) => RpcResponse {
                id: req.id,
                ok: false,
                result: None,
                error: Some(error),
            },
        };
        serde_json::to_vec(&resp).unwrap()
    }

    fn dispatch(
        &mut self,
        plugin_filter: Option<&str>,
        op: &str,
        args: &Value,
    ) -> Result<Value, String> {
        if let Some(target) = plugin_filter {
            let Some(entry) = self.plugins.iter_mut().find(|e| e.plugin.name() == target) else {
                return Err(format!("unknown plugin: {target}"));
            };
            if !entry.plugin.operations().contains(&op) {
                return Err(format!(
                    "plugin '{target}' does not support operation '{op}'"
                ));
            }
            if !entry.local_enabled {
                return Err(format!(
                    "plugin '{}' is disabled locally on this device",
                    entry.plugin.name()
                ));
            }
            if !entry.hub_enabled {
                return Err(format!(
                    "plugin '{}' is disabled by hub policy",
                    entry.plugin.name()
                ));
            }
            let res = catch_unwind(AssertUnwindSafe(|| entry.plugin.invoke(op, args)));
            return match res {
                Ok(inner) => inner,
                Err(_) => {
                    let msg = format!("plugin '{}' panicked during '{}'", entry.plugin.name(), op);
                    entry.isolated_error = Some(msg.clone());
                    Err(msg)
                }
            };
        }
        for entry in &mut self.plugins {
            if entry.plugin.operations().contains(&op) {
                if !entry.local_enabled {
                    return Err(format!(
                        "plugin '{}' is disabled locally on this device",
                        entry.plugin.name()
                    ));
                }
                if !entry.hub_enabled {
                    return Err(format!(
                        "plugin '{}' is disabled by hub policy",
                        entry.plugin.name()
                    ));
                }
                // Error isolation: a panicking plugin cannot crash the client daemon.
                let res = catch_unwind(AssertUnwindSafe(|| entry.plugin.invoke(op, args)));
                return match res {
                    Ok(inner) => inner,
                    Err(_) => {
                        let msg =
                            format!("plugin '{}' panicked during '{}'", entry.plugin.name(), op);
                        entry.isolated_error = Some(msg.clone());
                        Err(msg)
                    }
                };
            }
        }
        Err("unsupported operation".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct PanickingPlugin;
    impl Plugin for PanickingPlugin {
        fn name(&self) -> &'static str {
            "panic_test"
        }
        fn operations(&self) -> &'static [&'static str] {
            &["explode"]
        }
        fn invoke(&self, _op: &str, _args: &Value) -> Result<Value, String> {
            panic!("simulated plugin crash");
        }
    }

    #[test]
    fn disabling_one_plugin_keeps_others_working() {
        let mut reg = PluginRegistry::new();
        reg.register(Box::new(files::FilesPlugin::new(None)), true);
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);

        let info_req = serde_json::to_vec(&json!({"id": 1, "op": "device_info"})).unwrap();
        let info_resp: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp["ok"], true);
        assert!(info_resp["result"]["os"].as_str().is_some());

        let disable_req = serde_json::to_vec(&json!({
            "id": 2,
            "op": "set_plugin",
            "args": {"plugin": "files", "enabled": false}
        }))
        .unwrap();
        let disable_resp: Value =
            serde_json::from_slice(&reg.handle_request(&disable_req)).unwrap();
        assert_eq!(disable_resp["ok"], true);
        assert_eq!(disable_resp["result"]["local_enabled"], true);
        assert_eq!(disable_resp["result"]["hub_enabled"], false);
        assert_eq!(disable_resp["result"]["enabled"], false);

        let list_req = serde_json::to_vec(&json!({"id": 3, "op": "list_files"})).unwrap();
        let list_resp: Value = serde_json::from_slice(&reg.handle_request(&list_req)).unwrap();
        assert_eq!(list_resp["ok"], false);
        assert!(list_resp["error"]
            .as_str()
            .unwrap()
            .contains("disabled by hub policy"));

        let info_resp2: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp2["ok"], true);
    }

    #[test]
    fn local_disable_cannot_be_overridden_by_hub_enable() {
        let mut reg = PluginRegistry::new();
        reg.register(Box::new(files::FilesPlugin::new(None)), false);
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);

        let enable_req = serde_json::to_vec(&json!({
            "id": 10,
            "op": "set_plugin",
            "args": {"plugin": "files", "enabled": true}
        }))
        .unwrap();
        let enable_resp: Value = serde_json::from_slice(&reg.handle_request(&enable_req)).unwrap();
        assert_eq!(enable_resp["ok"], true);
        assert_eq!(enable_resp["result"]["local_enabled"], false);
        assert_eq!(enable_resp["result"]["hub_enabled"], true);
        assert_eq!(enable_resp["result"]["enabled"], false);

        let list_req = serde_json::to_vec(&json!({"id": 11, "op": "list_files"})).unwrap();
        let list_resp: Value = serde_json::from_slice(&reg.handle_request(&list_req)).unwrap();
        assert_eq!(list_resp["ok"], false);
        assert!(list_resp["error"]
            .as_str()
            .unwrap()
            .contains("disabled locally on this device"));

        let info_req = serde_json::to_vec(&json!({"id": 12, "op": "device_info"})).unwrap();
        let info_resp: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp["ok"], true);
    }

    #[test]
    fn isolates_panicking_plugin_and_invalid_external_manifest() {
        let mut reg = PluginRegistry::new();
        reg.register(Box::new(PanickingPlugin), true);
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);

        let boom = serde_json::to_vec(&json!({"id": 20, "op": "explode"})).unwrap();
        let resp: Value = serde_json::from_slice(&reg.handle_request(&boom)).unwrap();
        assert_eq!(resp["ok"], false);
        assert!(resp["error"].as_str().unwrap().contains("panicked"));

        // Healthy plugin still works after sibling panicked
        let info_req = serde_json::to_vec(&json!({"id": 21, "op": "device_info"})).unwrap();
        let info_resp: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp["ok"], true);

        // External plugin discovery isolates incompatible api_version
        let tmp = std::env::temp_dir().join("smh_bad_plugin_test");
        let bad = tmp.join("bad-ver");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&bad).unwrap();
        fs::write(
            bad.join("plugin.json"),
            r#"{"id":"bad","version":"1.0.0","api_version":99,"operations":["x"],"command":["echo"]}"#,
        )
        .unwrap();
        let errs = reg.load_external_dir(&tmp);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].error.contains("incompatible api_version"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn loads_and_invokes_demo_echo_external_plugin() {
        let plugins_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../plugins");
        if !plugins_dir.join("demo-echo/plugin.json").exists() {
            return;
        }
        let mut reg = PluginRegistry::new();
        let errs = reg.load_external_dir(&plugins_dir);
        assert!(errs.is_empty(), "unexpected load errors: {errs:?}");

        let req = serde_json::to_vec(&json!({
            "id": 30,
            "plugin": "demo_echo",
            "op": "word_count",
            "args": {"text": "seamless modular hub works"}
        }))
        .unwrap();
        let resp: Value = serde_json::from_slice(&reg.handle_request(&req)).unwrap();
        assert_eq!(resp["ok"], true, "resp={resp}");
        assert_eq!(resp["result"]["words"], 4);

        // Cross-plugin scoping: requesting demo-echo op under sysinfo must be rejected.
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);
        let mismatch = serde_json::to_vec(&json!({
            "id": 31,
            "plugin": "sysinfo",
            "op": "word_count",
            "args": {"text": "blocked"}
        }))
        .unwrap();
        let mismatch_resp: Value = serde_json::from_slice(&reg.handle_request(&mismatch)).unwrap();
        assert_eq!(mismatch_resp["ok"], false);
        assert!(mismatch_resp["error"]
            .as_str()
            .unwrap()
            .contains("does not support operation"));
        reg.shutdown_all();
    }
}
