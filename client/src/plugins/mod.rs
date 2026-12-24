use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub mod files;
pub mod sysinfo;

pub trait Plugin {
    fn name(&self) -> &'static str;
    fn operations(&self) -> &'static [&'static str];
    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String>;
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PluginStatus {
    pub name: String,
    pub local_enabled: bool,
    pub hub_enabled: bool,
    pub enabled: bool,
    pub operations: Vec<String>,
}

struct RegisteredPlugin {
    plugin: Box<dyn Plugin>,
    local_enabled: bool,
    hub_enabled: bool,
}

impl RegisteredPlugin {
    fn effective_enabled(&self) -> bool {
        self.local_enabled && self.hub_enabled
    }

    fn status(&self) -> PluginStatus {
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
        }
    }
}

pub struct PluginRegistry {
    plugins: Vec<RegisteredPlugin>,
}

#[derive(Deserialize)]
struct RpcRequest {
    id: u64,
    op: String,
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
        }
    }

    pub fn register(&mut self, plugin: Box<dyn Plugin>, local_enabled: bool) {
        self.plugins.push(RegisteredPlugin {
            plugin,
            local_enabled,
            hub_enabled: true,
        });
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
            op => self.dispatch(op, &args),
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

    fn dispatch(&self, op: &str, args: &Value) -> Result<Value, String> {
        for entry in &self.plugins {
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
                return entry.plugin.invoke(op, args);
            }
        }
        Err("unsupported operation".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Hub attempts to enable files; local restriction must win.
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

        // Unaffected plugin still works.
        let info_req = serde_json::to_vec(&json!({"id": 12, "op": "device_info"})).unwrap();
        let info_resp: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp["ok"], true);
    }
}
