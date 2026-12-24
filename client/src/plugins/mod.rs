use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub mod files;
pub mod sysinfo;

pub trait Plugin {
    fn name(&self) -> &'static str;
    fn operations(&self) -> &'static [&'static str];
    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String>;
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PluginStatus {
    pub name: String,
    pub enabled: bool,
    pub operations: Vec<String>,
}

struct RegisteredPlugin {
    plugin: Box<dyn Plugin>,
    enabled: bool,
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

    pub fn register(&mut self, plugin: Box<dyn Plugin>, enabled: bool) {
        self.plugins.push(RegisteredPlugin { plugin, enabled });
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        let Some(entry) = self.plugins.iter_mut().find(|p| p.plugin.name() == name) else {
            return Err(format!("unknown plugin: {name}"));
        };
        entry.enabled = enabled;
        Ok(())
    }

    pub fn list(&self) -> Vec<PluginStatus> {
        self.plugins
            .iter()
            .map(|p| PluginStatus {
                name: p.plugin.name().to_string(),
                enabled: p.enabled,
                operations: p
                    .plugin
                    .operations()
                    .iter()
                    .map(|op| (*op).to_string())
                    .collect(),
            })
            .collect()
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
                    Some(flag) => self
                        .set_enabled(plugin, flag)
                        .map(|()| json!({ "plugin": plugin, "enabled": flag })),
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
                if !entry.enabled {
                    return Err(format!(
                        "plugin '{}' is disabled on this device",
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

        let list_req = serde_json::to_vec(&json!({"id": 3, "op": "list_files"})).unwrap();
        let list_resp: Value = serde_json::from_slice(&reg.handle_request(&list_req)).unwrap();
        assert_eq!(list_resp["ok"], false);
        assert!(list_resp["error"]
            .as_str()
            .unwrap()
            .contains("plugin 'files' is disabled"));

        // Second capability still works while files is disabled.
        let info_resp2: Value = serde_json::from_slice(&reg.handle_request(&info_req)).unwrap();
        assert_eq!(info_resp2["ok"], true);
    }
}
