use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
};

pub mod artifacts;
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

    fn default_enabled(&self) -> bool {
        true
    }

    fn supports_artifact_staging(&self) -> bool {
        false
    }

    fn invoke_with_staging(
        &self,
        op: &str,
        args: &Value,
        _staging_dir: Option<&Path>,
    ) -> Result<Value, String> {
        self.invoke(op, args)
    }

    fn invoke_with_context(
        &self,
        op: &str,
        args: &Value,
        staging_dir: Option<&Path>,
        _request_id: Option<&str>,
    ) -> Result<(Value, Option<u64>), String> {
        self.invoke_with_staging(op, args, staging_dir)
            .map(|v| (v, None))
    }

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
    artifacts: artifacts::ArtifactStore,
}

#[derive(Deserialize)]
struct RpcRequest {
    id: u64,
    op: String,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    requester: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    timing: Option<Value>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
            load_errors: Vec::new(),
            artifacts: artifacts::ArtifactStore::new(),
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
            let local_enabled = plugin.default_enabled();
            self.register(plugin, local_enabled);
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

    pub fn prune_expired_artifacts(&mut self) {
        self.artifacts.prune_expired();
    }

    pub fn clear_artifacts(&mut self) {
        self.artifacts.clear();
    }

    pub fn shutdown_all(&mut self) {
        self.artifacts.clear();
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
                    timing: None,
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
            "read_artifact" => {
                self.handle_read_artifact(req.plugin.as_deref(), req.requester.as_deref(), &args)
            }
            op => {
                let (res, timing) = self.dispatch_timed(
                    req.plugin.as_deref(),
                    req.requester.as_deref(),
                    req.request_id.as_deref(),
                    op,
                    &args,
                );
                let resp = match res {
                    Ok(result) => RpcResponse {
                        id: req.id,
                        ok: true,
                        result: Some(result),
                        error: None,
                        timing,
                    },
                    Err(error) => RpcResponse {
                        id: req.id,
                        ok: false,
                        result: None,
                        error: Some(error),
                        timing,
                    },
                };
                return serde_json::to_vec(&resp).unwrap();
            }
        };
        let resp = match outcome {
            Ok(result) => RpcResponse {
                id: req.id,
                ok: true,
                result: Some(result),
                error: None,
                timing: None,
            },
            Err(error) => RpcResponse {
                id: req.id,
                ok: false,
                result: None,
                error: Some(error),
                timing: None,
            },
        };
        serde_json::to_vec(&resp).unwrap()
    }

    fn handle_read_artifact(
        &mut self,
        plugin_filter: Option<&str>,
        requester: Option<&str>,
        args: &Value,
    ) -> Result<Value, String> {
        let Some(target) = plugin_filter else {
            return Err("read_artifact requires target plugin".to_string());
        };
        let Some(owner) = requester.filter(|s| !s.trim().is_empty()) else {
            return Err("read_artifact requires an authenticated requester".to_string());
        };
        let Some(entry) = self.plugins.iter().find(|e| e.plugin.name() == target) else {
            return Err(format!("unknown plugin: {target}"));
        };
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
        let Some(artifact_id) = args.get("artifact_id").and_then(Value::as_str) else {
            return Err("missing required string: artifact_id".to_string());
        };
        let offset = match args.get("offset") {
            None | Some(Value::Null) => 0usize,
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| "offset must be a non-negative integer".to_string())?,
        };
        let max_bytes = match args.get("max_bytes") {
            None | Some(Value::Null) => artifacts::DEFAULT_ARTIFACT_CHUNK_BYTES,
            Some(v) => v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| "max_bytes must be a positive integer".to_string())?,
        };
        let chunk = self
            .artifacts
            .read_chunk(artifact_id, target, owner, offset, max_bytes)?;
        serde_json::to_value(chunk).map_err(|_| "failed to serialize artifact chunk".to_string())
    }

    fn finalize_staged_artifact(
        &mut self,
        plugin_name: &str,
        requester: Option<&str>,
        staging_dir: Option<&Path>,
        mut result: Value,
    ) -> Result<Value, String> {
        let Some(obj) = result.as_object_mut() else {
            return Ok(result);
        };
        let Some(stage_val) = obj.remove("smh_artifact_stage") else {
            return Ok(result);
        };
        let Some(stage_dir) = staging_dir else {
            return Err("artifact staging is not enabled for this plugin".to_string());
        };
        let Some(owner) = requester.filter(|s| !s.trim().is_empty()) else {
            return Err("artifact staging requires an authenticated requester".to_string());
        };
        let Some(file) = stage_val.get("file").and_then(Value::as_str) else {
            return Err("smh_artifact_stage requires string field 'file'".to_string());
        };
        let mime_type = stage_val
            .get("mime_type")
            .and_then(Value::as_str)
            .unwrap_or("application/octet-stream");
        let bytes = artifacts::read_staged_file(stage_dir, file)?;
        let desc = self.artifacts.put(plugin_name, owner, mime_type, bytes)?;
        let desc_val = serde_json::to_value(desc)
            .map_err(|_| "failed to serialize artifact descriptor".to_string())?;
        obj.insert("artifact".to_string(), desc_val);
        Ok(result)
    }

    fn dispatch_timed(
        &mut self,
        plugin_filter: Option<&str>,
        requester: Option<&str>,
        request_id: Option<&str>,
        op: &str,
        args: &Value,
    ) -> (Result<Value, String>, Option<Value>) {
        let t_total = std::time::Instant::now();
        let mut spawn_ms_opt: Option<u64> = None;
        let mut plugin_exec_ms: u64 = 0;
        let mut artifact_stage_ms: u64 = 0;
        let result = self.dispatch_inner(
            plugin_filter,
            requester,
            request_id,
            op,
            args,
            &mut spawn_ms_opt,
            &mut plugin_exec_ms,
            &mut artifact_stage_ms,
        );
        let artifact_bytes = result
            .as_ref()
            .ok()
            .and_then(|v| v.get("artifact"))
            .and_then(|a| a.get("bytes"))
            .and_then(Value::as_u64);
        let artifact_chunks = artifact_bytes.map(|b| b.div_ceil(32_768).max(1));
        let timing = json!({
            "request_id": request_id,
            "client_total_ms": t_total.elapsed().as_millis() as u64,
            "process_spawn_ms": spawn_ms_opt,
            "plugin_exec_ms": plugin_exec_ms,
            "artifact_stage_ms": artifact_stage_ms,
            "artifact_bytes": artifact_bytes,
            "artifact_chunks": artifact_chunks
        });
        (result, Some(timing))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_inner(
        &mut self,
        plugin_filter: Option<&str>,
        requester: Option<&str>,
        request_id: Option<&str>,
        op: &str,
        args: &Value,
        spawn_ms_out: &mut Option<u64>,
        plugin_exec_ms_out: &mut u64,
        artifact_stage_ms_out: &mut u64,
    ) -> Result<Value, String> {
        let idx = if let Some(target) = plugin_filter {
            let Some(pos) = self.plugins.iter().position(|e| e.plugin.name() == target) else {
                return Err(format!("unknown plugin: {target}"));
            };
            if !self.plugins[pos].plugin.operations().contains(&op) {
                return Err(format!(
                    "plugin '{target}' does not support operation '{op}'"
                ));
            }
            pos
        } else {
            let Some(pos) = self
                .plugins
                .iter()
                .position(|e| e.plugin.operations().contains(&op))
            else {
                return Err("unsupported operation".to_string());
            };
            pos
        };
        let plugin_name = self.plugins[idx].plugin.name();
        if !self.plugins[idx].local_enabled {
            return Err(format!(
                "plugin '{plugin_name}' is disabled locally on this device"
            ));
        }
        if !self.plugins[idx].hub_enabled {
            return Err(format!("plugin '{plugin_name}' is disabled by hub policy"));
        }
        let staging_guard = if self.plugins[idx].plugin.supports_artifact_staging() {
            Some(
                artifacts::StagingDirGuard::create()
                    .map_err(|e| format!("failed to create artifact staging dir: {e}"))?,
            )
        } else {
            None
        };
        let staging_path = staging_guard.as_ref().map(|g| g.path());
        // Error isolation: a panicking plugin cannot crash the client daemon.
        let t_exec = std::time::Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| {
            self.plugins[idx]
                .plugin
                .invoke_with_context(op, args, staging_path, request_id)
        }));
        let (inner, spawn_ms) = match res {
            Ok(Ok((inner, spawn_ms))) => (inner, spawn_ms),
            Ok(Err(e)) => {
                *plugin_exec_ms_out = t_exec.elapsed().as_millis() as u64;
                return Err(e);
            }
            Err(_) => {
                *plugin_exec_ms_out = t_exec.elapsed().as_millis() as u64;
                let msg = format!("plugin '{plugin_name}' panicked during '{op}'");
                self.plugins[idx].isolated_error = Some(msg.clone());
                return Err(msg);
            }
        };
        *spawn_ms_out = spawn_ms;
        *plugin_exec_ms_out = t_exec.elapsed().as_millis() as u64;
        let t_stage = std::time::Instant::now();
        let finalized = self.finalize_staged_artifact(plugin_name, requester, staging_path, inner);
        *artifact_stage_ms_out = t_stage.elapsed().as_millis() as u64;
        finalized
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

    struct StagingMockPlugin;
    impl Plugin for StagingMockPlugin {
        fn name(&self) -> &'static str {
            "mock_capture"
        }
        fn operations(&self) -> &'static [&'static str] {
            &["capture"]
        }
        fn invoke(&self, _op: &str, _args: &Value) -> Result<Value, String> {
            Err("requires staging".into())
        }
        fn supports_artifact_staging(&self) -> bool {
            true
        }
        fn invoke_with_staging(
            &self,
            _op: &str,
            args: &Value,
            staging_dir: Option<&Path>,
        ) -> Result<Value, String> {
            let dir = staging_dir.ok_or_else(|| "missing staging dir".to_string())?;
            let size = args.get("size").and_then(Value::as_u64).unwrap_or(16) as usize;
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            fs::write(dir.join("frame.png"), &payload).map_err(|e| e.to_string())?;
            Ok(json!({
                "width": 1920,
                "smh_artifact_stage": {
                    "file": "frame.png",
                    "mime_type": "image/png"
                }
            }))
        }
    }

    #[test]
    fn registry_stages_and_enforces_artifact_owner_plugin_and_policy() {
        let mut reg = PluginRegistry::new();
        reg.register(Box::new(StagingMockPlugin), true);
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);

        // Anonymous staging (missing requester) must be rejected.
        let anon_req = serde_json::to_vec(&json!({
            "id": 40,
            "plugin": "mock_capture",
            "op": "capture",
            "args": {"size": 64}
        }))
        .unwrap();
        let anon_resp: Value = serde_json::from_slice(&reg.handle_request(&anon_req)).unwrap();
        assert_eq!(anon_resp["ok"], false);

        // Authenticated staging succeeds and replaces smh_artifact_stage with artifact descriptor.
        let stage_req = serde_json::to_vec(&json!({
            "id": 41,
            "plugin": "mock_capture",
            "requester": "integration_a",
            "op": "capture",
            "args": {"size": 64}
        }))
        .unwrap();
        let stage_resp: Value = serde_json::from_slice(&reg.handle_request(&stage_req)).unwrap();
        assert_eq!(stage_resp["ok"], true, "resp={stage_resp}");
        assert!(stage_resp["result"].get("smh_artifact_stage").is_none());
        assert_eq!(stage_resp["result"]["width"], 1920);
        let art_id = stage_resp["result"]["artifact"]["artifact_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Owner + matching plugin can read chunk.
        let ok_read = serde_json::to_vec(&json!({
            "id": 42,
            "plugin": "mock_capture",
            "requester": "integration_a",
            "op": "read_artifact",
            "args": {"artifact_id": art_id, "offset": 0, "max_bytes": 64}
        }))
        .unwrap();
        let ok_resp: Value = serde_json::from_slice(&reg.handle_request(&ok_read)).unwrap();
        assert_eq!(ok_resp["ok"], true, "resp={ok_resp}");
        assert_eq!(ok_resp["result"]["chunk_bytes"], 64);
        assert_eq!(ok_resp["result"]["eof"], true);

        // Different requester is denied even with the exact artifact_id.
        let other_owner = serde_json::to_vec(&json!({
            "id": 43,
            "plugin": "mock_capture",
            "requester": "integration_b",
            "op": "read_artifact",
            "args": {"artifact_id": art_id, "offset": 0, "max_bytes": 64}
        }))
        .unwrap();
        let other_resp: Value = serde_json::from_slice(&reg.handle_request(&other_owner)).unwrap();
        assert_eq!(other_resp["ok"], false);

        // Wrong plugin is denied even for the owning requester.
        let wrong_plugin = serde_json::to_vec(&json!({
            "id": 44,
            "plugin": "sysinfo",
            "requester": "integration_a",
            "op": "read_artifact",
            "args": {"artifact_id": art_id, "offset": 0, "max_bytes": 64}
        }))
        .unwrap();
        let wrong_resp: Value = serde_json::from_slice(&reg.handle_request(&wrong_plugin)).unwrap();
        assert_eq!(wrong_resp["ok"], false);

        // Disabling plugin by hub policy blocks subsequent artifact reads.
        reg.set_hub_enabled("mock_capture", false).unwrap();
        let disabled_resp: Value = serde_json::from_slice(&reg.handle_request(&ok_read)).unwrap();
        assert_eq!(disabled_resp["ok"], false);
        assert!(disabled_resp["error"]
            .as_str()
            .unwrap()
            .contains("disabled by hub policy"));
    }
    #[test]
    fn rpc_response_reports_client_phase_timing_and_request_correlation() {
        let mut reg = PluginRegistry::new();
        reg.register(Box::new(sysinfo::SysinfoPlugin::new()), true);
        let req = serde_json::to_vec(&json!({
            "id": 99,
            "op": "device_info",
            "request_id": "req_test_corr_1"
        }))
        .unwrap();
        let resp: Value = serde_json::from_slice(&reg.handle_request(&req)).unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["timing"]["request_id"], "req_test_corr_1");
        assert!(resp["timing"]["client_total_ms"].is_u64());
        assert!(resp["timing"]["plugin_exec_ms"].is_u64());
        assert!(resp["timing"]["artifact_stage_ms"].is_u64());
    }

}
