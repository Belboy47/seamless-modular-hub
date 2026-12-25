use super::{Plugin, PluginHealth, PluginManifest};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

pub const SUPPORTED_PLUGIN_API_VERSION: u32 = 1;
pub const DEFAULT_PLUGIN_TIMEOUT: Duration = Duration::from_secs(15);

fn plugin_timeout() -> Duration {
    env::var("SMH_PLUGIN_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(50, 300_000)))
        .unwrap_or(DEFAULT_PLUGIN_TIMEOUT)
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExternalPluginManifestFile {
    pub id: String,
    pub version: String,
    pub api_version: u32,
    #[serde(default = "default_min_hub")]
    pub min_hub_version: String,
    #[serde(default)]
    pub description: String,
    pub operations: Vec<String>,
    pub command: Vec<String>,
}

fn default_min_hub() -> String {
    "0.1.0".into()
}

pub fn valid_semver(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub fn valid_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub fn validate_manifest(m: &ExternalPluginManifestFile) -> Result<(), String> {
    if !valid_plugin_id(&m.id) {
        return Err(format!("invalid plugin id: {}", m.id));
    }
    if m.api_version != SUPPORTED_PLUGIN_API_VERSION {
        return Err(format!(
            "incompatible api_version {} (supported: {SUPPORTED_PLUGIN_API_VERSION})",
            m.api_version
        ));
    }
    if !valid_semver(&m.version) {
        return Err(format!("invalid semver version: {}", m.version));
    }
    if !valid_semver(&m.min_hub_version) {
        return Err(format!("invalid min_hub_version: {}", m.min_hub_version));
    }
    if m.operations.is_empty() {
        return Err("plugin manifest must declare at least one operation".into());
    }
    if m.command.is_empty() || m.command[0].trim().is_empty() {
        return Err("plugin manifest must declare a non-empty command".into());
    }
    Ok(())
}

/// Runtime abstraction enabling out-of-process JSON-RPC over stdio now and WASM runtimes later.
pub trait PluginRuntime: Send {
    fn runtime_kind(&self) -> &'static str;
    fn call(&self, op: &str, args: &Value) -> Result<Value, String>;
}

pub struct StdioJsonRpcRuntime {
    dir: PathBuf,
    command: Vec<String>,
}

impl StdioJsonRpcRuntime {
    pub fn new(dir: PathBuf, command: Vec<String>) -> Self {
        Self { dir, command }
    }
}

impl PluginRuntime for StdioJsonRpcRuntime {
    fn runtime_kind(&self) -> &'static str {
        "stdio_jsonrpc"
    }

    fn call(&self, op: &str, args: &Value) -> Result<Value, String> {
        let program = &self.command[0];
        let mut cmd = Command::new(program);
        for arg in &self.command[1..] {
            cmd.arg(arg);
        }
        let mut child = cmd
            .current_dir(&self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn plugin process ({program}): {e}"))?;

        let req = json!({ "op": op, "args": args }).to_string();
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(format!("{req}\n").as_bytes())
                .map_err(|e| format!("failed to write to plugin stdin: {e}"))?;
            stdin.flush().ok();
        }
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "plugin stdout unavailable".to_string())?;
        let timeout = plugin_timeout();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let mut reader = BufReader::new(stdout);
            let res = reader.read_line(&mut line).map(|_| line);
            let _ = tx.send(res);
        });
        let line = match rx.recv_timeout(timeout) {
            Ok(Ok(l)) => l,
            Ok(Err(e)) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to read plugin stdout: {e}"));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "plugin process ({program}) timed out after {} ms",
                    timeout.as_millis()
                ));
            }
        };
        let status = child
            .wait()
            .map_err(|e| format!("failed to wait on plugin process: {e}"))?;
        if line.trim().is_empty() {
            return Err(format!("plugin exited ({status}) with empty response"));
        }
        let resp: Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("plugin returned invalid JSON: {e}"))?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(resp.get("result").cloned().unwrap_or(Value::Null))
        } else {
            let err = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("plugin execution failed");
            Err(err.to_string())
        }
    }
}

pub struct ExternalPlugin {
    manifest: PluginManifest,
    name_static: &'static str,
    ops_static: &'static [&'static str],
    runtime: Box<dyn PluginRuntime>,
    healthy: bool,
    health_detail: String,
}

impl ExternalPlugin {
    pub fn load_from_dir(dir: &Path) -> Result<Self, String> {
        let manifest_path = dir.join("plugin.json");
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("cannot read {}: {e}", manifest_path.display()))?;
        let parsed: ExternalPluginManifestFile = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", manifest_path.display()))?;
        validate_manifest(&parsed)?;

        let runtime = Box::new(StdioJsonRpcRuntime::new(dir.to_path_buf(), parsed.command));
        // Probe init + health during load
        runtime.call("init", &json!({}))?;
        let health_res = runtime.call("health", &json!({}));
        let (healthy, health_detail) = match health_res {
            Ok(v) => (
                v.get("status").and_then(Value::as_str) != Some("unhealthy"),
                v.get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("ok")
                    .to_string(),
            ),
            Err(e) => (false, e),
        };

        let name_static: &'static str = Box::leak(parsed.id.clone().into_boxed_str());
        let ops_vec: Vec<&'static str> = parsed
            .operations
            .iter()
            .map(|o| &*Box::leak(o.clone().into_boxed_str()))
            .collect();
        let ops_static: &'static [&'static str] = Box::leak(ops_vec.into_boxed_slice());

        let manifest = PluginManifest {
            id: parsed.id,
            version: parsed.version,
            api_version: parsed.api_version,
            min_hub_version: parsed.min_hub_version,
            description: parsed.description,
            runtime: runtime.runtime_kind().into(),
            operations: parsed.operations,
        };
        Ok(Self {
            manifest,
            name_static,
            ops_static,
            runtime,
            healthy,
            health_detail,
        })
    }
}

impl Plugin for ExternalPlugin {
    fn name(&self) -> &'static str {
        self.name_static
    }

    fn operations(&self) -> &'static [&'static str] {
        self.ops_static
    }

    fn manifest(&self) -> PluginManifest {
        self.manifest.clone()
    }

    fn health(&self) -> PluginHealth {
        PluginHealth {
            status: if self.healthy { "healthy" } else { "degraded" }.into(),
            detail: self.health_detail.clone(),
        }
    }

    fn shutdown(&mut self) {
        let _ = self.runtime.call("shutdown", &json!({}));
    }

    fn invoke(&self, op: &str, args: &Value) -> Result<Value, String> {
        self.runtime.call(op, args)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PluginLoadError {
    pub path: String,
    pub error: String,
}

/// Discover and load all external plugins under `plugin_dir` (each subdirectory with `plugin.json`).
/// Invalid or failing plugins are isolated and returned in `errors` rather than crashing the client.
pub fn discover_plugins(plugin_dir: &Path) -> (Vec<Box<dyn Plugin>>, Vec<PluginLoadError>) {
    let mut loaded: Vec<Box<dyn Plugin>> = Vec::new();
    let mut errors: Vec<PluginLoadError> = Vec::new();
    let entries = match fs::read_dir(plugin_dir) {
        Ok(e) => e,
        Err(e) => {
            errors.push(PluginLoadError {
                path: plugin_dir.display().to_string(),
                error: format!("cannot read plugin directory: {e}"),
            });
            return (loaded, errors);
        }
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        if !dir.join("plugin.json").exists() {
            continue;
        }
        match ExternalPlugin::load_from_dir(&dir) {
            Ok(p) => loaded.push(Box::new(p)),
            Err(error) => errors.push(PluginLoadError {
                path: dir.display().to_string(),
                error,
            }),
        }
    }
    (loaded, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_out_and_kills_hung_stdio_plugin_process() {
        let dir = std::env::temp_dir();
        let cmd = if cfg!(windows) {
            vec![
                "python".to_string(),
                "-c".to_string(),
                "import time; time.sleep(5)".to_string(),
            ]
        } else {
            vec!["sleep".to_string(), "5".to_string()]
        };
        let rt = StdioJsonRpcRuntime::new(dir, cmd);
        let prev = env::var("SMH_PLUGIN_TIMEOUT_MS").ok();
        env::set_var("SMH_PLUGIN_TIMEOUT_MS", "200");
        let start = std::time::Instant::now();
        let res = rt.call("hang", &json!({}));
        let elapsed = start.elapsed();
        match prev {
            Some(v) => env::set_var("SMH_PLUGIN_TIMEOUT_MS", v),
            None => env::remove_var("SMH_PLUGIN_TIMEOUT_MS"),
        }
        assert!(res.is_err(), "expected timeout error, got {res:?}");
        assert!(
            res.unwrap_err().contains("timed out"),
            "expected timeout message"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "hung plugin took too long to reap: {elapsed:?}"
        );
    }
}
