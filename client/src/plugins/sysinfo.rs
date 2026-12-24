use super::Plugin;
use serde_json::{json, Value};
use std::env;
use std::time::Instant;

pub struct SysinfoPlugin {
    started: Instant,
}

impl SysinfoPlugin {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

fn hostname() -> String {
    env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

impl Plugin for SysinfoPlugin {
    fn name(&self) -> &'static str {
        "sysinfo"
    }

    fn operations(&self) -> &'static [&'static str] {
        &["device_info"]
    }

    fn invoke(&self, op: &str, _args: &Value) -> Result<Value, String> {
        match op {
            "device_info" => Ok(json!({
                "os": env::consts::OS,
                "arch": env::consts::ARCH,
                "family": env::consts::FAMILY,
                "hostname": hostname(),
                "client_uptime_secs": self.started.elapsed().as_secs(),
            })),
            _ => Err("unsupported operation".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn returns_device_metadata() {
        let plugin = SysinfoPlugin::new();
        let val = plugin.invoke("device_info", &json!({})).unwrap();
        assert_eq!(val["os"], env::consts::OS);
        assert_eq!(val["arch"], env::consts::ARCH);
        assert_eq!(val["family"], env::consts::FAMILY);
        assert!(val["hostname"].as_str().is_some());
        assert!(val["client_uptime_secs"].as_u64().is_some());
    }
}
