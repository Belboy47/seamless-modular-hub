use super::DB;
use rusqlite::{params, Connection};
use serde_json::json;
use std::io;

pub const KNOWN_PLUGINS: &[&str] = &["files", "sysinfo"];

pub fn init(db: &Connection) -> io::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_plugins(device TEXT NOT NULL, plugin TEXT NOT NULL, enabled INTEGER NOT NULL, PRIMARY KEY(device, plugin))",
    )
    .map_err(io::Error::other)
}

pub fn is_valid_plugin(name: &str) -> bool {
    KNOWN_PLUGINS.contains(&name)
}

pub fn is_enabled(device: &str, plugin: &str) -> io::Result<bool> {
    let db = DB.get().unwrap().lock().unwrap();
    is_enabled_in(&db, device, plugin)
}

fn is_enabled_in(db: &Connection, device: &str, plugin: &str) -> io::Result<bool> {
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
        Ok(true)
    }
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
        set_enabled_in(&db, device, plugin, enabled)?;
    }
    // Notify the live device without disconnecting it; ignore if currently offline.
    let payload = serde_json::to_vec(&json!({
        "id": 1,
        "op": "set_plugin",
        "args": { "plugin": plugin, "enabled": enabled }
    }))
    .unwrap();
    let _ = super::pair::call_device(device, payload);
    Ok(true)
}

fn set_enabled_in(db: &Connection, device: &str, plugin: &str, enabled: bool) -> io::Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO device_plugins(device, plugin, enabled) VALUES (?1, ?2, ?3)",
        params![device, plugin, i64::from(enabled)],
    )
    .map_err(io::Error::other)?;
    Ok(())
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
    for plugin in KNOWN_PLUGINS {
        let on = is_enabled(device, plugin).unwrap_or(true);
        let next = if on { "0" } else { "1" };
        let label = if on {
            format!("Disable {plugin}")
        } else {
            format!("Enable {plugin}")
        };
        out.push_str(&format!(
            "<form method=\"post\" action=\"/plugins/toggle\" style=\"display:inline;margin-right:6px\"><input type=\"hidden\" name=\"device\" value=\"{device}\"><input type=\"hidden\" name=\"plugin\" value=\"{plugin}\"><input type=\"hidden\" name=\"enabled\" value=\"{next}\"><button>{label}</button></form>"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_plugin_enable_state() {
        let db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        assert!(is_enabled_in(&db, "office", "files").unwrap());
        set_enabled_in(&db, "office", "files", false).unwrap();
        assert!(!is_enabled_in(&db, "office", "files").unwrap());
        assert!(is_enabled_in(&db, "office", "sysinfo").unwrap());
        set_enabled_in(&db, "office", "files", true).unwrap();
        assert!(is_enabled_in(&db, "office", "files").unwrap());
    }
}
