use super::DEVICES;
use rusqlite::Connection;
use std::{
    io,
    sync::{Mutex, OnceLock},
};
use tiny_http::Server;
mod admin;
pub mod audit;
pub mod mcp;
pub mod pair;
pub mod plugins;

static DB: OnceLock<Mutex<Connection>> = OnceLock::new();

pub fn remember(name: &str) -> io::Result<()> {
    if let Some(db) = DB.get() {
        db.lock()
            .unwrap()
            .execute("INSERT OR IGNORE INTO devices(name) VALUES (?1)", [name])
            .map_err(io::Error::other)?;
    }
    Ok(())
}

pub fn start() -> io::Result<String> {
    let admin = admin::Admin::load()?;
    let host = "127.0.0.1:8787";
    let server = Server::http(host).map_err(io::Error::other)?;
    let db = Connection::open("smh.sqlite3").map_err(io::Error::other)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY NOT NULL); CREATE TABLE IF NOT EXISTS paired(name TEXT PRIMARY KEY NOT NULL,pub BLOB NOT NULL)")
        .map_err(io::Error::other)?;
    let fingerprint = crate::tls::init(&db)?;
    audit::init(&db)?;
    mcp::init(&db)?;
    plugins::init(&db)?;
    {
        let mut q = db
            .prepare("SELECT name FROM devices")
            .map_err(io::Error::other)?;
        let mut devices = DEVICES.lock().unwrap();
        for row in q
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(io::Error::other)?
        {
            let name = row.map_err(io::Error::other)?;
            if !super::valid_id(&name) || devices.len() >= 4096 {
                return Err(io::Error::other("invalid device history"));
            }
            devices.insert(name, false);
        }
    }
    DB.set(Mutex::new(db))
        .map_err(|_| io::Error::other("already running"))?;
    admin.start_workers(server)?;
    eprintln!("Dashboard http://{host}/");
    Ok(fingerprint)
}

fn page() -> String {
    let mut entries: Vec<_> = DEVICES
        .lock()
        .unwrap()
        .iter()
        .map(|(id, on)| (!*on, id.clone()))
        .collect();
    entries.sort();
    let online = entries.iter().filter(|x| !x.0).count();
    let mut rows = String::new();
    for (offline, id) in &entries {
        let status = if *offline { "Offline" } else { "Online" };
        // IDs are restricted to ASCII letters, digits, underscores and hyphens on input and load.
        rows.push_str(&format!(
            "<tr><td>{id}</td><td><span class='{status}'>{status}</span></td><td>{}{}</td></tr>",
            plugins::controls(id),
            pair::control(id)
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=3>Waiting for a named client. Try <code>smh-client 127.0.0.1:7878 office</code> on the default port.</td></tr>");
    }
    let mut token_rows = String::new();
    for info in mcp::list_tokens().unwrap_or_default() {
        let name = &info.name;
        let devs = info.devices_csv();
        let plugs = info.plugins_csv();
        token_rows.push_str(&format!(
            "<tr><td>{name}</td><td><form method=\"post\" action=\"/tokens/acl\" style=\"display:flex;gap:6px;align-items:center\"><input type=\"hidden\" name=\"name\" value=\"{name}\"><input name=\"devices\" value=\"{devs}\" title=\"Allowed devices (* for all)\" style=\"width:130px;padding:4px 6px;border:1px solid #ccd6e6;border-radius:6px\"><input name=\"plugins\" value=\"{plugs}\" title=\"Allowed plugins (* for all)\" style=\"width:110px;padding:4px 6px;border:1px solid #ccd6e6;border-radius:6px\"><button>Save ACL</button></form></td><td><form method=\"post\" action=\"/tokens/revoke\"><button name=\"name\" value=\"{name}\">Revoke</button></form></td></tr>"
        ));
    }
    if token_rows.is_empty() {
        token_rows.push_str("<tr><td colspan=3>No AI integrations configured.</td></tr>");
    }
    let audit_rows = audit::html_rows(25);
    include_str!("dashboard.html")
        .replace("@online", &online.to_string())
        .replace("@total", &entries.len().to_string())
        .replace("@fingerprint", crate::tls::fingerprint_hex().unwrap_or(""))
        .replace("@rows", &rows)
        .replace("@tokens", &token_rows)
        .replace("@audit", &audit_rows)
}
