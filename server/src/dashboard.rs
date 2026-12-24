use super::DEVICES;
use rusqlite::Connection;
use std::{
    io,
    sync::{Mutex, OnceLock},
};
use tiny_http::{Header, Method, Response, Server};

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

pub fn start() -> io::Result<()> {
    let host = "127.0.0.1:8787";
    let server = Server::http(host).map_err(io::Error::other)?;
    let db = Connection::open("smh.sqlite3").map_err(io::Error::other)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY NOT NULL)")
        .map_err(io::Error::other)?;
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
    std::thread::Builder::new().name("dashboard".into()).spawn(move||{
for req in server.incoming_requests(){
if req.method()!=&Method::Get || req.url()!="/" || !req.headers().iter().any(|h|h.field.equiv("Host") && h.value.as_str()==host){
let _=req.respond(Response::empty(404));continue;
}
let mut response=Response::from_string(page());
for h in ["Content-Type: text/html; charset=utf-8","Cache-Control: no-store","Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'","Cross-Origin-Resource-Policy: same-origin"] {
response.add_header(h.parse::<Header>().unwrap());
}
let _=req.respond(response);
}
})?;
    eprintln!("Dashboard http://{host}/");
    Ok(())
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
            "<tr><td>{id}</td><td><span class='{status}'>{status}</span></td></tr>"
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=2>Waiting for a named client. Try <code>smh-client 127.0.0.1:7878 office</code> on the default port.</td></tr>");
    }
    include_str!("dashboard.html")
        .replace("@online", &online.to_string())
        .replace("@total", &entries.len().to_string())
        .replace("@rows", &rows)
}
