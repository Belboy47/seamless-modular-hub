use super::DEVICES;
use rusqlite::Connection;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{Mutex, OnceLock},
};
use tiny_http::Server;
pub mod adapters;
mod admin;
pub mod agents;
pub mod api;
pub mod audit;
pub mod mcp;
pub mod mcp_events;
pub mod metrics;
pub mod oauth;
pub mod pair;
pub mod plugins;
pub mod public_mcp;
pub mod sessions;
pub mod tasks;
pub(super) mod url_authority;

pub struct PublicMcpOpts {
    pub listen: Option<SocketAddr>,
    pub public_origin: Option<String>,
    pub trust_proxy: bool,
}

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

const DEFAULT_DASHBOARD_ADDR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8787);

fn parse_dashboard_addr(raw: Option<&str>) -> io::Result<SocketAddrV4> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_DASHBOARD_ADDR);
    };
    let addr: SocketAddrV4 = raw.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid SMH_DASHBOARD_ADDR (expected IPv4 127.0.0.1:<port>)",
        )
    })?;
    if *addr.ip() != Ipv4Addr::LOCALHOST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMH_DASHBOARD_ADDR must bind IPv4 loopback 127.0.0.1 only",
        ));
    }
    Ok(addr)
}

pub fn start(public_opts: PublicMcpOpts) -> io::Result<(String, Option<SocketAddr>)> {
    let admin = admin::Admin::load()?;
    let (admin_user, admin_password) = admin.credentials();
    let requested = parse_dashboard_addr(std::env::var("SMH_DASHBOARD_ADDR").ok().as_deref())?;
    let server = Server::http(requested).map_err(io::Error::other)?;
    let bound = match server.server_addr().to_ip() {
        Some(SocketAddr::V4(v4)) if *v4.ip() == Ipv4Addr::LOCALHOST => v4,
        _ => {
            return Err(io::Error::other(
                "dashboard failed to bind IPv4 loopback 127.0.0.1",
            ));
        }
    };
    let db = Connection::open("smh.sqlite3").map_err(io::Error::other)?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY NOT NULL); CREATE TABLE IF NOT EXISTS paired(name TEXT PRIMARY KEY NOT NULL,pub BLOB NOT NULL)")
        .map_err(io::Error::other)?;
    let fingerprint = crate::tls::init(&db)?;
    audit::init(&db)?;
    metrics::init(&db)?;
    mcp::init(&db)?;
    mcp_events::init(&db)?;
    oauth::init(&db)?;
    plugins::init(&db)?;
    sessions::init(&db)?;
    agents::init(&db)?;
    tasks::init(&db)?;
    let recovered = tasks::reconcile_on_startup(&db)?;
    if !recovered.is_empty() {
        metrics::log_event(
            "warn",
            "startup_reconcile",
            None,
            None,
            None,
            None,
            &format!("interrupted_tasks={}", recovered.join(",")),
        );
    }
    let recovered_deliveries = mcp_events::reconcile_on_startup(&db)?;
    if recovered_deliveries > 0 {
        metrics::log_event(
            "warn",
            "mcp_event_startup_reconcile",
            None,
            None,
            None,
            None,
            &format!("requeued_deliveries={recovered_deliveries}"),
        );
    }
    let (expired_msgs, requeued_msgs, exhausted_msgs) = agents::reconcile_on_startup(&db)?;
    if expired_msgs > 0 || requeued_msgs > 0 || exhausted_msgs > 0 {
        metrics::log_event(
            "warn",
            "agent_messages_startup_reconcile",
            None,
            None,
            None,
            None,
            &format!("expired={expired_msgs} requeued={requeued_msgs} exhausted={exhausted_msgs}"),
        );
    }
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
    mcp_events::start_dispatcher()?;
    let public_bound = if let Some(listen_addr) = public_opts.listen {
        let (public_origin, expected_host) = match public_opts.public_origin.as_deref() {
            Some(raw) => public_mcp::parse_origin_host(raw)?,
            None => (String::new(), String::new()),
        };
        let bound = public_mcp::start(public_mcp::PublicMcpConfig {
            listen_addr,
            public_origin,
            expected_host,
            trust_proxy: public_opts.trust_proxy,
            admin_user,
            admin_password,
        })?;
        Some(bound)
    } else {
        None
    };
    admin.start_workers(server, bound)?;
    println!("DASHBOARD_LISTENING {bound}");
    eprintln!("Dashboard http://{bound}/");
    Ok((fingerprint, public_bound))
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
        let agents = info.agents_csv();
        token_rows.push_str(&format!(
            "<tr><td>{name}</td><td><form method=\"post\" action=\"/tokens/acl\" style=\"display:flex;gap:6px;align-items:center\"><input type=\"hidden\" name=\"name\" value=\"{name}\"><input name=\"devices\" value=\"{devs}\" title=\"Allowed devices (* for all)\" style=\"width:110px;padding:4px 6px;border:1px solid #ccd6e6;border-radius:6px\"><input name=\"plugins\" value=\"{plugs}\" title=\"Allowed plugins (* for all)\" style=\"width:95px;padding:4px 6px;border:1px solid #ccd6e6;border-radius:6px\"><input name=\"agents\" value=\"{agents}\" title=\"Allowed agents (empty=none, *=all)\" style=\"width:110px;padding:4px 6px;border:1px solid #ccd6e6;border-radius:6px\"><button>Save ACL</button></form></td><td><form method=\"post\" action=\"/tokens/revoke\"><button name=\"name\" value=\"{name}\">Revoke</button></form></td></tr>"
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dashboard_addr_defaults_to_loopback_8787() {
        assert_eq!(parse_dashboard_addr(None).unwrap(), DEFAULT_DASHBOARD_ADDR);
    }

    #[test]
    fn dashboard_addr_accepts_ipv4_loopback_only() {
        assert_eq!(
            parse_dashboard_addr(Some("127.0.0.1:0")).unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)
        );
        assert_eq!(
            parse_dashboard_addr(Some("127.0.0.1:18787")).unwrap(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 18787)
        );
    }

    #[test]
    fn dashboard_addr_rejects_non_loopback_and_invalid() {
        for bad in [
            "",
            "0.0.0.0:8787",
            "[::1]:8787",
            "[::]:8787",
            "192.168.1.5:8787",
            "localhost:8787",
            "127.0.0.2:8787",
            "127.0.0.1:notaport",
            "127.0.0.1",
        ] {
            assert!(
                parse_dashboard_addr(Some(bad)).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
