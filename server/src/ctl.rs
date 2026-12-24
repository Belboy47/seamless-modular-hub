use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read, Write},
    net::TcpStream,
    time::Duration,
};

type HttpResponse = (u16, Vec<(String, String)>, String);

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> io::Result<HttpResponse> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: {c}\r\n"));
    }
    if let Some(b) = bearer {
        req.push_str(&format!("Authorization: Bearer {b}\r\n"));
    }
    if method == "POST" {
        req.push_str(&format!("Origin: http://{addr}\r\n"));
    }
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    let payload = body.unwrap_or(&[]);
    if method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let Some((head, resp_body)) = text.split_once("\r\n\r\n") else {
        return Err(io::Error::other("malformed HTTP response"));
    };
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    Ok((code, headers, resp_body.to_string()))
}

fn admin_cookie(addr: &str) -> io::Result<Option<String>> {
    if let Ok(tok) = env::var("SMH_AGENT_TOKEN") {
        if !tok.trim().is_empty() {
            return Ok(None);
        }
    }
    let user = env::var("SMH_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let pass = env::var("SMH_ADMIN_PASSWORD").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "set SMH_ADMIN_PASSWORD (or SMH_AGENT_TOKEN) to authenticate ctl commands",
        )
    })?;
    let form = form_urlencoded::Serializer::new(String::new())
        .append_pair("user", &user)
        .append_pair("password", &pass)
        .finish();
    let (code, headers, _) = http_call(
        addr,
        "POST",
        "/login",
        None,
        None,
        Some("application/x-www-form-urlencoded"),
        Some(form.as_bytes()),
    )?;
    if code != 303 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "admin login failed with HTTP {code}; verify SMH_ADMIN_USER and SMH_ADMIN_PASSWORD"
            ),
        ));
    }
    let cookie = headers
        .into_iter()
        .find(|(k, _)| k == "set-cookie")
        .and_then(|(_, v)| v.split(';').next().map(str::to_string))
        .ok_or_else(|| io::Error::other("missing Set-Cookie header"))?;
    Ok(Some(cookie))
}

fn print_json(raw: &str) {
    match serde_json::from_str::<Value>(raw) {
        Ok(v) => println!(
            "{}",
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| raw.into())
        ),
        Err(_) => println!("{raw}"),
    }
}

pub fn run(args: &[String]) -> io::Result<()> {
    let addr = env::var("SMH_DASHBOARD_ADDR").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-server ctl <status|agents|nodes|sessions|send|messages|tasks|task <id>|plugins|failures|metrics|adapters>",
        ));
    };
    let bearer = env::var("SMH_AGENT_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let cookie = if bearer.is_none() {
        admin_cookie(&addr)?
    } else {
        None
    };

    let (method, path, body): (&str, String, Option<String>) = match cmd {
        "status" => ("GET", "/api/status".into(), None),
        "agents" => ("GET", "/api/agents".into(), None),
        "nodes" => ("GET", "/api/nodes".into(), None),
        "sessions" => ("GET", "/api/sessions".into(), None),
        "messages" => {
            let mut p = "/api/messages".to_string();
            if args.len() >= 3 && args[1] == "--agent" {
                p = format!("/api/messages?agent={}", args[2]);
            }
            ("GET", p, None)
        }
        "tasks" => ("GET", "/api/tasks".into(), None),
        "task" => {
            let Some(tid) = args.get(1) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: smh-server ctl task <task_id>",
                ));
            };
            ("GET", format!("/api/tasks/{tid}"), None)
        }
        "plugins" => ("GET", "/api/plugins".into(), None),
        "failures" => ("GET", "/api/failures".into(), None),
        "metrics" => ("GET", "/api/metrics".into(), None),
        "adapters" => ("GET", "/api/adapters".into(), None),
        "send" => {
            let mut from = "admin".to_string();
            let mut to = String::new();
            let mut payload_raw = "{}".to_string();
            let mut session: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--from" if i + 1 < args.len() => {
                        from = args[i + 1].clone();
                        i += 2;
                    }
                    "--to" if i + 1 < args.len() => {
                        to = args[i + 1].clone();
                        i += 2;
                    }
                    "--payload" if i + 1 < args.len() => {
                        payload_raw = args[i + 1].clone();
                        i += 2;
                    }
                    "--session" if i + 1 < args.len() => {
                        session = Some(args[i + 1].clone());
                        i += 2;
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("unknown send flag: {other}"),
                        ))
                    }
                }
            }
            if to.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "usage: smh-server ctl send --to <agent_id> [--from <agent_id>] [--payload <json>] [--session <id>]",
                ));
            }
            let payload: Value =
                serde_json::from_str(&payload_raw).unwrap_or(Value::String(payload_raw));
            let body = json!({
                "from_agent": from,
                "to_agent": to,
                "payload": payload,
                "session_id": session,
            })
            .to_string();
            ("POST", "/api/messages/send".into(), Some(body))
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown ctl subcommand: {other}"),
            ))
        }
    };

    let (code, _, resp) = http_call(
        &addr,
        method,
        &path,
        cookie.as_deref(),
        bearer.as_deref(),
        body.as_ref().map(|_| "application/json"),
        body.as_deref().map(str::as_bytes),
    )?;
    print_json(&resp);
    if code >= 400 {
        return Err(io::Error::other(format!("hub returned HTTP {code}")));
    }
    Ok(())
}
