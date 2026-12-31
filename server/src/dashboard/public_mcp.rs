use std::collections::HashMap;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

const PUBLIC_HTTP_WORKERS: usize = 8;
const MAX_SESSIONS: usize = 256;
const SESSION_TTL: Duration = Duration::from_secs(28800);

#[derive(Clone)]
pub struct PublicMcpConfig {
    pub listen_addr: SocketAddr,
    pub public_origin: String,
    pub expected_host: String,
    pub trust_proxy: bool,
    pub admin_user: String,
    pub admin_password: String,
}

struct McpSession {
    integration: String,
    last_used: Instant,
}

struct PublicServer {
    cfg: PublicMcpConfig,
    sessions: Mutex<HashMap<String, McpSession>>,
}

struct HttpReply {
    status: u16,
    content_type: &'static str,
    body: String,
    headers: Vec<(String, String)>,
}

impl HttpReply {
    fn json(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
            headers: Vec::new(),
        }
    }

    fn html(status: u16, body: String) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body,
            headers: Vec::new(),
        }
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: String::new(),
            headers: Vec::new(),
        }
    }

    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

pub fn parse_origin_host(origin: &str) -> io::Result<(String, String)> {
    let trimmed = origin.trim().trim_end_matches('/');
    let host = super::oauth::validate_http_authority(trimmed, true)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    Ok((trimmed.to_string(), host))
}

fn header<'a>(r: &'a Request, key: &'static str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(key))
        .map(|h| h.value.as_str())
}

/// Returns `Ok(None)` if absent, `Ok(Some(v))` if present once, or `Err(())` if duplicated.
fn single_header<'a>(r: &'a Request, key: &'static str) -> Result<Option<&'a str>, ()> {
    let mut found: Option<&'a str> = None;
    for h in r.headers() {
        if h.field.equiv(key) {
            if found.is_some() {
                return Err(());
            }
            found = Some(h.value.as_str());
        }
    }
    Ok(found)
}

fn read_body(r: &mut Request, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let Some(len) = r.body_length() else {
        return Ok(None);
    };
    if len == 0 || len > max_bytes {
        return Ok(None);
    }
    let mut body = Vec::with_capacity(len);
    r.as_reader()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut body)?;
    if body.len() != len {
        return Ok(None);
    }
    Ok(Some(body))
}

fn random_session_id() -> io::Result<String> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

impl PublicServer {
    fn host_allowed(&self, r: &Request) -> bool {
        let local_host = self.cfg.listen_addr.to_string().to_ascii_lowercase();
        let host = header(r, "Host").map(|s| s.trim().to_ascii_lowercase());
        if self.cfg.trust_proxy {
            if let Some(xfh) = header(r, "X-Forwarded-Host")
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_ascii_lowercase())
            {
                if xfh == self.cfg.expected_host {
                    return true;
                }
            }
        }
        matches!(host.as_deref(), Some(h) if h == self.cfg.expected_host || h == local_host)
    }

    fn origin_allowed(&self, r: &Request) -> bool {
        let Some(origin) = header(r, "Origin") else {
            return true;
        };
        let cleaned = origin.trim().trim_end_matches('/');
        cleaned.eq_ignore_ascii_case(&self.cfg.public_origin)
    }

    fn www_authenticate(&self) -> String {
        format!(
            "Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
            self.cfg.public_origin
        )
    }

    fn authenticate_any(&self, r: &Request) -> io::Result<Option<super::mcp::IntegrationInfo>> {
        let auth = header(r, "Authorization");
        if let Some(info) = super::mcp::authenticate(auth)? {
            return Ok(Some(info));
        }
        super::oauth::authenticate(auth)
    }

    fn create_session(&self, integration: &str) -> Option<String> {
        let id = random_session_id().ok()?;
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.last_used.elapsed() < SESSION_TTL);
        if map.len() >= MAX_SESSIONS {
            return None;
        }
        map.insert(
            id.clone(),
            McpSession {
                integration: integration.to_string(),
                last_used: Instant::now(),
            },
        );
        Some(id)
    }

    fn validate_session(&self, session_id: &str, integration: &str) -> bool {
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.last_used.elapsed() < SESSION_TTL);
        if let Some(sess) = map.get_mut(session_id) {
            if sess.integration == integration {
                sess.last_used = Instant::now();
                return true;
            }
        }
        false
    }

    fn delete_session(&self, session_id: &str, integration: &str) -> bool {
        let mut map = self.sessions.lock().unwrap();
        if let Some(sess) = map.get(session_id) {
            if sess.integration == integration {
                map.remove(session_id);
                return true;
            }
        }
        false
    }

    fn handle(&self, r: &mut Request) -> io::Result<HttpReply> {
        if !self.host_allowed(r) {
            return Ok(HttpReply::empty(404));
        }
        let full_url = r.url().to_string();
        let (path, query) = full_url.split_once('?').unwrap_or((&full_url, ""));

        // Discovery metadata (RFC 9728 + RFC 8414)
        if r.method() == &Method::Get
            && (path == "/.well-known/oauth-protected-resource"
                || path == "/.well-known/oauth-protected-resource/mcp")
        {
            return Ok(HttpReply::json(
                200,
                super::oauth::protected_resource_metadata(&self.cfg.public_origin),
            )
            .with_header("Access-Control-Allow-Origin", "*"));
        }
        if r.method() == &Method::Get && path == "/.well-known/oauth-authorization-server" {
            return Ok(HttpReply::json(
                200,
                super::oauth::auth_server_metadata(&self.cfg.public_origin),
            )
            .with_header("Access-Control-Allow-Origin", "*"));
        }

        // CORS preflight for MCP & OAuth endpoints
        if r.method() == &Method::Options
            && (path == "/mcp" || path.starts_with("/.well-known/") || path.starts_with("/oauth/"))
        {
            let allow_origin = if path.starts_with("/.well-known/") {
                "*".to_string()
            } else if self.origin_allowed(r) {
                self.cfg.public_origin.clone()
            } else {
                return Ok(HttpReply::empty(403));
            };
            return Ok(HttpReply::empty(204)
                .with_header("Access-Control-Allow-Origin", allow_origin)
                .with_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
                .with_header(
                    "Access-Control-Allow-Headers",
                    "Authorization, Content-Type, Accept, MCP-Session-Id, MCP-Protocol-Version, Mcp-Method, Mcp-Name, X-MCP-Subscription-Id",
                )
                .with_header("Access-Control-Expose-Headers", "MCP-Session-Id"));
        }

        // RFC 7591 Dynamic Client Registration
        if r.method() == &Method::Post && path == "/oauth/register" {
            let is_json = header(r, "Content-Type")
                .map(|v| v.to_ascii_lowercase().starts_with("application/json"))
                .unwrap_or(false);
            if !is_json {
                return Ok(HttpReply::json(
                    400,
                    r#"{"error":"invalid_client_metadata","error_description":"expected application/json"}"#.into(),
                ));
            }
            let Some(body) = read_body(r, 16_384)? else {
                return Ok(HttpReply::json(
                    400,
                    r#"{"error":"invalid_client_metadata","error_description":"invalid body length"}"#.into(),
                ));
            };
            let (code, resp) = super::oauth::register_client(&body);
            return Ok(HttpReply::json(code, resp));
        }

        // OAuth 2.1 Authorization Endpoint (interactive admin consent, never exposes dashboard)
        if r.method() == &Method::Get && path == "/oauth/authorize" {
            let (code, html) = super::oauth::render_authorize(query);
            return Ok(HttpReply::html(code, html));
        }
        if r.method() == &Method::Post && path == "/oauth/authorize" {
            if !self.origin_allowed(r) {
                return Ok(HttpReply::empty(403));
            }
            let is_form = header(r, "Content-Type")
                .map(|v| {
                    v.to_ascii_lowercase()
                        .starts_with("application/x-www-form-urlencoded")
                })
                .unwrap_or(false);
            if !is_form {
                return Ok(HttpReply::empty(400));
            }
            let Some(body) = read_body(r, 8_192)? else {
                return Ok(HttpReply::empty(400));
            };
            let (code, html, redirect) = super::oauth::submit_authorize(
                &body,
                &self.cfg.admin_user,
                &self.cfg.admin_password,
            );
            let mut reply = HttpReply::html(code, html);
            if let Some(loc) = redirect {
                reply = reply.with_header("Location", loc);
            }
            return Ok(reply);
        }

        // OAuth 2.1 Token Endpoint
        if r.method() == &Method::Post && path == "/oauth/token" {
            let is_form = header(r, "Content-Type")
                .map(|v| {
                    v.to_ascii_lowercase()
                        .starts_with("application/x-www-form-urlencoded")
                })
                .unwrap_or(false);
            if !is_form {
                return Ok(HttpReply::json(
                    400,
                    r#"{"error":"invalid_request","error_description":"expected application/x-www-form-urlencoded"}"#.into(),
                ));
            }
            let Some(body) = read_body(r, 8_192)? else {
                return Ok(HttpReply::json(
                    400,
                    r#"{"error":"invalid_request","error_description":"invalid body length"}"#
                        .into(),
                ));
            };
            let (code, resp) = super::oauth::exchange_token(&body);
            return Ok(HttpReply::json(code, resp));
        }

        // MCP Streamable HTTP endpoint (/mcp)
        if path == "/mcp" {
            if !self.origin_allowed(r) {
                return Ok(HttpReply::empty(403));
            }
            let Some(auth) = self.authenticate_any(r)? else {
                return Ok(HttpReply::json(
                    401,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized"}}"#
                        .into(),
                )
                .with_header("WWW-Authenticate", self.www_authenticate()));
            };

            if r.method() == &Method::Delete {
                let Ok(Some(sid)) = single_header(r, "MCP-Session-Id") else {
                    return Ok(HttpReply::empty(400));
                };
                return Ok(if self.delete_session(sid, &auth.name) {
                    HttpReply::empty(204)
                } else {
                    HttpReply::empty(404)
                });
            }

            if r.method() == &Method::Get {
                let wants_sse = header(r, "Accept")
                    .map(|v| v.to_ascii_lowercase().contains("text/event-stream"))
                    .unwrap_or(false);
                if !wants_sse {
                    return Ok(HttpReply::empty(405).with_header("Allow", "POST, GET, DELETE"));
                }
                let Ok(sid_opt) = single_header(r, "MCP-Session-Id") else {
                    return Ok(HttpReply::empty(400));
                };
                if let Some(sid) = sid_opt {
                    if !self.validate_session(sid, &auth.name) {
                        return Ok(HttpReply::empty(404));
                    }
                }
                return Ok(HttpReply {
                    status: 200,
                    content_type: "text/event-stream; charset=utf-8",
                    body: ": smh-mcp-stream-ready\n\n".into(),
                    headers: Vec::new(),
                });
            }

            if r.method() == &Method::Post {
                let is_json = header(r, "Content-Type")
                    .map(|v| v.to_ascii_lowercase().starts_with("application/json"))
                    .unwrap_or(false);
                if !is_json {
                    return Ok(HttpReply::json(
                        400,
                        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#
                            .into(),
                    ));
                }
                let Some(body) = read_body(r, 65_536)? else {
                    return Ok(HttpReply::json(
                        400,
                        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#
                            .into(),
                    ));
                };
                let rpc_method = serde_json::from_slice::<serde_json::Value>(&body)
                    .ok()
                    .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(str::to_string));
                let is_init = matches!(rpc_method.as_deref(), Some("initialize"));
                let is_discover = matches!(rpc_method.as_deref(), Some("server/discover"));
                let Ok(sid_opt) = single_header(r, "MCP-Session-Id") else {
                    return Ok(HttpReply::json(
                        400,
                        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#
                            .into(),
                    ));
                };
                if !is_init && !is_discover {
                    if let Some(sid) = sid_opt {
                        if !self.validate_session(sid, &auth.name) {
                            return Ok(HttpReply::json(
                                404,
                                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Unknown or expired MCP session"}}"#
                                    .into(),
                            ));
                        }
                    }
                }
                let (code, resp_body) = super::mcp::handle_rpc(&auth, &body);
                if code == 202 {
                    return Ok(HttpReply::empty(202));
                }
                let accept = header(r, "Accept").unwrap_or("").to_ascii_lowercase();
                let sse_only =
                    accept.contains("text/event-stream") && !accept.contains("application/json");
                let mut reply = if sse_only {
                    HttpReply {
                        status: code,
                        content_type: "text/event-stream; charset=utf-8",
                        body: format!("event: message\ndata: {resp_body}\n\n"),
                        headers: Vec::new(),
                    }
                } else {
                    HttpReply::json(code, resp_body)
                };
                if is_init && code == 200 {
                    if let Some(sid) = self.create_session(&auth.name) {
                        reply = reply.with_header("MCP-Session-Id", sid);
                    }
                }
                return Ok(reply);
            }
            return Ok(HttpReply::empty(405).with_header("Allow", "POST, GET, DELETE"));
        }

        // All administrative or unknown routes strictly return 404 on the public MCP listener.
        Ok(HttpReply::empty(404))
    }

    fn serve_loop(&self, server: &Server) {
        for mut req in server.incoming_requests() {
            let reply = self
                .handle(&mut req)
                .unwrap_or_else(|_| HttpReply::empty(500));
            let mut response = Response::from_string(reply.body).with_status_code(reply.status);
            for (k, v) in [
                ("Content-Type", reply.content_type),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ] {
                if let Ok(h) = Header::from_bytes(k, v) {
                    response.add_header(h);
                }
            }
            for (k, v) in reply.headers {
                if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
                    response.add_header(h);
                }
            }
            let _ = req.respond(response);
        }
    }
}

pub fn start(cfg: PublicMcpConfig) -> io::Result<SocketAddr> {
    let server = Server::http(cfg.listen_addr).map_err(io::Error::other)?;
    let bound = server
        .server_addr()
        .to_ip()
        .ok_or_else(|| io::Error::other("failed to read public MCP bind address"))?;
    let mut effective_cfg = cfg;
    effective_cfg.listen_addr = bound;
    if effective_cfg.public_origin.is_empty() {
        effective_cfg.public_origin = format!("{}://{bound}", "http");
        effective_cfg.expected_host = bound.to_string();
    }
    let state = Arc::new(PublicServer {
        cfg: effective_cfg,
        sessions: Mutex::new(HashMap::new()),
    });
    let server = Arc::new(server);
    let workers = std::env::var("SMH_HTTP_WORKERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, PUBLIC_HTTP_WORKERS))
        .unwrap_or(PUBLIC_HTTP_WORKERS);
    for i in 0..workers {
        let state = Arc::clone(&state);
        let server = Arc::clone(&server);
        std::thread::Builder::new()
            .name(format!("public-mcp-{i}"))
            .spawn(move || state.serve_loop(&server))?;
    }
    Ok(bound)
}
