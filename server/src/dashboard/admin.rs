use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    net::SocketAddrV4,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Request, Response, Server};

const HTTP_WORKERS: usize = 8;

struct AdminState {
    session: Option<(String, Instant)>,
    failures: Vec<Instant>,
}

pub struct Admin {
    user: String,
    password: String,
    expected_host: String,
    expected_origin: String,
    state: Mutex<AdminState>,
}

fn header<'a>(r: &'a Request, key: &'static str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(key))
        .map(|h| h.value.as_str())
}

impl Admin {
    pub fn load() -> io::Result<Self> {
        let user = std::env::var("SMH_ADMIN_USER").unwrap_or_else(|_| "admin".into());
        let password = std::env::var("SMH_ADMIN_PASSWORD").unwrap_or_default();
        if user.trim().is_empty()
            || user.len() > 128
            || password.trim().chars().count() < 15
            || password.len() > 512
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput,"Set SMH_ADMIN_PASSWORD (15 or more characters, up to 512 bytes) and a nonempty SMH_ADMIN_USER (default admin, up to 128 bytes)"));
        }
        Ok(Self {
            user,
            password,
            expected_host: "127.0.0.1:8787".into(),
            expected_origin: format!("{}://127.0.0.1:8787", "http"),
            state: Mutex::new(AdminState {
                session: None,
                failures: vec![],
            }),
        })
    }

    pub fn credentials(&self) -> (String, String) {
        (self.user.clone(), self.password.clone())
    }

    fn signed_in(&self, r: &Request) -> bool {
        let state = self.state.lock().unwrap();
        let Some((token, start)) = &state.session else {
            return false;
        };
        start.elapsed() < Duration::from_secs(28800)
            && header(r, "Cookie")
                .unwrap_or("")
                .split(';')
                .filter_map(|s| s.trim().strip_prefix("smh_session="))
                .any(|v| bool::from(token.as_bytes().ct_eq(v.as_bytes())))
    }

    fn handle(&self, r: &mut Request) -> io::Result<(u16, String, Option<String>, bool)> {
        let empty = |code| (code, String::new(), None, false);
        if header(r, "Host") != Some(self.expected_host.as_str()) {
            return Ok(empty(404));
        }
        if r.method() == &Method::Post && r.url() == "/mcp" {
            let Some(auth) = super::mcp::authenticate(header(r, "Authorization"))? else {
                return Ok((
                    401,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32001,"message":"Unauthorized"}}"#
                        .into(),
                    None,
                    true,
                ));
            };
            let is_json = header(r, "Content-Type")
                .map(|v| v.to_ascii_lowercase().starts_with("application/json"))
                .unwrap_or(false);
            if !is_json || !matches!(r.body_length(), Some(1..=65536)) {
                return Ok((
                    400,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#
                        .into(),
                    None,
                    true,
                ));
            }
            let mut body = Vec::new();
            r.as_reader().take(65537).read_to_end(&mut body)?;
            if Some(body.len()) != r.body_length() {
                return Ok((
                    400,
                    r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}"#
                        .into(),
                    None,
                    true,
                ));
            }
            let (code, resp) = super::mcp::handle_rpc(&auth, &body);
            return Ok((code, resp, None, true));
        }
        let login = |code, msg: &str| {
            (
                code,
                include_str!("login.html").replace("@message", msg),
                None,
                false,
            )
        };

        if r.method() == &Method::Get && (r.url() == "/pair" || r.url().starts_with("/pair?code="))
        {
            let code = r
                .url()
                .strip_prefix("/pair?code=")
                .unwrap_or("")
                .to_ascii_uppercase();
            if !code.bytes().all(|b| b.is_ascii_hexdigit()) || code.len() > 10 {
                return Ok(empty(400));
            }
            if !self.signed_in(r) {
                return Ok((
                    200,
                    include_str!("login.html")
                        .replace("@message", "Sign in to review the device.")
                        .replace(
                            "action=\"/login\"",
                            &format!("action=\"/login?code={code}\""),
                        ),
                    None,
                    false,
                ));
            }
            let content = if code.is_empty() {
                r#"<h1>Pair a device</h1><form action="/pair"><label>Enter the code shown by your client<input name="code" required maxlength="10"></label><button>Review device</button></form>"#.to_string()
            } else {
                super::pair::review(&code).unwrap_or_else(||"<h1>Code unavailable</h1><p>Check the code or start a new pairing request.</p>".into())
            };
            let template = include_str!("login.html")
                .split("<h1>")
                .next()
                .unwrap()
                .replace("Sign in |", "Pair device |");
            return Ok((
                200,
                format!("{template}{content}<a href=\"/\">Back to devices</a></main></html>"),
                None,
                false,
            ));
        }
        if r.url() == "/api" || r.url().starts_with("/api/") || r.url().starts_with("/api?") {
            let is_admin = self.signed_in(r);
            let (code, body) = super::api::handle(r, is_admin)?;
            return Ok((code, body, None, true));
        }
        if r.method() == &Method::Get && r.url() == "/audit" {
            return Ok(if self.signed_in(r) {
                (200, super::audit::recent_json(50), None, true)
            } else {
                empty(403)
            });
        }
        if r.method() == &Method::Get && r.url() == "/" {
            return Ok(if self.signed_in(r) {
                (200, super::page(), None, false)
            } else {
                login(200, "")
            });
        }
        if r.method() != &Method::Post || header(r, "Origin") != Some(self.expected_origin.as_str()) {
            return Ok(empty(403));
        }
        if r.url() == "/logout" && self.signed_in(r) {
            self.state.lock().unwrap().session = None;
            return Ok((
                303,
                String::new(),
                Some("smh_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict".into()),
                false,
            ));
        }
        let action = matches!(
            r.url(),
            "/approve"
                | "/deny"
                | "/revoke"
                | "/tokens/create"
                | "/tokens/acl"
                | "/tokens/revoke"
                | "/plugins/toggle"
        );
        if action && !self.signed_in(r) {
            return Ok(empty(403));
        }
        if !(action || r.url() == "/login" || r.url().starts_with("/login?code="))
            || header(r, "Content-Type") != Some("application/x-www-form-urlencoded")
            || !matches!(r.body_length(), Some(1..=2048))
        {
            return Ok(empty(400));
        }
        {
            let mut state = self.state.lock().unwrap();
            state
                .failures
                .retain(|t| t.elapsed() < Duration::from_secs(60));
            if !action && state.failures.len() >= 5 {
                return Ok(login(429, "Too many attempts. Try again in one minute."));
            }
        }
        let mut body = Vec::new();
        r.as_reader().take(2049).read_to_end(&mut body)?;
        if Some(body.len()) != r.body_length() {
            return Ok(empty(400));
        }
        let fields = form_urlencoded::parse(&body).collect::<std::collections::HashMap<_, _>>();
        if r.url() == "/tokens/create" {
            let Some(name) = fields.get("name") else {
                return Ok(empty(400));
            };
            let devices = fields.get("devices").map(|v| v.as_ref()).unwrap_or("");
            let plugins = fields.get("plugins").map(|v| v.as_ref()).unwrap_or("");
            let agents = fields.get("agents").map(|v| v.as_ref()).unwrap_or("");
            let Some(token) = super::mcp::create_token(name, devices, plugins, agents)? else {
                return Ok(empty(400));
            };
            let template = include_str!("login.html")
                .split("<h1>")
                .next()
                .unwrap()
                .replace("Sign in |", "Integration token |");
            return Ok((
                200,
                format!(
                    "{template}<h1>Token for {name}</h1><p>Copy this bearer token now. It will not be shown again.</p><p><code id=\"token\">{token}</code></p><a href=\"/\">Back to devices</a></main></html>"
                ),
                None,
                false,
            ));
        }
        if r.url() == "/tokens/acl" {
            let Some(name) = fields.get("name") else {
                return Ok(empty(400));
            };
            let devices = fields.get("devices").map(|v| v.as_ref()).unwrap_or("");
            let plugins = fields.get("plugins").map(|v| v.as_ref()).unwrap_or("");
            let agents = fields.get("agents").map(|v| v.as_ref());
            return Ok(
                match super::mcp::update_acl(name, devices, plugins, agents)? {
                    Some(true) => empty(303),
                    Some(false) => empty(404),
                    None => empty(400),
                },
            );
        }
        if r.url() == "/tokens/revoke" {
            let Some(name) = fields.get("name") else {
                return Ok(empty(400));
            };
            return Ok(if super::mcp::revoke_token(name)? {
                empty(303)
            } else {
                empty(404)
            });
        }
        if r.url() == "/plugins/toggle" {
            let (Some(device), Some(plugin), Some(enabled)) = (
                fields.get("device"),
                fields.get("plugin"),
                fields.get("enabled"),
            ) else {
                return Ok(empty(400));
            };
            let flag = match enabled.as_ref() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return Ok(empty(400)),
            };
            return Ok(if super::plugins::set_enabled(device, plugin, flag)? {
                empty(303)
            } else {
                empty(404)
            });
        }
        if action {
            let Some(code) = fields.get("code") else {
                return Ok(empty(400));
            };
            return Ok(if super::pair::action(r.url(), code)? {
                empty(303)
            } else {
                (
                    409,
                    "Request expired or already handled. <a href='/'>Devices</a>".into(),
                    None,
                    false,
                )
            });
        }
        let supplied = fields
            .get("password")
            .map(|v| v.as_bytes())
            .unwrap_or_default();
        // Compare fixed-size values in memory. No password or digest is persisted.
        let matches = Sha256::digest(supplied).ct_eq(&Sha256::digest(self.password.as_bytes()));
        if !bool::from(matches)
            || fields.get("user").map(|v| v.as_ref()) != Some(self.user.as_str())
        {
            self.state.lock().unwrap().failures.push(Instant::now());
            return Ok(login(401, "Check your username and password."));
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("session creation failed"))?;
        let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let cookie =
            format!("smh_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800");
        {
            let mut state = self.state.lock().unwrap();
            state.session = Some((token, Instant::now()));
            state.failures.clear();
        }
        Ok((303, String::new(), Some(cookie), false))
    }

    pub fn start_workers(mut self, server: Server, bound: SocketAddrV4) -> io::Result<()> {
        self.expected_host = bound.to_string();
        self.expected_origin = format!("{}://{bound}", "http");
        let admin = Arc::new(self);
        let server = Arc::new(server);
        let workers = std::env::var("SMH_HTTP_WORKERS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1, HTTP_WORKERS))
            .unwrap_or(HTTP_WORKERS);
        for i in 0..workers {
            let admin = Arc::clone(&admin);
            let server = Arc::clone(&server);
            std::thread::Builder::new()
                .name(format!("dashboard-{i}"))
                .spawn(move || admin.serve_loop(&server))?;
        }
        Ok(())
    }

    fn serve_loop(&self, server: &Server) {
        for mut req in server.incoming_requests() {
            let (code, body, cookie, is_json) =
                self.handle(&mut req)
                    .unwrap_or((500, String::new(), None, false));
            let mut response = Response::from_string(body).with_status_code(code);
            let content_type = if is_json {
                "Content-Type: application/json; charset=utf-8"
            } else {
                "Content-Type: text/html; charset=utf-8"
            };
            for h in [content_type,"Cache-Control: no-store","Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'","Cross-Origin-Resource-Policy: same-origin"]{
 response.add_header(h.parse::<Header>().unwrap());
 }
            if let Some(value) = cookie {
                response.add_header(Header::from_bytes("Set-Cookie", value).unwrap());
            }
            if code == 303 {
                let mut location = "Location: /".to_string();
                if let Some(c) = req
                    .url()
                    .strip_prefix("/login?code=")
                    .filter(|v| v.len() <= 10 && v.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    location.push_str(&format!("pair?code={c}"));
                }
                response.add_header(location.parse::<Header>().unwrap());
            }
            let _ = req.respond(response);
        }
    }
}
