use sha2::{Digest, Sha256};
use std::{
    io::{self, Read},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tiny_http::{Header, Method, Request, Response, Server};

pub struct Admin {
    user: String,
    password: String,
    session: Option<(String, Instant)>,
    failures: Vec<Instant>,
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
            session: None,
            failures: vec![],
        })
    }

    fn signed_in(&self, r: &Request) -> bool {
        let Some((token, start)) = &self.session else {
            return false;
        };
        start.elapsed() < Duration::from_secs(28800)
            && header(r, "Cookie")
                .unwrap_or("")
                .split(';')
                .filter_map(|s| s.trim().strip_prefix("smh_session="))
                .any(|v| bool::from(token.as_bytes().ct_eq(v.as_bytes())))
    }

    fn handle(&mut self, r: &mut Request) -> io::Result<(u16, String, Option<String>)> {
        let empty = |code| (code, String::new(), None);
        if header(r, "Host") != Some("127.0.0.1:8787") {
            return Ok(empty(404));
        }
        let login = |code, msg: &str| {
            (
                code,
                include_str!("login.html").replace("@message", msg),
                None,
            )
        };
        if r.method() == &Method::Get && r.url() == "/" {
            return Ok(if self.signed_in(r) {
                (200, super::page(), None)
            } else {
                login(200, "")
            });
        }
        if r.method() != &Method::Post || header(r, "Origin") != Some("http://127.0.0.1:8787") {
            return Ok(empty(403));
        }
        if r.url() == "/logout" && self.signed_in(r) {
            self.session = None;
            return Ok((
                303,
                String::new(),
                Some("smh_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict".into()),
            ));
        }
        if r.url() != "/login"
            || header(r, "Content-Type") != Some("application/x-www-form-urlencoded")
            || !matches!(r.body_length(), Some(1..=2048))
        {
            return Ok(empty(400));
        }
        self.failures
            .retain(|t| t.elapsed() < Duration::from_secs(60));
        if self.failures.len() >= 5 {
            return Ok(login(429, "Too many attempts. Try again in one minute."));
        }
        let mut body = Vec::new();
        r.as_reader().take(2049).read_to_end(&mut body)?;
        if Some(body.len()) != r.body_length() {
            return Ok(empty(400));
        }
        let fields = form_urlencoded::parse(&body).collect::<std::collections::HashMap<_, _>>();
        let supplied = fields
            .get("password")
            .map(|v| v.as_bytes())
            .unwrap_or_default();
        // Compare fixed-size values in memory. No password or digest is persisted.
        let matches = Sha256::digest(supplied).ct_eq(&Sha256::digest(self.password.as_bytes()));
        if !bool::from(matches)
            || fields.get("user").map(|v| v.as_ref()) != Some(self.user.as_str())
        {
            self.failures.push(Instant::now());
            return Ok(login(401, "Check your username and password."));
        }
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| io::Error::other("session creation failed"))?;
        let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let cookie =
            format!("smh_session={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800");
        self.session = Some((token, Instant::now()));
        self.failures.clear();
        Ok((303, String::new(), Some(cookie)))
    }

    pub fn serve(mut self, server: Server) {
        for mut req in server.incoming_requests() {
            let (code, body, cookie) = self.handle(&mut req).unwrap_or((500, String::new(), None));
            let mut response = Response::from_string(body).with_status_code(code);
            for h in ["Content-Type: text/html; charset=utf-8","Cache-Control: no-store","Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'","Cross-Origin-Resource-Policy: same-origin"]{
 response.add_header(h.parse::<Header>().unwrap());
 }
            if let Some(value) = cookie {
                response.add_header(Header::from_bytes("Set-Cookie", value).unwrap());
                response.add_header("Location: /".parse::<Header>().unwrap());
            }
            let _ = req.respond(response);
        }
    }
}
