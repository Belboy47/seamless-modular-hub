use super::DB;
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, OptionalExtension};
use socket2::Socket;
use std::{
    collections::HashMap,
    io,
    net::Shutdown,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

pub enum Stop {
    Blocking(Socket),
    Async(tokio::sync::oneshot::Sender<()>),
}
struct Request {
    name: String,
    key: [u8; 32],
    start: Instant,
}
impl Request {
    fn valid(&self) -> bool {
        self.start.elapsed() < Duration::from_secs(300)
    }
}
#[derive(Default)]
struct State {
    pending: HashMap<String, Request>,
    active: HashMap<String, Stop>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);

pub fn enabled() -> bool {
    DB.get().is_some()
}
pub fn challenge() -> io::Result<[u8; 35]> {
    let mut buf = [0; 35];
    buf[..3].copy_from_slice(b"ID\n");
    getrandom::fill(&mut buf[3..]).map_err(|_| io::Error::other("random source unavailable"))?;
    Ok(buf)
}
fn stored(name: &str) -> io::Result<Option<Vec<u8>>> {
    DB.get()
        .unwrap()
        .lock()
        .unwrap()
        .query_row("SELECT pub FROM paired WHERE name=?1", [name], |row| {
            row.get(0)
        })
        .optional()
        .map_err(io::Error::other)
}
pub struct Proof {
    name: String,
    key: [u8; 32],
    code: Option<String>,
}
impl Drop for Proof {
    fn drop(&mut self) {
        if let Some(c) = &self.code {
            STATE.lock().unwrap().pending.remove(c);
        }
    }
}
impl Proof {
    pub fn verify(raw: [u8; 32], nonce: [u8; 35], reply: [u8; 96]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::PermissionDenied, "invalid device proof");
        let name = std::str::from_utf8(&raw)
            .map_err(|_| invalid())?
            .trim_end_matches('\0');
        if !crate::valid_id(name) {
            return Err(invalid());
        }
        let key = reply[..32].try_into().unwrap();
        let hub_fp =
            crate::tls::fingerprint().ok_or_else(|| io::Error::other("hub tls not initialized"))?;
        let msg = [b"SMH tls v1".as_slice(), &hub_fp, &raw, &nonce].concat();
        VerifyingKey::from_bytes(&key)
            .map_err(|_| invalid())?
            .verify_strict(
                &msg,
                &Signature::from_slice(&reply[32..]).map_err(|_| invalid())?,
            )
            .map_err(|_| invalid())?;
        let mut state = STATE.lock().unwrap();
        let mut proof = Self {
            name: name.into(),
            key,
            code: None,
        };
        if let Some(existing) = stored(name)? {
            if existing != key {
                return Err(invalid());
            }
            return Ok(proof);
        }
        if state.pending.len() >= 64 || state.pending.values().any(|p| p.name == name && p.valid())
        {
            return Err(invalid());
        }
        let mut bytes = [0; 5];
        getrandom::fill(&mut bytes).map_err(|_| io::Error::other("random source unavailable"))?;
        let code: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
        if state.pending.contains_key(&code) {
            return Err(invalid());
        }
        state.pending.insert(
            code.clone(),
            Request {
                name: name.into(),
                key,
                start: Instant::now(),
            },
        );
        proof.code = Some(code);
        Ok(proof)
    }
    pub fn notice(&self) -> Option<String> {
        self.code.as_ref().map(|c| format!("PC\n{c}"))
    }
    pub fn waiting(&self) -> bool {
        self.code.as_ref().is_some_and(|c| {
            STATE
                .lock()
                .unwrap()
                .pending
                .get(c)
                .is_some_and(Request::valid)
        })
    }
    pub fn attach(&self, socket: Stop, id: [u8; 32]) -> io::Result<crate::Device> {
        let mut state = STATE.lock().unwrap();
        if stored(&self.name)?.as_deref() != Some(&self.key[..]) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pairing expired or denied",
            ));
        }
        let device = crate::register(id)?;
        state.active.insert(self.name.clone(), socket);
        Ok(device)
    }
}
pub fn disconnect(name: &str) {
    STATE.lock().unwrap().active.remove(name);
}
pub fn review(code: &str) -> Option<String> {
    let state = STATE.lock().unwrap();
    let p = state.pending.get(code).filter(|p| p.valid())?;
    Some(format!(
        r#"<h1>Pair {0}?</h1><p>Check that this code matches the one on your device.</p><h2>{code}</h2><form method="post"><input type="hidden" name="code" value="{code}"><button formaction="/approve">Approve device</button> <button formaction="/deny">Deny</button></form>"#,
        p.name
    ))
}
pub fn action(path: &str, value: &str) -> io::Result<bool> {
    let mut state = STATE.lock().unwrap();
    let mut db = DB.get().unwrap().lock().unwrap();
    if path == "/revoke" {
        if db
            .execute("DELETE FROM paired WHERE name=?1", [value])
            .map_err(io::Error::other)?
            == 0
        {
            return Ok(false);
        }
        match state.active.remove(value) {
            Some(Stop::Blocking(s)) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Some(Stop::Async(tx)) => {
                let _ = tx.send(());
            }
            None => {}
        }
        return Ok(true);
    }
    let Some(p) = state.pending.remove(value).filter(|p| p.valid()) else {
        return Ok(false);
    };
    if path == "/approve" {
        if db
            .query_row(
                "SELECT count(*) FROM devices WHERE name<>?1",
                [&p.name],
                |row| row.get::<_, usize>(0),
            )
            .map_err(io::Error::other)?
            >= 4096
        {
            return Ok(false);
        }
        let tx = db.transaction().map_err(io::Error::other)?;
        tx.execute("INSERT OR IGNORE INTO devices(name) VALUES(?1)", [&p.name])
            .map_err(io::Error::other)?;
        tx.execute(
            "INSERT INTO paired(name,pub) VALUES (?1,?2)",
            params![p.name, p.key],
        )
        .map_err(io::Error::other)?;
        tx.commit().map_err(io::Error::other)?;
        drop(db);
        crate::DEVICES
            .lock()
            .unwrap()
            .entry(p.name)
            .or_insert(false);
    }
    Ok(true)
}
pub fn control(name: &str) -> String {
    if matches!(stored(name), Ok(Some(_))) {
        format!(
            r#"<form method="post" action="/revoke"><button name="code" value="{name}">Revoke</button></form>"#
        )
    } else {
        "Unpaired".into()
    }
}

pub fn active(name: &str) -> bool {
    STATE.lock().unwrap().active.contains_key(name)
}

#[test]
fn expired_requests_cannot_be_reviewed() {
    let request = Request {
        name: "expired".into(),
        key: [0; 32],
        start: Instant::now() - Duration::from_secs(301),
    };
    assert!(!request.valid());
}
