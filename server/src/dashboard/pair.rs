use super::DB;
use ed25519_dalek::{Signature, VerifyingKey};
use rusqlite::{params, OptionalExtension};
use socket2::Socket;
use std::{
    collections::HashMap,
    io,
    net::Shutdown,
    sync::{
        atomic::{AtomicU64, Ordering},
        LazyLock, Mutex,
    },
    time::{Duration, Instant},
};

pub const RPC_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded per-device outbound RPC queue depth (2x `MAX_INFLIGHT_RPC` = 16).
/// At `MAX_RPC_BYTES` = 65,536, caps buffered request payloads at ~2 MiB per device.
pub const MAX_QUEUED_RPC: usize = 32;
const MIN_RPC_TIMEOUT_MS: u64 = 1_000;
const MAX_RPC_TIMEOUT_MS: u64 = 55_000;

fn parse_rpc_timeout(raw: Option<&str>) -> Duration {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(MIN_RPC_TIMEOUT_MS, MAX_RPC_TIMEOUT_MS)))
        .unwrap_or(RPC_TIMEOUT)
}

/// Returns the hub-side RPC timeout (defaults to `RPC_TIMEOUT` = 5s; optional
/// `SMH_RPC_TIMEOUT_MS` allows extending up to 55s, safely below the 60s `IDLE` cap).
pub fn rpc_timeout() -> Duration {
    parse_rpc_timeout(std::env::var("SMH_RPC_TIMEOUT_MS").ok().as_deref())
}

pub(crate) fn classify_rpc_wait_error(err: std::sync::mpsc::RecvTimeoutError, timeout: Duration) -> String {
    match err {
        std::sync::mpsc::RecvTimeoutError::Disconnected => {
            "device disconnected after request was sent (delivery state unknown; verify target state before retrying)".to_string()
        }
        std::sync::mpsc::RecvTimeoutError::Timeout => format!(
            "hub rpc timed out after {} ms (plugin may still be executing; delivery state unknown — verify target state before retrying)",
            timeout.as_millis()
        ),
    }
}
static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

pub struct RpcCall {
    pub id: u64,
    pub req_json: Vec<u8>,
    pub reply: std::sync::mpsc::Sender<io::Result<Vec<u8>>>,
    pub deadline: Instant,
    pub timeout: Duration,
}

impl RpcCall {
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline
    }
}

pub enum Stop {
    Blocking(Socket, std::sync::mpsc::SyncSender<RpcCall>),
    Async(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::mpsc::Sender<RpcCall>,
    ),
}

fn enqueue_rpc(stop: &Stop, call: RpcCall) -> Result<(), String> {
    match stop {
        Stop::Blocking(_, rpc_tx) => match rpc_tx.try_send(call) {
            Ok(()) => Ok(()),
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                Err("device rpc queue full (request not sent)".to_string())
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                Err("device disconnected".to_string())
            }
        },
        Stop::Async(_, rpc_tx) => match rpc_tx.try_send(call) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                Err("device rpc queue full (request not sent)".to_string())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err("device disconnected".to_string())
            }
        },
    }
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
    super::plugins::mark_offline(name);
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
            Some(Stop::Blocking(s, _)) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Some(Stop::Async(tx, _)) => {
                let _ = tx.send(());
            }
            None => {}
        }
        drop(db);
        drop(state);
        super::plugins::clear_device(value);
        super::audit::record("admin", "device_revoke", value, "ok", "device revoked");
        return Ok(true);
    }
    let Some(p) = state.pending.remove(value).filter(|p| p.valid()) else {
        return Ok(false);
    };
    let dev_name = p.name.clone();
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
        drop(state);
        crate::DEVICES
            .lock()
            .unwrap()
            .entry(p.name)
            .or_insert(false);
        super::audit::record("admin", "device_approve", &dev_name, "ok", "device paired");
    } else {
        drop(db);
        drop(state);
        super::audit::record(
            "admin",
            "device_deny",
            &dev_name,
            "denied",
            "pairing denied",
        );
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

pub fn call_device_op(name: &str, op: &str, args: serde_json::Value) -> Result<Vec<u8>, String> {
    call_device_plugin_op_for(name, None, None, op, args)
}

pub fn call_device_plugin_op_for(
    name: &str,
    plugin: Option<&str>,
    requester: Option<&str>,
    op: &str,
    args: serde_json::Value,
) -> Result<Vec<u8>, String> {
    call_device_plugin_op_with_request_id(name, plugin, requester, None, op, args)
}

pub fn call_device_plugin_op_with_request_id(
    name: &str,
    plugin: Option<&str>,
    requester: Option<&str>,
    request_id: Option<&str>,
    op: &str,
    args: serde_json::Value,
) -> Result<Vec<u8>, String> {
    let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
    let mut body = serde_json::json!({
        "id": id,
        "op": op,
        "args": args
    });
    if let Some(p) = plugin {
        body["plugin"] = serde_json::Value::String(p.to_string());
    }
    if let Some(req) = requester {
        body["requester"] = serde_json::Value::String(req.to_string());
    }
    if let Some(rid) = request_id {
        body["request_id"] = serde_json::Value::String(rid.to_string());
    }
    let req_json = serde_json::to_vec(&body).unwrap();
    let timeout = rpc_timeout();
    let deadline = Instant::now() + timeout;
    let (tx, rx) = std::sync::mpsc::channel();
    let call = RpcCall {
        id,
        req_json,
        reply: tx,
        deadline,
        timeout,
    };
    {
        let state = STATE.lock().unwrap();
        match state.active.get(name) {
            Some(stop) => enqueue_rpc(stop, call)?,
            None => return Err("device is offline or not paired".to_string()),
        }
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(e)) => Err(e.to_string()),
        Err(e) => Err(classify_rpc_wait_error(e, timeout)),
    }
}

pub fn paired_devices() -> io::Result<Vec<(String, bool)>> {
    let names = {
        let db = DB.get().unwrap().lock().unwrap();
        let mut stmt = db
            .prepare("SELECT name FROM paired ORDER BY name")
            .map_err(io::Error::other)?;
        let mut out = Vec::new();
        for row in stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(io::Error::other)?
        {
            out.push(row.map_err(io::Error::other)?);
        }
        out
    };
    let state = STATE.lock().unwrap();
    Ok(names
        .into_iter()
        .map(|n| {
            let online = state.active.contains_key(&n);
            (n, online)
        })
        .collect())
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

#[test]
fn classifies_rpc_disconnect_vs_timeout_honestly() {
    let disc = classify_rpc_wait_error(
        std::sync::mpsc::RecvTimeoutError::Disconnected,
        Duration::from_secs(5),
    );
    let tout = classify_rpc_wait_error(
        std::sync::mpsc::RecvTimeoutError::Timeout,
        Duration::from_secs(5),
    );
    assert_ne!(disc, tout);
    assert!(disc.contains("disconnected"));
    assert!(disc.contains("delivery state unknown"));
    assert!(tout.contains("timed out"));
    assert!(tout.contains("5000 ms"));
    assert!(tout.contains("may still be executing"));
    assert!(tout.contains("delivery state unknown"));
}

#[cfg(test)]
fn dummy_call(id: u64) -> (RpcCall, std::sync::mpsc::Receiver<io::Result<Vec<u8>>>) {
    let (reply, rx) = std::sync::mpsc::channel();
    (
        RpcCall {
            id,
            req_json: format!(r#"{{"id":{id}}}"#).into_bytes(),
            reply,
            deadline: Instant::now() + Duration::from_secs(5),
            timeout: Duration::from_secs(5),
        },
        rx,
    )
}

#[cfg(test)]
fn dummy_stop_socket() -> Socket {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(addr).unwrap();
    socket2::SockRef::from(&stream).try_clone().unwrap()
}

#[test]
fn blocking_bounded_queue_fails_fast_and_recovers() {
    let (tx, rx) = std::sync::mpsc::sync_channel(MAX_QUEUED_RPC);
    let stop = Stop::Blocking(dummy_stop_socket(), tx);

    for i in 1..=(MAX_QUEUED_RPC as u64) {
        let (call, _r) = dummy_call(i);
        assert!(enqueue_rpc(&stop, call).is_ok(), "slot {i} should enqueue");
    }

    let (overflow, _r) = dummy_call((MAX_QUEUED_RPC + 1) as u64);
    let err = enqueue_rpc(&stop, overflow).unwrap_err();
    assert_eq!(err, "device rpc queue full (request not sent)");
    assert!(!err.contains("delivery state unknown"));

    // Drain one slot and confirm recovery works immediately without retry logic.
    let first = rx.recv().unwrap();
    assert_eq!(first.id, 1);
    let (recovered, _r) = dummy_call(999);
    assert!(enqueue_rpc(&stop, recovered).is_ok());

    // Dropping receiver reports disconnected honestly.
    drop(rx);
    let (after_drop, _r) = dummy_call(1000);
    assert_eq!(enqueue_rpc(&stop, after_drop).unwrap_err(), "device disconnected");
}

#[test]
fn async_bounded_queue_fails_fast_and_recovers() {
    let (cancel_tx, _cancel_rx) = tokio::sync::oneshot::channel();
    let (tx, mut rx) = tokio::sync::mpsc::channel(MAX_QUEUED_RPC);
    let stop = Stop::Async(cancel_tx, tx);

    for i in 1..=(MAX_QUEUED_RPC as u64) {
        let (call, _r) = dummy_call(i);
        assert!(enqueue_rpc(&stop, call).is_ok(), "slot {i} should enqueue");
    }

    let (overflow, _r) = dummy_call((MAX_QUEUED_RPC + 1) as u64);
    let err = enqueue_rpc(&stop, overflow).unwrap_err();
    assert_eq!(err, "device rpc queue full (request not sent)");
    assert!(!err.contains("delivery state unknown"));

    let first = rx.try_recv().unwrap();
    assert_eq!(first.id, 1);
    let (recovered, _r) = dummy_call(999);
    assert!(enqueue_rpc(&stop, recovered).is_ok());

    drop(rx);
    let (after_drop, _r) = dummy_call(1000);
    assert_eq!(enqueue_rpc(&stop, after_drop).unwrap_err(), "device disconnected");
}

#[test]
fn concurrent_callers_on_stalled_bounded_queue_never_block_or_overfill() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let (tx, rx) = std::sync::mpsc::sync_channel(MAX_QUEUED_RPC);
    let stop = Arc::new(Stop::Blocking(dummy_stop_socket(), tx));
    let ok_count = Arc::new(AtomicUsize::new(0));
    let full_count = Arc::new(AtomicUsize::new(0));

    let threads: Vec<_> = (0..8)
        .map(|t| {
            let stop = Arc::clone(&stop);
            let ok_count = Arc::clone(&ok_count);
            let full_count = Arc::clone(&full_count);
            std::thread::spawn(move || {
                for j in 0..8 {
                    let (call, _r) = dummy_call((t * 100 + j + 1) as u64);
                    match enqueue_rpc(&stop, call) {
                        Ok(()) => {
                            ok_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) if e == "device rpc queue full (request not sent)" => {
                            full_count.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) => panic!("unexpected error: {e}"),
                    }
                }
            })
        })
        .collect();

    for th in threads {
        th.join().unwrap();
    }

    assert_eq!(ok_count.load(Ordering::Relaxed), MAX_QUEUED_RPC);
    assert_eq!(full_count.load(Ordering::Relaxed), 64 - MAX_QUEUED_RPC);

    // Confirm all queued items can be drained cleanly and queue accepts new calls again.
    let mut drained = 0;
    while rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, MAX_QUEUED_RPC);
    let (after_drain, _r) = dummy_call(2000);
    assert!(enqueue_rpc(&stop, after_drain).is_ok());
}

#[test]
fn parses_and_clamps_rpc_timeout_hierarchy() {
    assert_eq!(parse_rpc_timeout(None), RPC_TIMEOUT);
    assert_eq!(parse_rpc_timeout(Some("bad")), RPC_TIMEOUT);
    assert_eq!(
        parse_rpc_timeout(Some("10")),
        Duration::from_millis(MIN_RPC_TIMEOUT_MS)
    );
    assert_eq!(
        parse_rpc_timeout(Some("999999")),
        Duration::from_millis(MAX_RPC_TIMEOUT_MS)
    );
    assert_eq!(
        parse_rpc_timeout(Some(" 35000 ")),
        Duration::from_millis(35_000)
    );
    // Hub max RPC timeout must stay strictly below the server IDLE cap (60s).
    const { assert!(MAX_RPC_TIMEOUT_MS < 60_000) };
}
