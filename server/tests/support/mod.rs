use ed25519_dalek::{Signer, SigningKey};
use rusqlite::{params, Connection};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    StreamOwned,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};

pub const CALL: &[u8; 5] = b"CALL\n";
pub const RESP: &[u8; 5] = b"RESP\n";

/// Exclusively creates a fresh temp directory with a CSPRNG random suffix (`getrandom`).
/// Never deletes pre-existing directories; removes only the directory created by this guard.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd).expect("random source available");
            let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
            let dir = base.join(format!("smh-test-{label}-{}-{hex}", std::process::id()));
            match fs::create_dir(&dir) {
                Ok(()) => return Self(dir),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to create exclusive temp dir {}: {e}", dir.display()),
            }
        }
        panic!("exhausted attempts creating exclusive temp dir");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct StartedServer {
    pub _guard: ServerGuard,
    pub listen_addr: String,
    pub dash_addr: String,
    pub hub_fp: [u8; 32],
}

pub fn spawn_test_server(
    cwd: &Path,
    mode: &str,
    rpc_timeout_ms: &str,
    startup_timeout: Duration,
) -> StartedServer {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_smh-server"));
    cmd.current_dir(cwd)
        .arg("127.0.0.1:0")
        .arg("--dashboard")
        .arg("--no-metrics")
        .env("SMH_DASHBOARD_ADDR", "127.0.0.1:0")
        .env("SMH_ADMIN_USER", "testadmin")
        .env("SMH_ADMIN_PASSWORD", "synthetic-test-password-only-12345")
        .env("SMH_RPC_TIMEOUT_MS", rpc_timeout_ms)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if mode == "threaded" {
        cmd.arg("--threaded");
    }
    let mut child = cmd.spawn().expect("spawn smh-server");
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(l) => {
                    if tx.send(l).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let guard = ServerGuard(child);
    let deadline = Instant::now() + startup_timeout;
    let mut listen_addr = String::new();
    let mut dash_addr = String::new();
    let mut hub_fp_hex = String::new();
    while listen_addr.is_empty() || dash_addr.is_empty() || hub_fp_hex.is_empty() {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for smh-server startup ({mode})");
        let line = rx
            .recv_timeout(rem)
            .unwrap_or_else(|_| panic!("smh-server exited or timed out during startup ({mode})"));
        let t = line.trim();
        if let Some(v) = t.strip_prefix("LISTENING ") {
            listen_addr = v.to_string();
        } else if let Some(v) = t.strip_prefix("DASHBOARD_LISTENING ") {
            dash_addr = v.to_string();
        } else if let Some(v) = t.strip_prefix("HUB_FINGERPRINT ") {
            hub_fp_hex = v.to_string();
        }
    }
    StartedServer {
        _guard: guard,
        listen_addr,
        dash_addr,
        hub_fp: parse_fp(&hub_fp_hex),
    }
}

#[derive(Debug)]
struct PinnedFpVerifier {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedFpVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if actual == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn parse_fp(hex: &str) -> [u8; 32] {
    let clean: String = hex.chars().filter(|c| *c != ':').collect();
    assert_eq!(clean.len(), 64, "expected 64 hex chars for hub fingerprint");
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

pub fn seed_db(dir: &Path, device: &str, pub_key: &[u8; 32], token: &str) {
    let db = Connection::open(dir.join("smh.sqlite3")).unwrap();
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS devices(name TEXT PRIMARY KEY NOT NULL);
         CREATE TABLE IF NOT EXISTS paired(name TEXT PRIMARY KEY NOT NULL, pub BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS integrations(name TEXT PRIMARY KEY NOT NULL, token_hash BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS integration_acls(
             name TEXT PRIMARY KEY NOT NULL,
             allowed_devices TEXT NOT NULL DEFAULT '',
             allowed_plugins TEXT NOT NULL DEFAULT '',
             allowed_agents TEXT NOT NULL DEFAULT ''
         );",
    )
    .unwrap();
    db.execute("INSERT INTO devices(name) VALUES(?1)", [device])
        .unwrap();
    db.execute(
        "INSERT INTO paired(name, pub) VALUES(?1, ?2)",
        params![device, &pub_key[..]],
    )
    .unwrap();
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    db.execute(
        "INSERT INTO integrations(name, token_hash) VALUES(?1, ?2)",
        params!["synthetic-int", &hash[..]],
    )
    .unwrap();
    db.execute(
        "INSERT INTO integration_acls(name, allowed_devices, allowed_plugins, allowed_agents)
         VALUES(?1, ?2, ?3, ?4)",
        params!["synthetic-int", device, "*", ""],
    )
    .unwrap();
}

pub fn handshake_tls_device(
    addr: &str,
    fp: [u8; 32],
    device: &str,
    signing: &SigningKey,
) -> (StreamOwned<ClientConnection, TcpStream>, [u8; 3]) {
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedFpVerifier {
            expected: fp,
            provider,
        }))
        .with_no_client_auth();
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let conn = ClientConnection::new(Arc::new(cfg), server_name).unwrap();
    let mut tls = StreamOwned::new(conn, tcp);

    let mut raw_id = [0u8; 32];
    raw_id[..device.len()].copy_from_slice(device.as_bytes());
    let mut greet = [0u8; 38];
    greet[..6].copy_from_slice(b"DEVICE");
    greet[6..].copy_from_slice(&raw_id);
    tls.write_all(&greet).unwrap();
    tls.flush().unwrap();

    let mut nonce = [0u8; 35];
    tls.read_exact(&mut nonce).unwrap();
    assert_eq!(&nonce[..3], b"ID\n");

    let msg = [b"SMH tls v1".as_slice(), &fp, &raw_id, &nonce].concat();
    let sig = signing.sign(&msg);
    let mut reply = [0u8; 96];
    reply[..32].copy_from_slice(signing.verifying_key().as_bytes());
    reply[32..].copy_from_slice(&sig.to_bytes());
    tls.write_all(&reply).unwrap();
    tls.flush().unwrap();

    let mut ack = [0u8; 3];
    tls.read_exact(&mut ack).unwrap();
    (tls, ack)
}

pub fn read_call_frame<R: Read>(stream: &mut R) -> std::io::Result<serde_json::Value> {
    let mut tag = [0u8; 5];
    stream.read_exact(&mut tag)?;
    assert_eq!(&tag, CALL, "expected CALL frame");
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok(serde_json::from_slice(&payload).unwrap())
}

pub fn write_resp_frame<W: Write>(stream: &mut W, id: u64, ok: bool, result: serde_json::Value) {
    let body = serde_json::to_vec(&json!({ "id": id, "ok": ok, "result": result })).unwrap();
    stream.write_all(RESP).unwrap();
    stream.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
}

/// Reads CALL frames until `op == "device_info"`, replying cleanly to any initial
/// hub `spawn_sync` frame (e.g. `list_plugins`).
pub fn read_device_info_call<S: Read + Write>(stream: &mut S) -> serde_json::Value {
    loop {
        let frame = read_call_frame(stream).unwrap();
        if frame["op"].as_str() == Some("device_info") {
            return frame;
        }
        let id = frame["id"].as_u64().unwrap();
        write_resp_frame(stream, id, true, json!({ "plugins": [] }));
    }
}

pub fn mcp_device_info(dash_addr: &str, token: &str, device: &str, rpc_id: u64) -> serde_json::Value {
    let body = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": rpc_id,
        "method": "tools/call",
        "params": {
            "name": "device_info",
            "arguments": { "device": device }
        }
    }))
    .unwrap();
    let req = format!(
        "POST /mcp HTTP/1.1\r\n\
         Host: {dash_addr}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let mut tcp = TcpStream::connect(dash_addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(req.as_bytes()).unwrap();
    tcp.flush().unwrap();
    let mut raw = String::new();
    tcp.read_to_string(&mut raw).unwrap();
    let (_, json_body) = raw.split_once("\r\n\r\n").expect("HTTP response body");
    serde_json::from_str(json_body).unwrap()
}
