//! Local TCP connectivity prototype. The wire format is provisional.

use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const HELLO: &[u8; 6] = b"HELLO\n";
const ACK: &[u8; 3] = b"OK\n";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RPC_BYTES: usize = 65_536;

mod plugins;
mod tls;
mod ws;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tls,
    Ws,
}

pub(crate) trait ClientStream: Read + Write {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()>;
}

impl ClientStream for TcpStream {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
}

impl ClientStream for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.get_ref().set_read_timeout(dur)
    }
}

fn retryable(kind: io::ErrorKind) -> bool {
    use io::ErrorKind::*;
    matches!(
        kind,
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | NotConnected
            | BrokenPipe
            | TimedOut
            | WouldBlock
            | UnexpectedEof
            | NetworkUnreachable
            | HostUnreachable
            | NetworkDown
            | Interrupted
    )
}

fn delay(attempt: u32, seed: u64) -> Duration {
    let ceiling = 1000u64 << attempt.min(5);
    Duration::from_millis(ceiling / 2 + seed % (ceiling / 2 + 1))
}

fn exchange(
    address: SocketAddr,
    device: Option<&str>,
    hub_fingerprint: Option<&str>,
    transport: Transport,
    registry: &mut plugins::PluginRegistry,
) -> io::Result<()> {
    use std::hash::BuildHasher;
    let jitter = std::collections::hash_map::RandomState::new();
    let mut attempt = 0u32;
    loop {
        match session(
            address,
            device,
            hub_fingerprint,
            transport,
            registry,
            &mut attempt,
        ) {
            Err(e) if device.is_some() && retryable(e.kind()) => {
                let wait = delay(attempt, jitter.hash_one(attempt));
                attempt = attempt.saturating_add(1);
                eprintln!(
                    "OFFLINE {address} ({e}) retry {attempt} in {} ms",
                    wait.as_millis()
                );
                std::thread::sleep(wait);
            }
            result => return result,
        }
    }
}

fn session(
    address: SocketAddr,
    device: Option<&str>,
    hub_fingerprint: Option<&str>,
    transport: Transport,
    registry: &mut plugins::PluginRegistry,
    attempt: &mut u32,
) -> io::Result<()> {
    if let Some(id) = device {
        if id.is_empty()
            || id.len() > 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected 1-32 ASCII letters, digits, - or _",
            ));
        }
    }
    let expected_hub = if device.is_some() || hub_fingerprint.is_some() {
        tls::resolve_expected(address, hub_fingerprint)?
    } else {
        None
    };
    if !address.ip().is_loopback() && expected_hub.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback connections require TLS (--hub-fingerprint or pinned hub identity)",
        ));
    }
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    println!("CONNECTED {address}");
    if let Some((fp, should_pin)) = expected_hub {
        let mut tls_stream = tls::connect(stream, address, fp)?;
        if should_pin {
            tls::save_pinned(address, fp)?;
        }
        if transport == Transport::Ws {
            let mut ws_stream = ws::WsClientStream::upgrade(tls_stream, &address.to_string())?;
            return session_io(&mut ws_stream, address, device, Some(fp), registry, attempt);
        }
        return session_io(
            &mut tls_stream,
            address,
            device,
            Some(fp),
            registry,
            attempt,
        );
    }
    if transport == Transport::Ws {
        let mut ws_stream = ws::WsClientStream::upgrade(stream, &address.to_string())?;
        return session_io(&mut ws_stream, address, device, None, registry, attempt);
    }
    session_io(&mut stream, address, device, None, registry, attempt)
}

fn session_io<S: ClientStream>(
    stream: &mut S,
    address: SocketAddr,
    device: Option<&str>,
    hub_fp: Option<[u8; 32]>,
    registry: &mut plugins::PluginRegistry,
    attempt: &mut u32,
) -> io::Result<()> {
    if let Some(id) = device {
        let mut frame = [0; 38];
        frame[..6].copy_from_slice(b"DEVICE");
        frame[6..6 + id.len()].copy_from_slice(id.as_bytes());
        stream.write_all(&frame)?;
        println!("Registering {id}");
    } else {
        stream.write_all(HELLO)?;
        println!("HELLO sent");
    }
    let mut response = [0; ACK.len()];
    stream.read_exact(&mut response)?;
    if let Some(id) = device {
        if &response == b"ID\n" {
            authenticate(stream, address, id, hub_fp, &mut response)?;
        }
    }
    if device.is_some() && &response == b"NO\n" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "registration rejected; check for a duplicate device ID or a full registry",
        ));
    }
    if &response != ACK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid acknowledgement",
        ));
    }
    println!("OK received");
    if let Some(id) = device {
        if hub_fp.is_none() {
            let mut first = true;
            loop {
                stream.write_all(b"PING\n")?;
                let mut pong = [0; 5];
                stream.read_exact(&mut pong)?;
                if &pong != b"PONG\n" {
                    return Err(io::Error::other("invalid heartbeat"));
                }
                if first {
                    println!("ONLINE {id}");
                    first = false;
                }
                *attempt = 0;
                std::thread::sleep(Duration::from_secs(10));
            }
        }
        stream.set_read_timeout_opt(Some(Duration::from_millis(200)))?;
        let mut first = true;
        let mut ping_sent: Option<std::time::Instant> = None;
        let mut last_ping = std::time::Instant::now() - Duration::from_secs(10);
        let mut hdr = [0u8; 5];
        let mut used = 0usize;
        loop {
            if ping_sent.is_none() && last_ping.elapsed() >= Duration::from_secs(10) {
                stream.write_all(b"PING\n")?;
                stream.flush()?;
                ping_sent = Some(std::time::Instant::now());
                last_ping = std::time::Instant::now();
            }
            if let Some(sent) = ping_sent {
                if sent.elapsed() >= IO_TIMEOUT {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "heartbeat timed out",
                    ));
                }
            }
            match stream.read(&mut hdr[used..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hub closed connection",
                    ));
                }
                Ok(n) => used += n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue
                }
                Err(e) => return Err(e),
            }
            if used < hdr.len() {
                continue;
            }
            used = 0;
            if &hdr == b"PONG\n" {
                ping_sent = None;
                if first {
                    println!("ONLINE {id}");
                    io::stdout().flush()?;
                    first = false;
                }
                *attempt = 0;
            } else if &hdr == b"CALL\n" {
                stream.set_read_timeout_opt(Some(IO_TIMEOUT))?;
                let mut len_buf = [0u8; 4];
                stream.read_exact(&mut len_buf)?;
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 || len > MAX_RPC_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid rpc payload length",
                    ));
                }
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload)?;
                let resp = registry.handle_request(&payload);
                stream.write_all(b"RESP\n")?;
                stream.write_all(&(resp.len() as u32).to_be_bytes())?;
                stream.write_all(&resp)?;
                stream.flush()?;
                stream.set_read_timeout_opt(Some(Duration::from_millis(200)))?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected frame from hub",
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn key_dir() -> io::Result<std::path::PathBuf> {
    env::var_os("SMH_KEY_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            env::var_os(if cfg!(windows) {
                "LOCALAPPDATA"
            } else {
                "HOME"
            })
            .map(|p| std::path::PathBuf::from(p).join(".smh").join("keys"))
        })
        .ok_or_else(|| io::Error::other("no key directory"))
}

fn device_key(address: SocketAddr, id: &str) -> io::Result<ed25519_dalek::SigningKey> {
    use std::fs;
    let base = key_dir()?;
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.recursive(true).create(&base)?;
    let label = format!("{address}/{id}");
    let file: String = label.bytes().map(|b| format!("{b:02x}")).collect();
    let path = base.join(format!("{file}.key"));
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut seed = [0; 32];
    match opts.write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            getrandom::fill(&mut seed)
                .map_err(|_| io::Error::other("random source unavailable"))?;
            f.write_all(&seed)?;
            f.sync_all()?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut f = fs::File::open(path)?;
            if f.metadata()?.len() != 32 {
                return Err(io::Error::other("invalid device key file"));
            }
            f.read_exact(&mut seed)?;
        }
        Err(e) => return Err(e),
    }
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn authenticate<S: Read + Write>(
    stream: &mut S,
    address: SocketAddr,
    id: &str,
    hub_fp: Option<[u8; 32]>,
    response: &mut [u8; 3],
) -> io::Result<()> {
    use ed25519_dalek::Signer;
    let fp = hub_fp.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hub requires TLS; pass --hub-fingerprint <sha256-hex>",
        )
    })?;
    let key = device_key(address, id)?;
    let mut nonce = [0; 35];
    nonce[..3].copy_from_slice(response);
    stream.read_exact(&mut nonce[3..])?;
    let mut raw = [0; 32];
    raw[..id.len()].copy_from_slice(id.as_bytes());
    let msg = [b"SMH tls v1".as_slice(), &fp, &raw, &nonce].concat();
    stream.write_all(key.verifying_key().as_bytes())?;
    stream.write_all(&key.sign(&msg).to_bytes())?;
    stream.read_exact(response)?;
    if response == b"PC\n" {
        let mut bytes = [0; 10];
        stream.read_exact(&mut bytes)?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(io::Error::other("invalid pairing code"));
        }
        let code = std::str::from_utf8(&bytes).unwrap();
        println!("PAIR {code}\nhttp://127.0.0.1:8787/pair?code={code}\nVerify the code before approving. Expires in five minutes.");
        io::stdout().flush()?;
        loop {
            std::thread::sleep(Duration::from_secs(1));
            stream.write_all(b"?")?;
            stream.read_exact(&mut response[..1])?;
            if response[0] != b'.' {
                stream.read_exact(&mut response[1..])?;
                break;
            }
        }
    }
    if response == b"NO\n" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pairing denied, expired or device identity already in use",
        ));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-client [address:port] [device-id] [--hub-fingerprint <sha256-hex>] [--allow-dir <path>] [--disable-plugin <name>] [--transport <tls|ws>]",
        )
    };
    let mut args = env::args().skip(1);
    let mut addr = None;
    let mut device = None;
    let mut hub_fp = env::var("SMH_HUB_FINGERPRINT")
        .ok()
        .filter(|v| !v.is_empty());
    let mut allow_dir = env::var_os("SMH_ALLOW_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let mut transport = match env::var("SMH_TRANSPORT").ok().as_deref() {
        None | Some("") | Some("tls") => Transport::Tls,
        Some("ws") | Some("wss") => Transport::Ws,
        _ => return Err(usage()),
    };
    let mut disabled_plugins: Vec<String> = env::var("SMH_DISABLE_PLUGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    while let Some(arg) = args.next() {
        if arg == "--hub-fingerprint" {
            hub_fp = Some(args.next().ok_or_else(usage)?);
        } else if let Some(val) = arg.strip_prefix("--hub-fingerprint=") {
            hub_fp = Some(val.to_string());
        } else if arg == "--allow-dir" {
            allow_dir = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?));
        } else if let Some(val) = arg.strip_prefix("--allow-dir=") {
            allow_dir = Some(std::path::PathBuf::from(val));
        } else if arg == "--disable-plugin" {
            disabled_plugins.push(args.next().ok_or_else(usage)?);
        } else if let Some(val) = arg.strip_prefix("--disable-plugin=") {
            disabled_plugins.push(val.to_string());
        } else if arg == "--transport" {
            transport = match args.next().ok_or_else(usage)?.as_str() {
                "tls" => Transport::Tls,
                "ws" | "wss" => Transport::Ws,
                _ => return Err(usage()),
            };
        } else if let Some(val) = arg.strip_prefix("--transport=") {
            transport = match val {
                "tls" => Transport::Tls,
                "ws" | "wss" => Transport::Ws,
                _ => return Err(usage()),
            };
        } else if arg.starts_with('-') {
            return Err(usage());
        } else if addr.is_none() {
            addr = Some(
                arg.parse::<SocketAddr>()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            );
        } else if device.is_none() {
            device = Some(arg);
        } else {
            return Err(usage());
        }
    }
    let allow_root = match allow_dir {
        Some(p) => Some(plugins::files::validate_root(&p)?),
        None => None,
    };
    let mut registry = plugins::PluginRegistry::new();
    registry.register(Box::new(plugins::files::FilesPlugin::new(allow_root)), true);
    registry.register(Box::new(plugins::sysinfo::SysinfoPlugin::new()), true);
    for name in &disabled_plugins {
        registry
            .set_local_enabled(name, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let address = addr.unwrap_or(([127, 0, 0, 1], 7878).into());
    exchange(
        address,
        device.as_deref(),
        hub_fp.as_deref(),
        transport,
        &mut registry,
    )?;
    println!("DISCONNECTED");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn test_exchange(response: &'static [u8]) -> io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
            let mut greeting = [0; HELLO.len()];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(&greeting, HELLO);
            stream.write_all(response).unwrap();
        });
        let mut registry = plugins::PluginRegistry::new();
        let result = exchange(address, None, None, Transport::Tls, &mut registry);
        server.join().unwrap();
        result
    }

    #[test]
    fn accepts_acknowledgement() {
        test_exchange(ACK).unwrap();
    }

    #[test]
    fn rejects_invalid_acknowledgement() {
        assert_eq!(
            test_exchange(b"NO\n").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_non_loopback_address() {
        let mut registry = plugins::PluginRegistry::new();
        assert_eq!(
            exchange(
                "192.0.2.1:7878".parse().unwrap(),
                None,
                None,
                Transport::Tls,
                &mut registry
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn bounded_backoff() {
        for n in [0, 1, 2, 3, 4, 5, 6, u32::MAX] {
            let max = Duration::from_secs(1 << n.min(5));
            assert_eq!(delay(n, 0), max / 2);
            assert_eq!(delay(n, max.as_millis() as u64 / 2), max);
        }
    }
    #[test]
    fn retry_policy() {
        use io::ErrorKind::*;
        for kind in [UnexpectedEof, ConnectionReset, ConnectionRefused, TimedOut] {
            assert!(retryable(kind));
        }
        for kind in [InvalidInput, PermissionDenied, InvalidData] {
            assert!(!retryable(kind));
        }
        let mut registry = plugins::PluginRegistry::new();
        assert_eq!(
            exchange(
                "127.0.0.1:0".parse().unwrap(),
                Some("bad name"),
                None,
                Transport::Tls,
                &mut registry
            )
            .unwrap_err()
            .kind(),
            InvalidInput
        );
    }
}
