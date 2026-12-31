//! Local TCP connectivity prototype. The wire format is provisional.

use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

const HELLO: &[u8; 6] = b"HELLO\n";
const ACK: &[u8; 3] = b"OK\n";
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RPC_BYTES: usize = 65_536;

mod plugins;
mod tls;
#[cfg(not(feature = "ws-tungstenite"))]
mod ws;
#[cfg(feature = "ws-tungstenite")]
#[path = "ws_tungstenite.rs"]
mod ws;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tls,
    Ws,
}

#[derive(Clone, Copy)]
struct ConnectOpts<'a> {
    hub_fingerprint: Option<&'a str>,
    ca_cert: Option<&'a Path>,
    webpki: bool,
    sni: Option<&'a str>,
    transport: Transport,
}

fn resolve_endpoint(raw: &str) -> io::Result<(SocketAddr, Option<String>)> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok((addr, None));
    }
    let normalized = if trimmed.contains(':') {
        trimmed.to_string()
    } else if !trimmed.is_empty() {
        format!("{trimmed}:443")
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected host[:port] address, got '{raw}'"),
        ));
    };
    let Some((host, _port)) = normalized.rsplit_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected host:port address, got '{raw}'"),
        ));
    };
    let mut addrs = normalized.to_socket_addrs().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("failed to resolve '{normalized}': {e}"),
        )
    })?;
    let addr = addrs.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no addresses resolved for '{normalized}'"),
        )
    })?;
    let clean_host = host.trim_matches(|c| c == '[' || c == ']');
    Ok((addr, Some(clean_host.to_string())))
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

fn record_rpc_response_sent(
    ping_sent: &mut Option<std::time::Instant>,
    last_ping: &mut std::time::Instant,
    now: std::time::Instant,
) {
    // Flushing a valid RESP proves outbound link liveness and refreshes the hub's
    // idle timer; clear any pre-CALL heartbeat deadline so a slow synchronous
    // plugin call does not immediately self-disconnect on return.
    if ping_sent.is_some() {
        *ping_sent = None;
    }
    *last_ping = now;
}

fn delay(attempt: u32, seed: u64) -> Duration {
    let ceiling = 1000u64 << attempt.min(5);
    Duration::from_millis(ceiling / 2 + seed % (ceiling / 2 + 1))
}

fn exchange_endpoint(
    raw_addr: Option<&str>,
    device: Option<&str>,
    explicit_sni: Option<&str>,
    opts: ConnectOpts<'_>,
    registry: &mut plugins::PluginRegistry,
) -> io::Result<()> {
    use std::hash::BuildHasher;
    let jitter = std::collections::hash_map::RandomState::new();
    let mut attempt = 0u32;
    loop {
        let resolved = match raw_addr {
            Some(raw) => resolve_endpoint(raw),
            None => Ok((([127, 0, 0, 1], 7878).into(), None)),
        };
        let (address, resolved_host) = match resolved {
            Ok(pair) => pair,
            Err(e) if device.is_some() && e.kind() != io::ErrorKind::InvalidInput => {
                let wait = delay(attempt, jitter.hash_one(attempt));
                attempt = attempt.saturating_add(1);
                eprintln!(
                    "OFFLINE {} ({e}) retry {attempt} in {} ms",
                    raw_addr.unwrap_or("127.0.0.1:7878"),
                    wait.as_millis()
                );
                std::thread::sleep(wait);
                continue;
            }
            Err(e) => return Err(e),
        };
        let effective_sni = explicit_sni.or(resolved_host.as_deref());
        let step_opts = ConnectOpts {
            sni: effective_sni,
            ..opts
        };
        match session(address, device, step_opts, registry, &mut attempt) {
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

#[cfg(test)]
fn exchange(
    address: SocketAddr,
    device: Option<&str>,
    opts: ConnectOpts<'_>,
    registry: &mut plugins::PluginRegistry,
) -> io::Result<()> {
    let raw = address.to_string();
    exchange_endpoint(Some(&raw), device, opts.sni, opts, registry)
}

fn session(
    address: SocketAddr,
    device: Option<&str>,
    opts: ConnectOpts<'_>,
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
    if opts.hub_fingerprint.is_some() && opts.ca_cert.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot specify both --hub-fingerprint and --ca-cert",
        ));
    }
    let expected_hub = if opts.ca_cert.is_some() || opts.webpki {
        None
    } else if device.is_some() || opts.hub_fingerprint.is_some() {
        tls::resolve_expected(address, opts.hub_fingerprint)?
    } else {
        None
    };
    let tls_active = opts.ca_cert.is_some() || opts.webpki || expected_hub.is_some();
    if !address.ip().is_loopback() && !tls_active {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "non-loopback connections require TLS (--hub-fingerprint, --ca-cert, --webpki, or pinned hub identity)",
        ));
    }
    let mut stream = TcpStream::connect_timeout(&address, IO_TIMEOUT)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    println!("CONNECTED {address}");
    let ws_host = opts
        .sni
        .map(|h| {
            if address.port() == 443 {
                h.to_string()
            } else {
                format!("{h}:{}", address.port())
            }
        })
        .unwrap_or_else(|| address.to_string());
    if opts.webpki {
        let (mut tls_stream, leaf_fp) = tls::connect_with_webpki(stream, address, opts.sni)?;
        let auth_fp = match opts.hub_fingerprint {
            Some(raw) => tls::parse_fingerprint(raw)?,
            None => opts
                .sni
                .and_then(|host| tls::discover_hub_fingerprint_webpki(address, host))
                .unwrap_or(leaf_fp),
        };
        let pair_origin = opts.sni.map(|h| {
            if address.port() == 443 {
                format!("https://{h}")
            } else {
                format!("https://{h}:{}", address.port())
            }
        });
        if opts.transport == Transport::Ws {
            let mut ws_stream = ws::WsClientStream::upgrade(tls_stream, &ws_host)?;
            return session_io(
                &mut ws_stream,
                address,
                device,
                Some(auth_fp),
                pair_origin.as_deref(),
                registry,
                attempt,
            );
        }
        return session_io(
            &mut tls_stream,
            address,
            device,
            Some(auth_fp),
            pair_origin.as_deref(),
            registry,
            attempt,
        );
    }
    if let Some(ca_path) = opts.ca_cert {
        let (mut tls_stream, fp) = tls::connect_with_ca(stream, address, opts.sni, ca_path)?;
        if opts.transport == Transport::Ws {
            let mut ws_stream = ws::WsClientStream::upgrade(tls_stream, &ws_host)?;
            return session_io(&mut ws_stream, address, device, Some(fp), None, registry, attempt);
        }
        return session_io(
            &mut tls_stream,
            address,
            device,
            Some(fp),
            None,
            registry,
            attempt,
        );
    }
    if let Some((fp, should_pin)) = expected_hub {
        let mut tls_stream = tls::connect(stream, address, opts.sni, fp)?;
        if should_pin {
            tls::save_pinned(address, fp)?;
        }
        if opts.transport == Transport::Ws {
            let mut ws_stream = ws::WsClientStream::upgrade(tls_stream, &ws_host)?;
            return session_io(&mut ws_stream, address, device, Some(fp), None, registry, attempt);
        }
        return session_io(
            &mut tls_stream,
            address,
            device,
            Some(fp),
            None,
            registry,
            attempt,
        );
    }
    if opts.transport == Transport::Ws {
        let mut ws_stream = ws::WsClientStream::upgrade(stream, &ws_host)?;
        return session_io(&mut ws_stream, address, device, None, None, registry, attempt);
    }
    session_io(&mut stream, address, device, None, None, registry, attempt)
}

fn session_io<S: ClientStream>(
    stream: &mut S,
    address: SocketAddr,
    device: Option<&str>,
    hub_fp: Option<[u8; 32]>,
    pair_origin: Option<&str>,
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
            authenticate(stream, address, id, hub_fp, pair_origin, &mut response)?;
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
        struct ClearArtifactsOnDrop<'a>(&'a mut plugins::PluginRegistry);
        impl Drop for ClearArtifactsOnDrop<'_> {
            fn drop(&mut self) {
                self.0.clear_artifacts();
            }
        }
        let guard = ClearArtifactsOnDrop(registry);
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
                    guard.0.prune_expired_artifacts();
                    continue;
                }
                Err(e) => {
                    return Err(e);
                }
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
                let resp = guard.0.handle_request(&payload);
                stream.write_all(b"RESP\n")?;
                stream.write_all(&(resp.len() as u32).to_be_bytes())?;
                stream.write_all(&resp)?;
                stream.flush()?;
                record_rpc_response_sent(&mut ping_sent, &mut last_ping, std::time::Instant::now());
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
    pair_origin: Option<&str>,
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
        let origin = pair_origin.unwrap_or("http://127.0.0.1:8787");
        println!("PAIR {code}\n{origin}/pair?code={code}\nVerify the code before approving. Expires in five minutes.");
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
            "usage: smh-client [host:port] [device-id] [--hub-fingerprint <sha256-hex> | --ca-cert <pem>] [--sni <host>] [--allow-dir <path>] [--plugin-dir <path>] [--enable-plugin <name>] [--disable-plugin <name>] [--transport <tls|ws>]",
        )
    };
    let mut args = env::args().skip(1);
    let mut raw_addr: Option<String> = None;
    let mut device = None;
    let mut hub_fp = env::var("SMH_HUB_FINGERPRINT")
        .ok()
        .filter(|v| !v.is_empty());
    let mut ca_cert = env::var_os("SMH_CA_CERT")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let mut webpki = matches!(
        env::var("SMH_WEBPKI").ok().as_deref(),
        Some("1") | Some("true")
    );
    let mut sni = env::var("SMH_TLS_SNI").ok().filter(|v| !v.is_empty());
    let mut allow_dir = env::var_os("SMH_ALLOW_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let mut plugin_dir = env::var_os("SMH_PLUGIN_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    let mut transport = match env::var("SMH_TRANSPORT").ok().as_deref() {
        None | Some("") | Some("tls") => Transport::Tls,
        Some("ws") | Some("wss") => Transport::Ws,
        _ => return Err(usage()),
    };
    let mut enabled_plugins: Vec<String> = env::var("SMH_ENABLE_PLUGINS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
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
        } else if arg == "--ca-cert" {
            ca_cert = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?));
        } else if let Some(val) = arg.strip_prefix("--ca-cert=") {
            ca_cert = Some(std::path::PathBuf::from(val));
        } else if arg == "--webpki" {
            webpki = true;
        } else if arg == "--sni" {
            sni = Some(args.next().ok_or_else(usage)?);
        } else if let Some(val) = arg.strip_prefix("--sni=") {
            sni = Some(val.to_string());
        } else if arg == "--allow-dir" {
            allow_dir = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?));
        } else if let Some(val) = arg.strip_prefix("--allow-dir=") {
            allow_dir = Some(std::path::PathBuf::from(val));
        } else if arg == "--plugin-dir" {
            plugin_dir = Some(std::path::PathBuf::from(args.next().ok_or_else(usage)?));
        } else if let Some(val) = arg.strip_prefix("--plugin-dir=") {
            plugin_dir = Some(std::path::PathBuf::from(val));
        } else if arg == "--enable-plugin" {
            enabled_plugins.push(args.next().ok_or_else(usage)?);
        } else if let Some(val) = arg.strip_prefix("--enable-plugin=") {
            enabled_plugins.push(val.to_string());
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
        } else if raw_addr.is_none() {
            raw_addr = Some(arg);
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
    if let Some(ref pdir) = plugin_dir {
        let errs = registry.load_external_dir(pdir);
        for err in errs {
            eprintln!("PLUGIN_LOAD_ERROR {}: {}", err.path, err.error);
        }
    }
    for name in &enabled_plugins {
        registry
            .set_local_enabled(name, true)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    for name in &disabled_plugins {
        registry
            .set_local_enabled(name, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    let opts = ConnectOpts {
        hub_fingerprint: hub_fp.as_deref(),
        ca_cert: ca_cert.as_deref(),
        webpki,
        sni: sni.as_deref(),
        transport,
    };
    exchange_endpoint(
        raw_addr.as_deref(),
        device.as_deref(),
        sni.as_deref(),
        opts,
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
        let opts = ConnectOpts {
            hub_fingerprint: None,
            ca_cert: None,
            webpki: false,
            sni: None,
            transport: Transport::Tls,
        };
        let result = exchange(address, None, opts, &mut registry);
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
        let opts = ConnectOpts {
            hub_fingerprint: None,
            ca_cert: None,
            webpki: false,
            sni: None,
            transport: Transport::Tls,
        };
        assert_eq!(
            exchange("192.0.2.1:7878".parse().unwrap(), None, opts, &mut registry)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn resolves_localhost_dns() {
        let (addr, host) = resolve_endpoint("localhost:7878").unwrap();
        assert_eq!(addr.port(), 7878);
        assert!(addr.ip().is_loopback());
        assert_eq!(host.as_deref(), Some("localhost"));
    }

    #[test]
    fn slow_rpc_response_clears_stale_ping_deadline() {
        let base = std::time::Instant::now();
        let mut ping_sent = Some(base);
        let mut last_ping = base;
        let after_slow_call = base + IO_TIMEOUT + Duration::from_secs(2);
        record_rpc_response_sent(&mut ping_sent, &mut last_ping, after_slow_call);
        assert!(ping_sent.is_none());
        assert_eq!(last_ping, after_slow_call);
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
        let opts = ConnectOpts {
            hub_fingerprint: None,
            ca_cert: None,
            webpki: false,
            sni: None,
            transport: Transport::Tls,
        };
        assert_eq!(
            exchange(
                "127.0.0.1:0".parse().unwrap(),
                Some("bad name"),
                opts,
                &mut registry
            )
            .unwrap_err()
            .kind(),
            InvalidInput
        );
    }

    struct SynthStagePlugin;
    impl plugins::Plugin for SynthStagePlugin {
        fn name(&self) -> &'static str {
            "synth_stage"
        }
        fn operations(&self) -> &'static [&'static str] {
            &["stage"]
        }
        fn invoke(&self, _op: &str, _args: &serde_json::Value) -> Result<serde_json::Value, String> {
            Err("requires staging".into())
        }
        fn supports_artifact_staging(&self) -> bool {
            true
        }
        fn invoke_with_staging(
            &self,
            _op: &str,
            _args: &serde_json::Value,
            staging_dir: Option<&std::path::Path>,
        ) -> Result<serde_json::Value, String> {
            let dir = staging_dir.ok_or_else(|| "missing staging dir".to_string())?;
            std::fs::write(dir.join("synth.bin"), b"synthetic-artifact-bytes-007e")
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "smh_artifact_stage": {
                    "file": "synth.bin",
                    "mime_type": "application/octet-stream"
                }
            }))
        }
    }

    enum ReadStep {
        Bytes(Vec<u8>),
        Err(io::ErrorKind),
        SleepThenWouldBlock(Duration),
        Eof,
    }

    struct MockClientStream {
        steps: std::collections::VecDeque<ReadStep>,
        cur: Vec<u8>,
        pos: usize,
        written: Vec<u8>,
    }

    impl MockClientStream {
        fn new(steps: Vec<ReadStep>) -> Self {
            Self {
                steps: steps.into(),
                cur: Vec::new(),
                pos: 0,
                written: Vec::new(),
            }
        }
    }

    impl Read for MockClientStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                if self.pos < self.cur.len() {
                    let n = buf.len().min(self.cur.len() - self.pos);
                    buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
                    self.pos += n;
                    return Ok(n);
                }
                match self.steps.pop_front() {
                    Some(ReadStep::Bytes(data)) => {
                        self.cur = data;
                        self.pos = 0;
                    }
                    Some(ReadStep::Err(kind)) => {
                        return Err(io::Error::new(kind, "mock read error"));
                    }
                    Some(ReadStep::SleepThenWouldBlock(d)) => {
                        std::thread::sleep(d);
                        return Err(io::Error::new(io::ErrorKind::WouldBlock, "mock timeout"));
                    }
                    Some(ReadStep::Eof) | None => return Ok(0),
                }
            }
        }
    }

    impl Write for MockClientStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl ClientStream for MockClientStream {
        fn set_read_timeout_opt(&self, _dur: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    fn call_frame(payload: serde_json::Value) -> Vec<u8> {
        let body = serde_json::to_vec(&payload).unwrap();
        let mut out = Vec::with_capacity(5 + 4 + body.len());
        out.extend_from_slice(b"CALL\n");
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn parse_first_resp(written: &[u8]) -> serde_json::Value {
        let pos = written
            .windows(5)
            .position(|w| w == b"RESP\n")
            .expect("expected RESP frame in written output");
        let len = u32::from_be_bytes(written[pos + 5..pos + 9].try_into().unwrap()) as usize;
        serde_json::from_slice(&written[pos + 9..pos + 9 + len]).unwrap()
    }

    fn stage_req_json(id: u64) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "plugin": "synth_stage",
            "requester": "owner_a",
            "op": "stage",
            "args": {}
        })
    }

    fn read_req_json(id: u64, artifact_id: &str, requester: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "plugin": "synth_stage",
            "requester": requester,
            "op": "read_artifact",
            "args": { "artifact_id": artifact_id, "offset": 0, "max_bytes": 64 }
        })
    }

    fn assert_artifact_purged(registry: &mut plugins::PluginRegistry, art_id: &str) {
        let req = serde_json::to_vec(&read_req_json(999, art_id, "owner_a")).unwrap();
        let resp: serde_json::Value = serde_json::from_slice(&registry.handle_request(&req)).unwrap();
        assert_eq!(resp["ok"], false, "stale artifact {art_id} remained readable: {resp}");
    }

    #[test]
    fn session_io_clears_staged_artifacts_on_eof_bad_frame_bad_len_and_io_error() {
        let addr: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let cases: Vec<(&str, Vec<ReadStep>, io::ErrorKind)> = vec![
            ("eof", vec![ReadStep::Eof], io::ErrorKind::UnexpectedEof),
            (
                "bad_frame",
                vec![ReadStep::Bytes(b"NOPE\n".to_vec())],
                io::ErrorKind::InvalidData,
            ),
            (
                "invalid_rpc_len_zero",
                vec![ReadStep::Bytes(b"CALL\n\x00\x00\x00\x00".to_vec())],
                io::ErrorKind::InvalidData,
            ),
            (
                "invalid_rpc_len_oversized",
                vec![ReadStep::Bytes(
                    [b"CALL\n".as_slice(), &((MAX_RPC_BYTES as u32 + 1).to_be_bytes())].concat(),
                )],
                io::ErrorKind::InvalidData,
            ),
            (
                "connection_reset",
                vec![ReadStep::Err(io::ErrorKind::ConnectionReset)],
                io::ErrorKind::ConnectionReset,
            ),
        ];

        for (label, tail_steps, expected_kind) in cases {
            let mut registry = plugins::PluginRegistry::new();
            registry.register(Box::new(SynthStagePlugin), true);

            let mut steps = vec![
                ReadStep::Bytes(b"OK\n".to_vec()),
                ReadStep::Bytes(b"PONG\n".to_vec()),
                ReadStep::Bytes(call_frame(stage_req_json(1))),
            ];
            steps.extend(tail_steps);
            let mut stream = MockClientStream::new(steps);
            let mut attempt = 1u32;

            let err = session_io(&mut stream, addr, Some("synth-dev"), Some([7u8; 32]), None, &mut registry, &mut attempt)
                .unwrap_err();
            assert_eq!(err.kind(), expected_kind, "case={label} err={err}");

            let stage_resp = parse_first_resp(&stream.written);
            assert_eq!(stage_resp["ok"], true, "case={label} stage_resp={stage_resp}");
            let art_id = stage_resp["result"]["artifact"]["artifact_id"]
                .as_str()
                .unwrap()
                .to_string();
            assert_artifact_purged(&mut registry, &art_id);
        }
    }

    #[test]
    fn new_session_cannot_read_stale_artifact_and_live_session_keeps_owner_acl() {
        let addr: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let mut registry = plugins::PluginRegistry::new();
        registry.register(Box::new(SynthStagePlugin), true);

        // Session 1 stages artifact, verifies owner_a can read it and owner_b is denied, then exits on bad frame.
        let mut s1 = MockClientStream::new(vec![
            ReadStep::Bytes(b"OK\n".to_vec()),
            ReadStep::Bytes(b"PONG\n".to_vec()),
            ReadStep::Bytes(call_frame(stage_req_json(1))),
            ReadStep::Bytes(b"BAD!!\n".to_vec()),
        ]);
        let mut attempt = 1u32;
        let err1 = session_io(&mut s1, addr, Some("synth-dev"), Some([7u8; 32]), None, &mut registry, &mut attempt)
            .unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);
        let stage_resp = parse_first_resp(&s1.written);
        assert_eq!(stage_resp["ok"], true);
        let art_id = stage_resp["result"]["artifact"]["artifact_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Session 2 on the same registry tries to read Session 1's artifact as owner_a -> MUST fail.
        let mut s2 = MockClientStream::new(vec![
            ReadStep::Bytes(b"OK\n".to_vec()),
            ReadStep::Bytes(b"PONG\n".to_vec()),
            ReadStep::Bytes(call_frame(read_req_json(2, &art_id, "owner_a"))),
            ReadStep::Eof,
        ]);
        let err2 = session_io(&mut s2, addr, Some("synth-dev"), Some([7u8; 32]), None, &mut registry, &mut attempt)
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::UnexpectedEof);
        let read_resp = parse_first_resp(&s2.written);
        assert_eq!(read_resp["ok"], false, "session 2 must not read stale artifact: {read_resp}");

        // Session 3 stages a fresh artifact and confirms owner_b is still denied during live session.
        let mut s3 = MockClientStream::new(vec![
            ReadStep::Bytes(b"OK\n".to_vec()),
            ReadStep::Bytes(b"PONG\n".to_vec()),
            ReadStep::Bytes(call_frame(stage_req_json(3))),
            ReadStep::Eof,
        ]);
        let _ = session_io(&mut s3, addr, Some("synth-dev"), Some([7u8; 32]), None, &mut registry, &mut attempt);
        let stage3 = parse_first_resp(&s3.written);
        let art3 = stage3["result"]["artifact"]["artifact_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_artifact_purged(&mut registry, &art3);
    }

    #[test]
    fn session_io_clears_staged_artifacts_on_heartbeat_timeout() {
        let addr: SocketAddr = "127.0.0.1:7878".parse().unwrap();
        let mut registry = plugins::PluginRegistry::new();
        registry.register(Box::new(SynthStagePlugin), true);

        // After CALL completes, record_rpc_response_sent resets last_ping=now,
        // so PING fires after ~10s and times out after IO_TIMEOUT (5s) => ~15s total.
        let mut steps = vec![
            ReadStep::Bytes(b"OK\n".to_vec()),
            ReadStep::Bytes(call_frame(stage_req_json(1))),
        ];
        for _ in 0..90 {
            steps.push(ReadStep::SleepThenWouldBlock(Duration::from_millis(200)));
        }
        let mut stream = MockClientStream::new(steps);
        let mut attempt = 1u32;
        let err = session_io(&mut stream, addr, Some("synth-dev"), Some([7u8; 32]), None, &mut registry, &mut attempt)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("heartbeat timed out"));

        let stage_resp = parse_first_resp(&stream.written);
        assert_eq!(stage_resp["ok"], true, "stage_resp={stage_resp}");
        let art_id = stage_resp["result"]["artifact"]["artifact_id"]
            .as_str()
            .unwrap()
            .to_string();
        assert_artifact_purged(&mut registry, &art_id);
    }
}
