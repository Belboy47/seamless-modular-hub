//! Local TCP connectivity prototype. The wire format is provisional.

use std::env;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const HELLO: &[u8; 6] = b"HELLO\n";
const ACK: &[u8; 3] = b"OK\n";
const IO_TIMEOUT: Duration = Duration::from_secs(5);

const PING: &[u8; 5] = b"PING\n";
const PONG: &[u8; 5] = b"PONG\n";
const CALL: &[u8; 5] = b"CALL\n";
const RESP: &[u8; 5] = b"RESP\n";
const MAX_RPC_BYTES: usize = 65_536;
const MAX_INFLIGHT_RPC: usize = 16;
const IDLE: Duration = Duration::from_secs(60);

type PendingRpc = HashMap<
    u64,
    (
        std::time::Instant,
        Duration,
        std::sync::mpsc::Sender<io::Result<Vec<u8>>>,
    ),
>;

fn next_pending_expiry(pending: &PendingRpc) -> Option<tokio::time::Instant> {
    pending
        .values()
        .map(|(deadline, _, _)| *deadline)
        .min()
        .map(tokio::time::Instant::from_std)
}

async fn run_async_rpc_loop<S>(
    stream: S,
    rx_rpc: tokio::sync::mpsc::Receiver<dashboard::pair::RpcCall>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    run_async_rpc_loop_with_idle(stream, rx_rpc, IDLE).await
}

async fn run_async_rpc_loop_with_idle<S>(
    mut stream: S,
    mut rx_rpc: tokio::sync::mpsc::Receiver<dashboard::pair::RpcCall>,
    idle: Duration,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    let mut pending = PendingRpc::new();
    let mut buf = [0; PING.len()];
    let mut used = 0usize;
    let mut idle_deadline = tokio::time::Instant::now() + idle;
    loop {
        let now = std::time::Instant::now();
        expire_pending_rpcs(&mut pending, now);
        let can_accept = pending.len() < MAX_INFLIGHT_RPC;
        let next_expiry = next_pending_expiry(&pending);
        let n = tokio::select! {
            Some(call) = rx_rpc.recv(), if can_accept => {
                let Some(call) = filter_expired_queued_rpc(call, std::time::Instant::now()) else {
                    continue;
                };
                timeout(IO_TIMEOUT, stream.write_all(CALL)).await??;
                timeout(IO_TIMEOUT, stream.write_all(&(call.req_json.len() as u32).to_be_bytes())).await??;
                timeout(IO_TIMEOUT, stream.write_all(&call.req_json)).await??;
                timeout(IO_TIMEOUT, stream.flush()).await??;
                pending.insert(call.id, (call.deadline, call.timeout, call.reply));
                // Preserve baseline c4004cda semantics: outbound CALL dispatch resets IDLE.
                idle_deadline = tokio::time::Instant::now() + idle;
                continue;
            }
            () = async {
                match next_expiry {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            }, if next_expiry.is_some() => {
                // Do NOT reset idle_deadline on expiry timer wakeups.
                continue;
            }
            res = tokio::time::timeout_at(idle_deadline, stream.read(&mut buf[used..])) => res??,
        };
        if n == 0 {
            break;
        }
        used += n;
        if used < buf.len() {
            // Partial frame progress resets IDLE on real inbound bytes.
            idle_deadline = tokio::time::Instant::now() + idle;
            continue;
        }
        used = 0;
        if &buf == PING {
            timeout(IO_TIMEOUT, stream.write_all(PONG)).await??;
            timeout(IO_TIMEOUT, stream.flush()).await??;
            idle_deadline = tokio::time::Instant::now() + idle;
        } else if &buf == RESP {
            let mut len_buf = [0u8; 4];
            timeout(IO_TIMEOUT, stream.read_exact(&mut len_buf)).await??;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len == 0 || len > MAX_RPC_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid rpc response length",
                ));
            }
            let mut payload = vec![0u8; len];
            timeout(IO_TIMEOUT, stream.read_exact(&mut payload)).await??;
            if let Some(resp_id) = extract_rpc_id(&payload) {
                if let Some((_, _, reply)) = pending.remove(&resp_id) {
                    let _ = reply.send(Ok(payload));
                }
            }
            idle_deadline = tokio::time::Instant::now() + idle;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected frame",
            ));
        }
    }
    Ok(())
}

/// Evicts in-flight RPCs whose deadline has elapsed and explicitly sends the
/// honest post-send timeout error before dropping the reply channel, so callers
/// never misclassify deadline eviction as a device disconnect.
fn expire_pending_rpcs(pending: &mut PendingRpc, now: std::time::Instant) {
    pending.retain(|_, (deadline, timeout, reply)| {
        if now < *deadline {
            return true;
        }
        let msg = dashboard::pair::classify_rpc_wait_error(
            std::sync::mpsc::RecvTimeoutError::Timeout,
            *timeout,
        );
        let _ = reply.send(Err(io::Error::new(io::ErrorKind::TimedOut, msg)));
        false
    });
}

/// Rejects queued RPCs whose monotonic absolute deadline has already passed
/// before writing anything to the device socket (preventing post-timeout side effects).
fn filter_expired_queued_rpc(
    call: dashboard::pair::RpcCall,
    now: std::time::Instant,
) -> Option<dashboard::pair::RpcCall> {
    if call.is_expired(now) {
        let _ = call.reply.send(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "hub rpc expired in queue before dispatch (request not sent)",
        )));
        return None;
    }
    Some(call)
}

fn extract_rpc_id(payload: &[u8]) -> Option<u64> {
    serde_json::from_slice::<serde_json::Value>(payload)
        .ok()?
        .get("id")?
        .as_u64()
}

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};
static DEVICES: LazyLock<Mutex<HashMap<String, bool>>> = LazyLock::new(Default::default);
struct Device(String);
impl Drop for Device {
    fn drop(&mut self) {
        dashboard::pair::disconnect(&self.0);
        let mut map = DEVICES.lock().unwrap();
        map.insert(self.0.clone(), false);
        eprintln!("OFFLINE {}", self.0);
    }
}
mod ctl;
mod dashboard;
mod tls;
#[cfg(not(feature = "ws-tungstenite"))]
mod ws;
#[cfg(feature = "ws-tungstenite")]
#[path = "ws_tungstenite.rs"]
mod ws;
fn valid_id(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn register(raw: [u8; 32]) -> io::Result<Device> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid device ID");
    let name = std::str::from_utf8(&raw)
        .map_err(|_| invalid())?
        .trim_end_matches('\0');
    if !valid_id(name) {
        return Err(invalid());
    }
    let mut map = DEVICES.lock().unwrap();
    let status = match map.get(name) {
        Some(true) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "device already connected",
            ))
        }
        Some(false) => "RETURNING",
        None if map.len() >= 4096 => return Err(io::Error::other("device registry full")),
        None => "NEW",
    };
    if status == "NEW" {
        dashboard::remember(name)?;
    }
    map.insert(name.into(), true);
    eprintln!("ONLINE {name} {status}");
    Ok(Device(name.into()))
}
fn check(actual: &[u8], expected: &[u8]) -> io::Result<()> {
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected frame",
        ));
    }
    Ok(())
}

pub(crate) trait BlockingStream: Read + Write {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()>;
    fn clone_stop_socket(&self) -> io::Result<socket2::Socket>;
}

impl BlockingStream for TcpStream {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(dur)
    }
    fn clone_stop_socket(&self) -> io::Result<socket2::Socket> {
        socket2::SockRef::from(self).try_clone()
    }
}

impl BlockingStream for rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.get_ref().set_read_timeout(dur)
    }
    fn clone_stop_socket(&self) -> io::Result<socket2::Socket> {
        socket2::SockRef::from(self.get_ref()).try_clone()
    }
}

fn handle_client(stream: TcpStream, once: bool) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    if let Some(cfg) = tls::config() {
        let conn = rustls::ServerConnection::new(cfg).map_err(io::Error::other)?;
        let tls_stream = rustls::StreamOwned::new(conn, stream);
        return dispatch_blocking(tls_stream, once);
    }
    dispatch_blocking(stream, once)
}

fn dispatch_blocking<S: BlockingStream>(mut stream: S, once: bool) -> io::Result<()> {
    let mut greeting = [0; HELLO.len()];
    stream.read_exact(&mut greeting)?;
    if &greeting == b"GET /w" {
        let mut ws_stream = ws::WsBlockingStream::accept(stream, &greeting)?;
        ws_stream.read_exact(&mut greeting)?;
        return handle_client_io(&mut ws_stream, once, greeting);
    }
    handle_client_io(&mut stream, once, greeting)
}

fn handle_client_io<S: BlockingStream>(
    stream: &mut S,
    once: bool,
    greeting: [u8; HELLO.len()],
) -> io::Result<()> {
    let mut rpc_rx = None;
    let _device = if &greeting == b"DEVICE" && !once {
        let mut id = [0; 32];
        stream.read_exact(&mut id)?;
        let result = if dashboard::pair::enabled() {
            let nonce = dashboard::pair::challenge()?;
            stream.write_all(&nonce)?;
            let mut reply = [0; 96];
            stream.read_exact(&mut reply)?;
            match dashboard::pair::Proof::verify(id, nonce, reply) {
                Ok(proof) => {
                    if let Some(notice) = proof.notice() {
                        stream.write_all(notice.as_bytes())?;
                        loop {
                            let mut poll = [0; 1];
                            stream.read_exact(&mut poll)?;
                            check(&poll, b"?")?;
                            if !proof.waiting() {
                                break;
                            }
                            stream.write_all(b".")?;
                        }
                    }
                    let (tx, rx) = std::sync::mpsc::sync_channel(dashboard::pair::MAX_QUEUED_RPC);
                    rpc_rx = Some(rx);
                    proof.attach(
                        dashboard::pair::Stop::Blocking(stream.clone_stop_socket()?, tx),
                        id,
                    )
                }
                Err(e) => Err(e),
            }
        } else {
            register(id)
        };
        match result {
            Ok(d) => Some(d),
            Err(e) => {
                stream.write_all(b"NO\n")?;
                return Err(e);
            }
        }
    } else {
        if dashboard::pair::enabled() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named device required",
            ));
        }
        check(&greeting, HELLO)?;
        None
    };
    stream.write_all(ACK)?;
    if once {
        return Ok(());
    }
    if dashboard::pair::enabled() {
        let device = _device.as_ref().unwrap();
        let rx = rpc_rx.unwrap();
        dashboard::plugins::spawn_sync(device.0.clone());
        let mut pending = PendingRpc::new();
        stream.set_read_timeout_opt(Some(Duration::from_millis(100)))?;
        let mut frame = [0; PING.len()];
        let mut used = 0;
        let mut last = std::time::Instant::now();
        while last.elapsed() < IDLE && dashboard::pair::active(&device.0) {
            let now = std::time::Instant::now();
            expire_pending_rpcs(&mut pending, now);
            while pending.len() < MAX_INFLIGHT_RPC {
                let Ok(call) = rx.try_recv() else {
                    break;
                };
                let Some(call) = filter_expired_queued_rpc(call, std::time::Instant::now()) else {
                    continue;
                };
                stream.write_all(CALL)?;
                stream.write_all(&(call.req_json.len() as u32).to_be_bytes())?;
                stream.write_all(&call.req_json)?;
                stream.flush()?;
                pending.insert(call.id, (call.deadline, call.timeout, call.reply));
            }
            match stream.read(&mut frame[used..]) {
                Ok(0) => break,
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
            if used == frame.len() {
                used = 0;
                if &frame == PING {
                    if !dashboard::pair::active(&device.0) {
                        break;
                    }
                    stream.write_all(PONG)?;
                    stream.flush()?;
                    last = std::time::Instant::now();
                } else if &frame == RESP {
                    stream.set_read_timeout_opt(Some(IO_TIMEOUT))?;
                    let mut len_buf = [0u8; 4];
                    stream.read_exact(&mut len_buf)?;
                    let len = u32::from_be_bytes(len_buf) as usize;
                    if len == 0 || len > MAX_RPC_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid rpc response length",
                        ));
                    }
                    let mut payload = vec![0u8; len];
                    stream.read_exact(&mut payload)?;
                    if let Some(resp_id) = extract_rpc_id(&payload) {
                        if let Some((_, _, reply)) = pending.remove(&resp_id) {
                            let _ = reply.send(Ok(payload));
                        }
                    }
                    stream.set_read_timeout_opt(Some(Duration::from_millis(100)))?;
                    last = std::time::Instant::now();
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected frame",
                    ));
                }
            }
        }
        return Ok(());
    }
    stream.set_read_timeout_opt(Some(IDLE))?;
    let mut buf = [0; PING.len()];
    while stream.read(&mut buf[..1])? != 0 {
        stream.read_exact(&mut buf[1..])?;
        check(&buf, PING)?;
        stream.write_all(PONG)?;
    }
    Ok(())
}

async fn session(stream: tokio::net::TcpStream, once: bool) -> io::Result<()> {
    stream.set_nodelay(true)?;
    if let Some(cfg) = tls::config() {
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let tls_stream = tokio::time::timeout(IO_TIMEOUT, acceptor.accept(stream)).await??;
        return dispatch_async(tls_stream, once).await;
    }
    dispatch_async(stream, once).await
}

async fn dispatch_async<S>(mut stream: S, once: bool) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::{io::AsyncReadExt, time::timeout};
    let mut greeting = [0; HELLO.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut greeting)).await??;
    if &greeting == b"GET /w" {
        let mut ws_stream =
            timeout(IO_TIMEOUT, ws::WsAsyncStream::accept(stream, &greeting)).await??;
        timeout(IO_TIMEOUT, ws_stream.read_exact(&mut greeting)).await??;
        return session_io(ws_stream, once, greeting).await;
    }
    session_io(stream, once, greeting).await
}

async fn session_io<S>(mut stream: S, once: bool, greeting: [u8; HELLO.len()]) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    let mut cancel = None;
    let mut rpc_rx = None;
    let _device = if &greeting == b"DEVICE" && !once {
        let mut id = [0; 32];
        timeout(IO_TIMEOUT, stream.read_exact(&mut id)).await??;
        let result = if dashboard::pair::enabled() {
            let nonce = dashboard::pair::challenge()?;
            timeout(IO_TIMEOUT, stream.write_all(&nonce)).await??;
            let mut reply = [0; 96];
            timeout(IO_TIMEOUT, stream.read_exact(&mut reply)).await??;
            match dashboard::pair::Proof::verify(id, nonce, reply) {
                Ok(proof) => {
                    if let Some(notice) = proof.notice() {
                        timeout(IO_TIMEOUT, stream.write_all(notice.as_bytes())).await??;
                        loop {
                            let mut poll = [0; 1];
                            timeout(IO_TIMEOUT, stream.read_exact(&mut poll)).await??;
                            check(&poll, b"?")?;
                            if !proof.waiting() {
                                break;
                            }
                            timeout(IO_TIMEOUT, stream.write_all(b".")).await??;
                        }
                    }
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let (rpc_tx, rx_rpc) =
                        tokio::sync::mpsc::channel(dashboard::pair::MAX_QUEUED_RPC);
                    cancel = Some(rx);
                    rpc_rx = Some(rx_rpc);
                    proof.attach(dashboard::pair::Stop::Async(tx, rpc_tx), id)
                }
                Err(e) => Err(e),
            }
        } else {
            register(id)
        };
        match result {
            Ok(d) => Some(d),
            Err(e) => {
                timeout(IO_TIMEOUT, stream.write_all(b"NO\n")).await??;
                return Err(e);
            }
        }
    } else {
        if dashboard::pair::enabled() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "named device required",
            ));
        }
        check(&greeting, HELLO)?;
        None
    };
    let run = async {
        timeout(IO_TIMEOUT, stream.write_all(ACK)).await??;
        if once {
            return Ok(());
        }
        if let Some(rx_rpc) = rpc_rx {
            let device_name = _device.as_ref().unwrap().0.clone();
            dashboard::plugins::spawn_sync(device_name);
            return run_async_rpc_loop(stream, rx_rpc).await;
        }
        let mut buf = [0; PING.len()];
        while timeout(IDLE, stream.read(&mut buf[..1])).await?? != 0 {
            timeout(IDLE, stream.read_exact(&mut buf[1..])).await??;
            check(&buf, PING)?;
            timeout(IO_TIMEOUT, stream.write_all(PONG)).await??;
        }
        Ok(())
    };
    if let Some(rx) = cancel {
        tokio::select! {biased; _=rx=>Ok(()),r=run=>r}
    } else {
        run.await
    }
}

fn finish(peer: SocketAddr, result: io::Result<()>) -> io::Result<()> {
    if result.is_ok() {
        println!("HELLO received; OK sent");
    }
    println!("DISCONNECTED {peer}");
    result
}

async fn serve(listener: TcpListener, once: bool) -> io::Result<()> {
    let listener = tokio::net::TcpListener::from_std(listener)?;
    loop {
        let (stream, peer) = listener.accept().await?;
        if once {
            println!("CONNECTED {peer}");
            return finish(peer, session(stream, true).await);
        }
        tokio::spawn(async move {
            if let Err(e) = session(stream, false).await {
                eprintln!("{peer}: {e}")
            }
        });
    }
}

fn main() -> io::Result<()> {
    let mut web = false;
    let mut once = false;
    let mut threaded = false;
    let mut allow_remote = false;
    let mut trust_proxy = matches!(
        env::var("SMH_TRUST_PROXY").ok().as_deref(),
        Some("1") | Some("true")
    );
    let mut mcp_listen = env::var("SMH_MCP_LISTEN")
        .ok()
        .filter(|v| !v.is_empty())
        .map(|v| {
            v.parse::<SocketAddr>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SMH_MCP_LISTEN"))
        })
        .transpose()?;
    let mut public_origin = env::var("SMH_PUBLIC_ORIGIN").ok().filter(|v| !v.is_empty());
    let mut addr = None;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-server [address:port] [--once] [--threaded] [--dashboard] [--allow-remote] [--mcp-listen <addr:port>] [--public-origin <origin>] [--trust-proxy]",
        )
    };
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.first().map(String::as_str) == Some("ctl") {
        return ctl::run(&raw_args[1..]);
    }
    let mut args = raw_args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--dashboard" && !web {
            web = true;
        } else if arg == "--no-metrics" {
            dashboard::metrics::set_enabled(false);
        } else if arg == "--once" && !once {
            once = true;
        } else if arg == "--threaded" && !threaded {
            threaded = true;
        } else if arg == "--allow-remote" && !allow_remote {
            allow_remote = true;
        } else if arg == "--trust-proxy" {
            trust_proxy = true;
        } else if arg == "--mcp-listen" {
            let val = args.next().ok_or_else(invalid)?;
            mcp_listen = Some(val.parse::<SocketAddr>().map_err(|_| invalid())?);
        } else if let Some(val) = arg.strip_prefix("--mcp-listen=") {
            mcp_listen = Some(val.parse::<SocketAddr>().map_err(|_| invalid())?);
        } else if arg == "--public-origin" {
            public_origin = Some(args.next().ok_or_else(invalid)?);
        } else if let Some(val) = arg.strip_prefix("--public-origin=") {
            public_origin = Some(val.to_string());
        } else if arg.starts_with('-') {
            return Err(invalid());
        } else if addr.is_none() {
            addr = Some(arg.parse::<SocketAddr>().map_err(|_| invalid())?);
        } else {
            return Err(invalid());
        }
    }
    if (allow_remote || mcp_listen.is_some() || public_origin.is_some() || trust_proxy) && !web {
        return Err(invalid());
    }
    if let Some(mcp_addr) = mcp_listen {
        if !mcp_addr.ip().is_loopback() && !allow_remote {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-loopback --mcp-listen requires --allow-remote",
            ));
        }
        if !mcp_addr.ip().is_loopback() && public_origin.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-loopback --mcp-listen requires --public-origin",
            ));
        }
    }
    let address = addr.unwrap_or(([127, 0, 0, 1], 7878).into());
    if !address.ip().is_loopback() && !allow_remote {
        return Err(invalid());
    }
    let listener = TcpListener::bind(address)?;
    let (fingerprint, public_bound) = if web {
        if once {
            return Err(invalid());
        }
        let (fp, mcp_bound) = dashboard::start(dashboard::PublicMcpOpts {
            listen: mcp_listen,
            public_origin,
            trust_proxy,
        })?;
        (Some(fp), mcp_bound)
    } else {
        (None, None)
    };
    println!("LISTENING {}", listener.local_addr()?);
    if let Some(fp) = fingerprint {
        println!("HUB_FINGERPRINT {fp}");
    }
    if let Some(mcp_addr) = public_bound {
        println!("MCP_LISTENING {mcp_addr}");
    }
    io::stdout().flush()?;
    if !threaded {
        listener.set_nonblocking(true)?;
        return tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(serve(listener, once));
    }
    loop {
        let (stream, peer) = listener.accept()?;
        if once {
            println!("CONNECTED {peer}");
            return finish(peer, handle_client(stream, true));
        }
        if let Err(e) = std::thread::Builder::new().spawn(move || {
            if let Err(e) = handle_client(stream, false) {
                eprintln!("{peer}: {e}")
            }
        }) {
            eprintln!("thread creation failed: {e}")
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || handle_client(listener.accept().unwrap().0, true));
        let mut client = TcpStream::connect(address).unwrap();
        client.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        client.write_all(HELLO).unwrap();
        let mut response = [0; ACK.len()];
        client.read_exact(&mut response).unwrap();
        assert_eq!(&response, ACK);
        server.join().unwrap().unwrap();
    }

    #[test]
    fn rejects_invalid_greeting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || handle_client(listener.accept().unwrap().0, true));
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"WRONG\n").unwrap();
        assert_eq!(
            server.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn expired_queued_rpc_is_dropped_before_dispatch_without_side_effects() {
        let now = std::time::Instant::now();

        // Past deadline -> dropped before wire send with honest pre-dispatch error.
        let (tx_past, rx_past) = std::sync::mpsc::channel();
        let past_call = dashboard::pair::RpcCall {
            id: 1,
            req_json: b"{}".to_vec(),
            reply: tx_past,
            deadline: now - Duration::from_millis(1),
            timeout: Duration::from_millis(1000),
        };
        assert!(filter_expired_queued_rpc(past_call, now).is_none());
        let err = rx_past.try_recv().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("request not sent"));
        assert!(!err.to_string().contains("delivery state unknown"));

        // Exact boundary (now == deadline) -> fails closed, not dispatched.
        let (tx_eq, rx_eq) = std::sync::mpsc::channel();
        let eq_call = dashboard::pair::RpcCall {
            id: 2,
            req_json: b"{}".to_vec(),
            reply: tx_eq,
            deadline: now,
            timeout: Duration::from_millis(1000),
        };
        assert!(filter_expired_queued_rpc(eq_call, now).is_none());
        assert_eq!(
            rx_eq.try_recv().unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );

        // Future deadline -> dispatched normally.
        let (tx_ok, _rx_ok) = std::sync::mpsc::channel();
        let ok_call = dashboard::pair::RpcCall {
            id: 3,
            req_json: b"{}".to_vec(),
            reply: tx_ok,
            deadline: now + Duration::from_secs(5),
            timeout: Duration::from_secs(5),
        };
        let returned = filter_expired_queued_rpc(ok_call, now).unwrap();
        assert_eq!(returned.id, 3);
    }

    #[test]
    fn expire_pending_rpcs_sends_honest_timeout_and_preserves_disconnect() {
        let now = std::time::Instant::now();
        let mut pending = PendingRpc::new();

        // Expired in-flight call -> evicted with explicit TimedOut post-send message
        // (never RecvTimeoutError::Disconnected even when caller polls after eviction).
        let (tx_exp, rx_exp) = std::sync::mpsc::channel();
        let timeout = Duration::from_millis(1000);
        pending.insert(1, (now, timeout, tx_exp));

        // Active call -> retained untouched.
        let (tx_live, rx_live) = std::sync::mpsc::channel();
        pending.insert(2, (now + Duration::from_secs(5), timeout, tx_live));

        expire_pending_rpcs(&mut pending, now);
        assert!(!pending.contains_key(&1));
        assert!(pending.contains_key(&2));

        let err = rx_exp.recv_timeout(Duration::from_millis(10)).unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("timed out"));
        assert!(err.to_string().contains("1000 ms"));
        assert!(err.to_string().contains("delivery state unknown"));
        assert!(!err.to_string().contains("disconnected"));

        // Genuine early disconnect (dropping sender without expiry) still classifies as disconnected.
        pending.remove(&2);
        assert!(next_pending_expiry(&pending).is_none());
        let disc_err = rx_live.recv_timeout(Duration::from_secs(1)).unwrap_err();
        let disc_msg = dashboard::pair::classify_rpc_wait_error(disc_err, timeout);
        assert!(disc_msg.contains("device disconnected after request was sent"));
        assert!(!disc_msg.contains("timed out"));
    }

    #[tokio::test]
    async fn async_stale_pending_slots_expire_and_dispatch_fresh_rpc_on_stalled_peer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const IO_LIMIT: Duration = Duration::from_secs(2);

        async fn read_call_frame(peer: &mut tokio::net::TcpStream) -> Vec<u8> {
            let mut tag = [0u8; 5];
            tokio::time::timeout(IO_LIMIT, peer.read_exact(&mut tag))
                .await
                .expect("timed out reading CALL tag")
                .unwrap();
            assert_eq!(&tag, CALL);
            let mut len_buf = [0u8; 4];
            tokio::time::timeout(IO_LIMIT, peer.read_exact(&mut len_buf))
                .await
                .expect("timed out reading CALL len")
                .unwrap();
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            tokio::time::timeout(IO_LIMIT, peer.read_exact(&mut body))
                .await
                .expect("timed out reading CALL body")
                .unwrap();
            body
        }

        async fn write_resp_frame(peer: &mut tokio::net::TcpStream, body: &[u8]) {
            tokio::time::timeout(IO_LIMIT, async {
                peer.write_all(RESP).await?;
                peer.write_all(&(body.len() as u32).to_be_bytes()).await?;
                peer.write_all(body).await?;
                peer.flush().await
            })
            .await
            .expect("timed out writing RESP frame")
            .unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(32);

        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            run_async_rpc_loop(sock, rx).await
        });

        let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();

        // Fill all MAX_INFLIGHT_RPC slots with a shared short deadline (250ms) and do NOT reply.
        let mut stale_rxs = Vec::new();
        let stale_timeout = Duration::from_millis(250);
        let stale_deadline = std::time::Instant::now() + stale_timeout;
        for id in 1..=(MAX_INFLIGHT_RPC as u64) {
            let (reply, rx_one) = std::sync::mpsc::channel();
            tx.send(dashboard::pair::RpcCall {
                id,
                req_json: format!(r#"{{"id":{id}}}"#).into_bytes(),
                reply,
                deadline: stale_deadline,
                timeout: stale_timeout,
            })
            .await
            .unwrap();
            stale_rxs.push((id, rx_one));
        }

        // Drain all 16 CALL frames from the stalled peer socket without replying.
        for _ in 0..MAX_INFLIGHT_RPC {
            let _ = read_call_frame(&mut peer).await;
        }

        // Queue a 17th fresh RPC after the 16 stale calls are in flight.
        let (fresh_reply, fresh_rx) = std::sync::mpsc::channel();
        let fresh_id = (MAX_INFLIGHT_RPC as u64) + 1;
        let fresh_timeout = Duration::from_secs(2);
        tx.send(dashboard::pair::RpcCall {
            id: fresh_id,
            req_json: format!(r#"{{"id":{fresh_id}}}"#).into_bytes(),
            reply: fresh_reply,
            deadline: std::time::Instant::now() + fresh_timeout,
            timeout: fresh_timeout,
        })
        .await
        .unwrap();

        // Expect stale slots to expire automatically and fresh CALL #17 to arrive promptly (< 2s)
        // even though the peer has sent zero bytes.
        let body = read_call_frame(&mut peer).await;
        assert_eq!(extract_rpc_id(&body), Some(fresh_id));

        // All 16 stale calls must have received explicit TimedOut (not Disconnected).
        for (id, r) in stale_rxs {
            let err = r
                .recv_timeout(Duration::from_millis(500))
                .unwrap_or_else(|e| panic!("stale call {id} did not receive timeout: {e}"))
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(err.to_string().contains("timed out"));
            assert!(err.to_string().contains("delivery state unknown"));
        }

        // Send a late RESP for expired call #1 -> ignored silently (no panic, no replay).
        let late = br#"{"id":1,"ok":true}"#;
        write_resp_frame(&mut peer, late).await;

        // Reply to fresh CALL #17 -> succeeds cleanly.
        let ok_resp = format!(r#"{{"id":{fresh_id},"ok":true}}"#);
        write_resp_frame(&mut peer, ok_resp.as_bytes()).await;

        let got = tokio::task::spawn_blocking(move || fresh_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(extract_rpc_id(&got), Some(fresh_id));

        drop(peer);
        drop(tx);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn async_partial_header_survives_expiry_wakeup() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let limit = Duration::from_secs(2);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            run_async_rpc_loop(sock, rx).await
        });
        let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();

        let (r1_tx, r1_rx) = std::sync::mpsc::channel();
        tx.send(dashboard::pair::RpcCall {
            id: 1,
            req_json: br#"{"id":1}"#.to_vec(),
            reply: r1_tx,
            deadline: std::time::Instant::now() + Duration::from_millis(150),
            timeout: Duration::from_millis(150),
        })
        .await
        .unwrap();
        let mut tag = [0u8; 5];
        tokio::time::timeout(limit, peer.read_exact(&mut tag)).await.unwrap().unwrap();
        assert_eq!(&tag, CALL);
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(limit, peer.read_exact(&mut len_buf)).await.unwrap().unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        tokio::time::timeout(limit, peer.read_exact(&mut body)).await.unwrap().unwrap();

        tokio::time::timeout(limit, peer.write_all(&RESP[..2])).await.unwrap().unwrap();
        tokio::time::timeout(limit, peer.flush()).await.unwrap().unwrap();

        let err = tokio::task::spawn_blocking(move || r1_rx.recv_timeout(limit))
            .await.unwrap().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let (r2_tx, r2_rx) = std::sync::mpsc::channel();
        tx.send(dashboard::pair::RpcCall {
            id: 2,
            req_json: br#"{"id":2}"#.to_vec(),
            reply: r2_tx,
            deadline: std::time::Instant::now() + Duration::from_secs(2),
            timeout: Duration::from_secs(2),
        })
        .await
        .unwrap();
        tokio::time::timeout(limit, peer.read_exact(&mut tag)).await.unwrap().unwrap();
        assert_eq!(&tag, CALL);
        tokio::time::timeout(limit, peer.read_exact(&mut len_buf)).await.unwrap().unwrap();
        let mut body2 = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        tokio::time::timeout(limit, peer.read_exact(&mut body2)).await.unwrap().unwrap();
        assert_eq!(extract_rpc_id(&body2), Some(2));

        let ok = br#"{"id":2,"ok":true}"#;
        tokio::time::timeout(limit, async {
            peer.write_all(&RESP[2..]).await?;
            peer.write_all(&(ok.len() as u32).to_be_bytes()).await?;
            peer.write_all(ok).await?;
            peer.flush().await
        }).await.unwrap().unwrap();

        let got = tokio::task::spawn_blocking(move || r2_rx.recv_timeout(limit))
            .await.unwrap().unwrap().unwrap();
        assert_eq!(extract_rpc_id(&got), Some(2));

        drop(peer);
        drop(tx);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn async_expired_queued_rpc_rejected_without_send_after_slot_eviction() {
        use tokio::io::AsyncReadExt;

        let limit = Duration::from_secs(2);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            run_async_rpc_loop(sock, rx).await
        });
        let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();

        let stale_timeout = Duration::from_millis(250);
        let stale_deadline = std::time::Instant::now() + stale_timeout;
        for id in 1..=(MAX_INFLIGHT_RPC as u64) {
            let (reply, _rx_one) = std::sync::mpsc::channel();
            tx.send(dashboard::pair::RpcCall {
                id,
                req_json: format!(r#"{{"id":{id}}}"#).into_bytes(),
                reply,
                deadline: stale_deadline,
                timeout: stale_timeout,
            })
            .await
            .unwrap();
        }
        for _ in 0..MAX_INFLIGHT_RPC {
            let mut tag = [0u8; 5];
            tokio::time::timeout(limit, peer.read_exact(&mut tag)).await.unwrap().unwrap();
            let mut len_buf = [0u8; 4];
            tokio::time::timeout(limit, peer.read_exact(&mut len_buf)).await.unwrap().unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            tokio::time::timeout(limit, peer.read_exact(&mut body)).await.unwrap().unwrap();
        }

        let (r17_tx, r17_rx) = std::sync::mpsc::channel();
        tx.send(dashboard::pair::RpcCall {
            id: 17,
            req_json: br#"{"id":17}"#.to_vec(),
            reply: r17_tx,
            deadline: std::time::Instant::now() + Duration::from_millis(100),
            timeout: Duration::from_millis(100),
        })
        .await
        .unwrap();
        let (r18_tx, _r18_rx) = std::sync::mpsc::channel();
        tx.send(dashboard::pair::RpcCall {
            id: 18,
            req_json: br#"{"id":18}"#.to_vec(),
            reply: r18_tx,
            deadline: std::time::Instant::now() + Duration::from_secs(2),
            timeout: Duration::from_secs(2),
        })
        .await
        .unwrap();

        let err17 = tokio::task::spawn_blocking(move || r17_rx.recv_timeout(limit))
            .await.unwrap().unwrap().unwrap_err();
        assert_eq!(err17.kind(), io::ErrorKind::TimedOut);
        assert!(err17.to_string().contains("request not sent"));

        let mut tag = [0u8; 5];
        tokio::time::timeout(limit, peer.read_exact(&mut tag)).await.unwrap().unwrap();
        assert_eq!(&tag, CALL);
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(limit, peer.read_exact(&mut len_buf)).await.unwrap().unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        tokio::time::timeout(limit, peer.read_exact(&mut body)).await.unwrap().unwrap();
        assert_eq!(extract_rpc_id(&body), Some(18));

        drop(peer);
        drop(tx);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn async_expiry_wakeup_does_not_extend_idle_deadline() {
        use tokio::io::AsyncReadExt;

        let limit = Duration::from_secs(2);
        let idle = Duration::from_millis(350);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            run_async_rpc_loop_with_idle(sock, rx, idle).await
        });
        let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();

        // Dispatch call #1 expiring at 180ms (< 350ms idle). Its expiry wakeup at 180ms
        // must NOT push the 350ms idle deadline out to 530ms.
        let started = std::time::Instant::now();
        let (r1_tx, r1_rx) = std::sync::mpsc::channel();
        tx.send(dashboard::pair::RpcCall {
            id: 1,
            req_json: br#"{"id":1}"#.to_vec(),
            reply: r1_tx,
            deadline: started + Duration::from_millis(180),
            timeout: Duration::from_millis(180),
        })
        .await
        .unwrap();
        let mut tag = [0u8; 5];
        tokio::time::timeout(limit, peer.read_exact(&mut tag)).await.unwrap().unwrap();
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(limit, peer.read_exact(&mut len_buf)).await.unwrap().unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        tokio::time::timeout(limit, peer.read_exact(&mut body)).await.unwrap().unwrap();

        let err1 = tokio::task::spawn_blocking(move || r1_rx.recv_timeout(limit))
            .await.unwrap().unwrap().unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::TimedOut);

        let srv_res = tokio::time::timeout(Duration::from_millis(320), srv_task)
            .await
            .expect("expiry wakeup erroneously extended idle deadline!")
            .unwrap();
        assert!(srv_res.is_err(), "expected idle timeout error");
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_millis(480), "idle fired too late: {elapsed:?}");
        drop(peer);
        drop(tx);
    }
}

#[test]
fn device_identity_lifecycle() {
    assert!(register([0; 32]).is_err());
    let id = [b'a'; 32];
    let active = register(id).unwrap();
    assert!(matches!(register(id),Err(e) if e.kind()==io::ErrorKind::AlreadyExists));
    drop(active);
    assert_eq!(DEVICES.lock().unwrap().get(&"a".repeat(32)), Some(&false));
    let _returning = register(id).unwrap();
}
