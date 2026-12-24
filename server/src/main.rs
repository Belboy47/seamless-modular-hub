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
const IDLE: Duration = Duration::from_secs(60);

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
mod dashboard;
mod tls;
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

trait BlockingStream: Read + Write {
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
        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
        return handle_client_io(&mut tls_stream, once);
    }
    let mut stream = stream;
    handle_client_io(&mut stream, once)
}

fn handle_client_io<S: BlockingStream>(stream: &mut S, once: bool) -> io::Result<()> {
    let mut greeting = [0; HELLO.len()];
    stream.read_exact(&mut greeting)?;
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
                    proof.attach(
                        dashboard::pair::Stop::Blocking(stream.clone_stop_socket()?),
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
        stream.set_read_timeout_opt(Some(Duration::from_millis(400)))?;
        let mut frame = [0; PING.len()];
        let mut used = 0;
        let mut last = std::time::Instant::now();
        while last.elapsed() < IDLE && dashboard::pair::active(&device.0) {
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
                check(&frame, PING)?;
                if !dashboard::pair::active(&device.0) {
                    break;
                }
                stream.write_all(PONG)?;
                used = 0;
                last = std::time::Instant::now();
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
        return session_io(tls_stream, once).await;
    }
    session_io(stream, once).await
}

async fn session_io<S>(mut stream: S, once: bool) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    let mut greeting = [0; HELLO.len()];
    let mut cancel = None;
    timeout(IO_TIMEOUT, stream.read_exact(&mut greeting)).await??;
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
                    cancel = Some(rx);
                    proof.attach(dashboard::pair::Stop::Async(tx), id)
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
    let mut addr = None;
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: smh-server [loopback-address:port] [--once] [--threaded] [--dashboard]",
        )
    };
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--dashboard" if !web => web = true,
            "--once" if !once => once = true,
            "--threaded" if !threaded => threaded = true,
            _ if addr.is_none() => addr = Some(arg.parse::<SocketAddr>().map_err(|_| invalid())?),
            _ => return Err(invalid()),
        }
    }
    let address = addr.unwrap_or(([127, 0, 0, 1], 7878).into());
    if !address.ip().is_loopback() {
        return Err(invalid());
    }
    let listener = TcpListener::bind(address)?;
    let fingerprint = if web {
        if once {
            return Err(invalid());
        }
        Some(dashboard::start()?)
    } else {
        None
    };
    println!("LISTENING {}", listener.local_addr()?);
    if let Some(fp) = fingerprint {
        println!("HUB_FINGERPRINT {fp}");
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
