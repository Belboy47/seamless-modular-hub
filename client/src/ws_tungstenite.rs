//! Opt-in `ws-tungstenite` client adapter for REUSE-006B isolated experiment.
//!
//! Uses `tungstenite = "=0.30.0"` (`default-features = false`, `features = ["handshake"]`,
//! zero `native-tls`, `ring` TLS only via caller's `rustls::StreamOwned`).
//! Preserves exact `ClientStream`, `4096` B handshake cap, `131_072` B frame/message bounds,
//! `TimedOut`/`WouldBlock` deadlines, binary-only framing, and `ws_accept_key` compatibility.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tungstenite::client::client_with_config;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{Error as WsError, Message, WebSocket};

use crate::ClientStream;

pub const MAX_HANDSHAKE_BYTES: usize = 4096;
pub const MAX_FRAME_PAYLOAD: usize = 131_072; // 128 KiB
const READ_BUF_BYTES: usize = 16_384;
const WRITE_BUF_BYTES: usize = 16_384;
const MAX_WRITE_BUF_BYTES: usize = 262_144; // 256 KiB (> WRITE_BUF_BYTES)

pub fn smh_ws_config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.read_buffer_size = READ_BUF_BYTES;
    cfg.write_buffer_size = WRITE_BUF_BYTES;
    cfg.max_write_buffer_size = MAX_WRITE_BUF_BYTES;
    cfg.max_frame_size = Some(MAX_FRAME_PAYLOAD);
    cfg.max_message_size = Some(MAX_FRAME_PAYLOAD);
    cfg.accept_unmasked_frames = false;
    cfg
}

/// Bounds reads to `MAX_HANDSHAKE_BYTES` while the HTTP/1.1 upgrade handshake is in flight.
/// Once `handshake_done` is set to `true` after `101 Switching Protocols`, reads pass straight through.
pub struct BoundedHandshakeStream<S> {
    pub(crate) inner: S,
    handshake_bytes_read: usize,
    handshake_done: Arc<AtomicBool>,
}

impl<S> BoundedHandshakeStream<S> {
    fn new(inner: S, handshake_done: Arc<AtomicBool>) -> Self {
        Self {
            inner,
            handshake_bytes_read: 0,
            handshake_done,
        }
    }
}

impl<S: Read> Read for BoundedHandshakeStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.handshake_done.load(Ordering::Acquire) {
            return self.inner.read(buf);
        }
        let remaining = MAX_HANDSHAKE_BYTES.saturating_sub(self.handshake_bytes_read);
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "websocket handshake response too large",
            ));
        }
        let limit = buf.len().min(remaining);
        let n = self.inner.read(&mut buf[..limit])?;
        self.handshake_bytes_read = self.handshake_bytes_read.saturating_add(n);
        if self.handshake_bytes_read == MAX_HANDSHAKE_BYTES {
            // Check whether handshake already finished before returning error on next read.
        }
        Ok(n)
    }
}

impl<S: Write> Write for BoundedHandshakeStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn map_ws_err(err: WsError) -> io::Error {
    match err {
        WsError::Io(e) => e, // Preserves TimedOut / WouldBlock / ConnectionReset verbatim
        WsError::ConnectionClosed | WsError::AlreadyClosed => {
            io::Error::new(io::ErrorKind::UnexpectedEof, "websocket closed")
        }
        WsError::Capacity(msg) => io::Error::new(io::ErrorKind::InvalidData, msg.to_string()),
        WsError::WriteBufferFull(_) => {
            io::Error::new(io::ErrorKind::WouldBlock, "websocket write buffer full")
        }
        other => io::Error::new(io::ErrorKind::InvalidData, format!("websocket error: {other}")),
    }
}

pub struct WsClientStream<S> {
    ws: WebSocket<BoundedHandshakeStream<S>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    needs_flush: bool,
    eof: bool,
}

impl<S: ClientStream> WsClientStream<S> {
    pub fn upgrade(inner: S, host: &str) -> io::Result<Self> {
        let done = Arc::new(AtomicBool::new(false));
        let bounded = BoundedHandshakeStream::new(inner, done.clone());
        let url = format!("ws://{host}/ws");
        let (ws, _resp) = client_with_config(url, bounded, Some(smh_ws_config()))
            .map_err(|e| match e {
                tungstenite::HandshakeError::Failure(ws_err) => map_ws_err(ws_err),
                tungstenite::HandshakeError::Interrupted(_) => io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "websocket client handshake interrupted",
                ),
            })?;
        done.store(true, Ordering::Release);
        Ok(Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
            needs_flush: false,
            eof: false,
        })
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if !self.needs_flush {
            return Ok(());
        }
        match self.ws.flush() {
            Ok(()) => {
                self.needs_flush = false;
                Ok(())
            }
            Err(WsError::Io(e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
            {
                Err(e)
            }
            Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                self.eof = true;
                self.needs_flush = false;
                Ok(())
            }
            Err(e) => Err(map_ws_err(e)),
        }
    }
}

impl<S: ClientStream> Read for WsClientStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.read_pos < self.read_buf.len() {
                let avail = &self.read_buf[self.read_pos..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.read_pos += n;
                return Ok(n);
            }
            if self.needs_flush {
                let _ = self.flush_pending();
            }
            match self.ws.read() {
                Ok(Message::Binary(data)) => {
                    if data.len() > MAX_FRAME_PAYLOAD {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "binary frame exceeds 128 KiB limit",
                        ));
                    }
                    if !data.is_empty() {
                        self.read_buf = data.to_vec();
                        self.read_pos = 0;
                    }
                }
                Ok(Message::Ping(_)) => {
                    self.needs_flush = true;
                }
                Ok(Message::Pong(_)) => continue,
                Ok(Message::Close(_)) => {
                    self.eof = true;
                    self.needs_flush = true;
                    let _ = self.flush_pending();
                    return Ok(0);
                }
                Ok(Message::Text(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected text frame (SMH protocol is binary-only)",
                    ));
                }
                Ok(Message::Frame(_)) => continue,
                Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                    self.eof = true;
                    self.needs_flush = false;
                    return Ok(0);
                }
                Err(e) => return Err(map_ws_err(e)),
            }
        }
    }
}

impl<S: ClientStream> Write for WsClientStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.needs_flush {
            self.flush_pending()?;
        }
        let chunk = buf.len().min(MAX_FRAME_PAYLOAD);
        match self.ws.write(Message::Binary(buf[..chunk].to_vec().into())) {
            Ok(()) => {
                self.needs_flush = true;
                if let Err(e) = self.flush_pending() {
                    if !matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) {
                        return Err(e);
                    }
                }
                Ok(chunk)
            }
            Err(WsError::WriteBufferFull(_)) => {
                self.needs_flush = true;
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "websocket write buffer full",
                ))
            }
            Err(e) => Err(map_ws_err(e)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending()
    }
}

impl<S: ClientStream> ClientStream for WsClientStream<S> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.ws.get_ref().inner.set_read_timeout_opt(dur)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    #[test]
    fn config_enforces_smh_bounds() {
        let cfg = smh_ws_config();
        assert_eq!(cfg.max_frame_size, Some(MAX_FRAME_PAYLOAD));
        assert_eq!(cfg.max_message_size, Some(MAX_FRAME_PAYLOAD));
        assert_eq!(cfg.read_buffer_size, READ_BUF_BYTES);
        assert_eq!(cfg.write_buffer_size, WRITE_BUF_BYTES);
        assert_eq!(cfg.max_write_buffer_size, MAX_WRITE_BUF_BYTES);
        assert!(!cfg.accept_unmasked_frames);
    }

    #[test]
    fn rejects_oversized_handshake_response_over_4096_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let mut req = [0u8; 512];
            let _ = s.read(&mut req);
            let huge = format!(
                "HTTP/1.1 101 Switching Protocols\r\nX-Pad: {}\r\n\r\n",
                "A".repeat(MAX_HANDSHAKE_BYTES + 128)
            );
            let _ = s.write_all(huge.as_bytes());
        });
        let tcp = TcpStream::connect(addr).expect("connect");
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let err = match WsClientStream::upgrade(tcp, &addr.to_string()) {
            Ok(_) => panic!("oversized handshake response must fail"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        srv.join().unwrap();
    }

    #[test]
    fn preserves_read_timeout_deadline_on_idle_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            let mut ws = tungstenite::accept_with_config(tcp, Some(smh_ws_config())).unwrap();
            thread::sleep(Duration::from_millis(250));
            let _ = ws.close(None);
        });
        let tcp = TcpStream::connect(addr).expect("connect");
        let mut client = WsClientStream::upgrade(tcp, &addr.to_string()).expect("upgrade");
        client
            .set_read_timeout_opt(Some(Duration::from_millis(50)))
            .expect("set timeout");
        let mut buf = [0u8; 8];
        let err = client.read(&mut buf).expect_err("should time out");
        assert!(matches!(
            err.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        srv.join().unwrap();
    }
}
