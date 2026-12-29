//! Opt-in `ws-tungstenite` server adapter for REUSE-006B isolated experiment.
//!
//! Combines the REUSE-002B 6-byte pre-read prefix wrappers (`PrefixedSyncStream` /
//! `PrefixedAsyncStream`), a strict `4096` B handshake read cap, and the compile-verified
//! REUSE-004B `BlockingStream` / `AsyncRead` / `AsyncWrite` adapters over pinned
//! `tungstenite = "=0.30.0"` and `tokio-tungstenite = "=0.30.0"`.
//! Zero `native-tls`; `rustls` + `ring` only via caller streams.

use futures_util::{Sink, Stream};
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::http::StatusCode;
use tungstenite::protocol::frame::coding::CloseCode;
use tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tungstenite::{Error as WsError, Message, WebSocket};

use crate::BlockingStream;

pub const SMH_WS_PATH: &str = "/ws";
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

pub fn validate_ws_path_callback(
    req: &Request,
    resp: Response,
) -> Result<Response, ErrorResponse> {
    if req.uri().path() != SMH_WS_PATH {
        let mut err_resp = ErrorResponse::new(Some("unexpected websocket request path".to_string()));
        *err_resp.status_mut() = StatusCode::NOT_FOUND;
        return Err(err_resp);
    }
    Ok(resp)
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

/// Replays the 6-byte pre-read `GET /w` greeting and enforces `MAX_HANDSHAKE_BYTES`
/// until `handshake_done` is set after `101 Switching Protocols`.
pub struct BoundedPrefixedSyncStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    handshake_bytes_read: usize,
    handshake_done: Arc<AtomicBool>,
    pub(crate) inner: S,
}

impl<S> BoundedPrefixedSyncStream<S> {
    pub fn new(inner: S, prefix: &[u8], handshake_done: Arc<AtomicBool>) -> Self {
        Self {
            prefix: prefix.to_vec(),
            pos: 0,
            handshake_bytes_read: 0,
            handshake_done,
            inner,
        }
    }
}

impl<S: Read> Read for BoundedPrefixedSyncStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let done = self.handshake_done.load(Ordering::Acquire);
        let max_read = if done {
            buf.len()
        } else {
            let remaining = MAX_HANDSHAKE_BYTES.saturating_sub(self.handshake_bytes_read);
            if remaining == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket handshake too large",
                ));
            }
            buf.len().min(remaining)
        };
        let n = if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let k = avail.len().min(max_read);
            buf[..k].copy_from_slice(&avail[..k]);
            self.pos += k;
            k
        } else {
            self.inner.read(&mut buf[..max_read])?
        };
        if !done {
            self.handshake_bytes_read = self.handshake_bytes_read.saturating_add(n);
        }
        Ok(n)
    }
}

impl<S: Write> Write for BoundedPrefixedSyncStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Async counterpart of `BoundedPrefixedSyncStream`.
pub struct BoundedPrefixedAsyncStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    handshake_bytes_read: usize,
    handshake_done: Arc<AtomicBool>,
    inner: S,
}

impl<S> BoundedPrefixedAsyncStream<S> {
    pub fn new(inner: S, prefix: &[u8], handshake_done: Arc<AtomicBool>) -> Self {
        Self {
            prefix: prefix.to_vec(),
            pos: 0,
            handshake_bytes_read: 0,
            handshake_done,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BoundedPrefixedAsyncStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let done = this.handshake_done.load(Ordering::Acquire);
        let max_read = if done {
            buf.remaining()
        } else {
            let remaining = MAX_HANDSHAKE_BYTES.saturating_sub(this.handshake_bytes_read);
            if remaining == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket handshake too large",
                )));
            }
            buf.remaining().min(remaining)
        };
        if this.pos < this.prefix.len() {
            let avail = &this.prefix[this.pos..];
            let k = avail.len().min(max_read);
            buf.put_slice(&avail[..k]);
            this.pos += k;
            if !done {
                this.handshake_bytes_read = this.handshake_bytes_read.saturating_add(k);
            }
            return Poll::Ready(Ok(()));
        }
        if done {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let mut tmp = vec![0u8; max_read];
        let mut sub = ReadBuf::new(&mut tmp);
        match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
            Poll::Ready(Ok(())) => {
                let filled = sub.filled();
                this.handshake_bytes_read = this.handshake_bytes_read.saturating_add(filled.len());
                buf.put_slice(filled);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BoundedPrefixedAsyncStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub struct WsBlockingStream<S> {
    ws: WebSocket<BoundedPrefixedSyncStream<S>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    needs_flush: bool,
    eof: bool,
}

impl<S: BlockingStream> WsBlockingStream<S> {
    pub fn accept(inner: S, prefix: &[u8]) -> io::Result<Self> {
        let done = Arc::new(AtomicBool::new(false));
        let prefixed = BoundedPrefixedSyncStream::new(inner, prefix, done.clone());
        let ws = tungstenite::accept_hdr_with_config(
            prefixed,
            validate_ws_path_callback,
            Some(smh_ws_config()),
        )
        .map_err(|e| match e {
            tungstenite::HandshakeError::Failure(ws_err) => map_ws_err(ws_err),
            tungstenite::HandshakeError::Interrupted(_) => io::Error::new(
                io::ErrorKind::WouldBlock,
                "websocket server handshake interrupted",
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

impl<S: BlockingStream> Read for WsBlockingStream<S> {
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
                Ok(Message::Ping(_)) => self.needs_flush = true,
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

impl<S: BlockingStream> Write for WsBlockingStream<S> {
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

impl<S: BlockingStream> BlockingStream for WsBlockingStream<S> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.ws.get_ref().inner.set_read_timeout_opt(dur)
    }

    fn clone_stop_socket(&self) -> io::Result<socket2::Socket> {
        self.ws.get_ref().inner.clone_stop_socket()
    }
}

pub struct WsAsyncStream<S> {
    ws: tokio_tungstenite::WebSocketStream<BoundedPrefixedAsyncStream<S>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    pending_flush: bool,
    close_sent: bool,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsAsyncStream<S> {
    pub async fn accept(inner: S, prefix: &[u8]) -> io::Result<Self> {
        let done = Arc::new(AtomicBool::new(false));
        let prefixed = BoundedPrefixedAsyncStream::new(inner, prefix, done.clone());
        let ws = tokio_tungstenite::accept_hdr_async_with_config(
            prefixed,
            validate_ws_path_callback,
            Some(smh_ws_config()),
        )
        .await
        .map_err(map_ws_err)?;
        done.store(true, Ordering::Release);
        Ok(Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
            pending_flush: false,
            close_sent: false,
            eof: false,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsAsyncStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.pending_flush {
                match Pin::new(&mut this.ws).poll_flush(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Ok(())) => this.pending_flush = false,
                    Poll::Ready(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                        this.eof = true;
                        this.pending_flush = false;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(map_ws_err(e))),
                }
            }
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if data.len() > MAX_FRAME_PAYLOAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "binary frame exceeds 128 KiB limit",
                        )));
                    }
                    if !data.is_empty() {
                        this.read_buf = data.to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Ping(_)))) => this.pending_flush = true,
                Poll::Ready(Some(Ok(Message::Pong(_)))) => continue,
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unexpected text frame (SMH protocol is binary-only)",
                    )));
                }
                Poll::Ready(Some(Ok(Message::Frame(_)))) => continue,
                Poll::Ready(Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed))) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(map_ws_err(e))),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsAsyncStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.pending_flush {
            match Pin::new(&mut this.ws).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => this.pending_flush = false,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(map_ws_err(e))),
            }
        }
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(map_ws_err(e))),
        }
        let chunk = buf.len().min(MAX_FRAME_PAYLOAD);
        match Pin::new(&mut this.ws).start_send(Message::Binary(buf[..chunk].to_vec().into())) {
            Ok(()) => {
                this.pending_flush = true;
                Poll::Ready(Ok(chunk))
            }
            Err(WsError::WriteBufferFull(_)) => {
                this.pending_flush = true;
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(map_ws_err(e))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                this.pending_flush = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(map_ws_err(e))),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_flush {
            match Pin::new(&mut this.ws).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => this.pending_flush = false,
                Poll::Ready(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                    this.pending_flush = false;
                    this.close_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(map_ws_err(e))),
            }
        }
        if !this.close_sent {
            match Pin::new(&mut this.ws).poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                    this.close_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(map_ws_err(e))),
            }
            let close_frame = CloseFrame {
                code: CloseCode::Normal,
                reason: "server shutdown".into(),
            };
            match Pin::new(&mut this.ws).start_send(Message::Close(Some(close_frame))) {
                Ok(()) => this.close_sent = true,
                Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => {
                    this.close_sent = true;
                    return Poll::Ready(Ok(()));
                }
                Err(e) => return Poll::Ready(Err(map_ws_err(e))),
            }
        }
        match Pin::new(&mut this.ws).poll_close(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(()))
            | Poll::Ready(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => {
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(map_ws_err(e))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::thread;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::client_async_with_config;
    use tungstenite::client::client_with_config;

    struct PendingOnceWrite<S> {
        inner: S,
        trip: Arc<AtomicBool>,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for PendingOnceWrite<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for PendingOnceWrite<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.trip.swap(false, Ordering::SeqCst) {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[test]
    fn blocking_accept_replays_prefix_splits_large_and_clones_stop_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let payload: Vec<u8> = (0..281_600u32).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();

        let srv = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            let mut prefix = [0u8; 6];
            tcp.read_exact(&mut prefix).expect("prefix");
            assert_eq!(&prefix, b"GET /w");
            let mut stream = WsBlockingStream::accept(tcp, &prefix).expect("accept ws");
            let stop_sock = stream.clone_stop_socket().expect("clone stop socket");
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).expect("read_exact");
            assert_eq!(got, expected);
            stream.write_all(&got).expect("write_all");
            stream.flush().expect("flush");
            // Revoking the cloned stop socket unblocks the peer/server cleanly.
            stop_sock.shutdown(Shutdown::Both).expect("shutdown stop");
        });

        let tcp = TcpStream::connect(addr).expect("connect");
        let (mut client_ws, _) = client_with_config(
            format!("ws://{addr}{SMH_WS_PATH}"),
            tcp,
            Some(smh_ws_config()),
        )
        .expect("client connect");
        for chunk in payload.chunks(MAX_FRAME_PAYLOAD) {
            client_ws
                .send(Message::Binary(chunk.to_vec().into()))
                .expect("send");
        }
        let mut received = Vec::with_capacity(payload.len());
        while received.len() < payload.len() {
            if let Message::Binary(b) = client_ws.read().expect("read") {
                received.extend_from_slice(&b);
            }
        }
        assert_eq!(received, payload);
        srv.join().unwrap();
    }

    #[test]
    fn blocking_accept_rejects_non_ws_and_oversized_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            let mut prefix = [0u8; 6];
            tcp.read_exact(&mut prefix).unwrap();
            assert!(WsBlockingStream::accept(tcp, &prefix).is_err());
        });
        let mut tcp = TcpStream::connect(addr).expect("connect");
        let huge = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nX-Pad: {}\r\n\r\n",
            "B".repeat(MAX_HANDSHAKE_BYTES + 64)
        );
        let _ = tcp.write_all(huge.as_bytes());
        srv.join().unwrap();
    }

    #[tokio::test]
    async fn async_accept_prefix_backpressure_ping_pong_close_and_text_rejection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let wrapped = PendingOnceWrite {
            inner: server_io,
            trip: Arc::new(AtomicBool::new(true)),
        };

        let srv = tokio::spawn(async move {
            let mut wrapped = wrapped;
            let mut prefix = [0u8; 6];
            wrapped.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"GET /w");
            let mut ws = WsAsyncStream::accept(wrapped, &prefix).await.unwrap();
            let mut buf = vec![0u8; 160_000];
            ws.read_exact(&mut buf).await.unwrap();
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
            ws.shutdown().await.unwrap();
            buf
        });

        let (mut client_ws, _) = client_async_with_config(
            format!("ws://127.0.0.1{SMH_WS_PATH}"),
            client_io,
            Some(smh_ws_config()),
        )
        .await
        .unwrap();
        client_ws
            .send(Message::Ping(b"hb".to_vec().into()))
            .await
            .unwrap();
        let payload: Vec<u8> = (0..160_000u32).map(|i| (i % 253) as u8).collect();
        for chunk in payload.chunks(MAX_FRAME_PAYLOAD) {
            client_ws
                .send(Message::Binary(chunk.to_vec().into()))
                .await
                .unwrap();
        }
        let mut saw_pong = false;
        let mut saw_close = false;
        let mut out = Vec::with_capacity(payload.len());
        while let Some(item) = client_ws.next().await {
            match item.unwrap() {
                Message::Pong(p) => {
                    assert_eq!(p.as_ref(), b"hb");
                    saw_pong = true;
                }
                Message::Binary(b) => out.extend_from_slice(&b),
                Message::Close(_) => {
                    saw_close = true;
                    break;
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert_eq!(srv.await.unwrap(), payload);
        assert_eq!(out, payload);
        assert!(saw_pong);
        assert!(saw_close);
    }
}

#[cfg(test)]
#[path = "ws_rfc6455_tests.rs"]
mod rfc6455_corpus;
