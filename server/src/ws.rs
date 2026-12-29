//! Minimal RFC 6455 WebSocket server adapter over an existing stream (TLS or TCP).

use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::BlockingStream;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES: usize = 4096;
const MAX_FRAME_PAYLOAD: usize = 131_072;

fn validate_upgrade_request(raw: &[u8]) -> io::Result<String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid websocket request"))?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    if !req_line.starts_with("GET /ws HTTP/1.1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected websocket request path",
        ));
    }
    let mut upgrade_ok = false;
    let mut version_ok = false;
    let mut ws_key: Option<&str> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            if k.eq_ignore_ascii_case("upgrade") && val.eq_ignore_ascii_case("websocket") {
                upgrade_ok = true;
            } else if k.eq_ignore_ascii_case("sec-websocket-version") && val == "13" {
                version_ok = true;
            } else if k.eq_ignore_ascii_case("sec-websocket-key") && !val.is_empty() {
                ws_key = Some(val);
            }
        }
    }
    let Some(key) = ws_key else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Sec-WebSocket-Key",
        ));
    };
    if !upgrade_ok || !version_ok {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid websocket upgrade headers",
        ));
    }
    let accept = ws_accept_key(key);
    Ok(format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    ))
}

fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        frame.push(len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

enum ParsedFrame {
    Incomplete,
    Complete {
        opcode: u8,
        payload: Vec<u8>,
        consumed: usize,
    },
}

fn try_parse_frame(buf: &[u8]) -> io::Result<ParsedFrame> {
    if buf.len() < 2 {
        return Ok(ParsedFrame::Incomplete);
    }
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client websocket frames must be masked",
        ));
    }
    let len_code = buf[1] & 0x7f;
    let (len, mut offset) = if len_code < 126 {
        (len_code as usize, 2usize)
    } else if len_code == 126 {
        if buf.len() < 4 {
            return Ok(ParsedFrame::Incomplete);
        }
        (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4usize)
    } else {
        if buf.len() < 10 {
            return Ok(ParsedFrame::Incomplete);
        }
        let ext = u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize;
        (ext, 10usize)
    };
    if len > MAX_FRAME_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "websocket frame exceeds maximum size",
        ));
    }
    let total = offset + 4 + len;
    if buf.len() < total {
        return Ok(ParsedFrame::Incomplete);
    }
    let mask = &buf[offset..offset + 4];
    offset += 4;
    let mut payload = buf[offset..offset + len].to_vec();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    Ok(ParsedFrame::Complete {
        opcode,
        payload,
        consumed: total,
    })
}

pub struct WsBlockingStream<S> {
    inner: S,
    raw_in: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

impl<S: BlockingStream> WsBlockingStream<S> {
    pub fn accept(inner: S, prefix: &[u8]) -> io::Result<Self> {
        let mut inner = inner;
        let mut req = prefix.to_vec();
        let mut byte = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            if req.len() >= MAX_HANDSHAKE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket handshake too large",
                ));
            }
            if inner.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "closed during websocket handshake",
                ));
            }
            req.push(byte[0]);
        }
        let resp = validate_upgrade_request(&req)?;
        inner.write_all(resp.as_bytes())?;
        inner.flush()?;
        Ok(Self {
            inner,
            raw_in: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
        })
    }

    fn fill_next_frame(&mut self) -> io::Result<bool> {
        loop {
            match try_parse_frame(&self.raw_in)? {
                ParsedFrame::Complete {
                    opcode,
                    payload,
                    consumed,
                } => {
                    self.raw_in.drain(..consumed);
                    match opcode {
                        0x08 => {
                            self.eof = true;
                            return Ok(false);
                        }
                        0x09 => {
                            let pong = encode_server_frame(0x0a, &payload);
                            let _ = self.inner.write_all(&pong);
                            let _ = self.inner.flush();
                        }
                        0x0a => {}
                        0x00 | 0x02 => {
                            if !payload.is_empty() {
                                self.read_buf = payload;
                                self.read_pos = 0;
                                return Ok(true);
                            }
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unsupported websocket opcode",
                            ));
                        }
                    }
                }
                ParsedFrame::Incomplete => {
                    let mut tmp = [0u8; 4096];
                    match self.inner.read(&mut tmp) {
                        Ok(0) => {
                            self.eof = true;
                            return Ok(false);
                        }
                        Ok(n) => self.raw_in.extend_from_slice(&tmp[..n]),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

impl<S: BlockingStream> Read for WsBlockingStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if self.read_pos >= self.read_buf.len() && !self.fill_next_frame()? {
            return Ok(0);
        }
        let avail = &self.read_buf[self.read_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.read_pos += n;
        Ok(n)
    }
}

impl<S: BlockingStream> Write for WsBlockingStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = buf.len().min(MAX_FRAME_PAYLOAD);
        let frame = encode_server_frame(0x02, &buf[..chunk]);
        self.inner.write_all(&frame)?;
        Ok(chunk)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: BlockingStream> BlockingStream for WsBlockingStream<S> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout_opt(dur)
    }

    fn clone_stop_socket(&self) -> io::Result<socket2::Socket> {
        self.inner.clone_stop_socket()
    }
}

pub struct WsAsyncStream<S> {
    inner: S,
    raw_in: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsAsyncStream<S> {
    pub async fn accept(mut inner: S, prefix: &[u8]) -> io::Result<Self> {
        let mut req = prefix.to_vec();
        let mut byte = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            if req.len() >= MAX_HANDSHAKE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket handshake too large",
                ));
            }
            if inner.read(&mut byte).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "closed during websocket handshake",
                ));
            }
            req.push(byte[0]);
        }
        let resp = validate_upgrade_request(&req)?;
        inner.write_all(resp.as_bytes()).await?;
        inner.flush().await?;
        Ok(Self {
            inner,
            raw_in: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            eof: false,
        })
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WsAsyncStream<S> {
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
            match try_parse_frame(&this.raw_in) {
                Ok(ParsedFrame::Complete {
                    opcode,
                    payload,
                    consumed,
                }) => {
                    this.raw_in.drain(..consumed);
                    match opcode {
                        0x08 => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        0x09 | 0x0a => continue,
                        0x00 | 0x02 => {
                            this.read_buf = payload;
                            this.read_pos = 0;
                            continue;
                        }
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unsupported websocket opcode",
                            )));
                        }
                    }
                }
                Ok(ParsedFrame::Incomplete) => {
                    let mut tmp = [0u8; 4096];
                    let mut rbuf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            this.raw_in.extend_from_slice(rbuf.filled());
                        }
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsAsyncStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on websocket",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let chunk = buf.len().min(MAX_FRAME_PAYLOAD);
        this.write_buf = encode_server_frame(0x02, &buf[..chunk]);
        this.write_pos = 0;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Ready(Ok(chunk)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on websocket",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on websocket flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn ws_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    base64_encode(&sha1(&input))
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc6455_upgrade_and_rejects_unmasked_frames() {
        let req = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let resp = validate_upgrade_request(req).unwrap();
        assert!(resp.contains("HTTP/1.1 101 Switching Protocols"));
        assert!(resp.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        // Unmasked client frame must be rejected per RFC 6455.
        let unmasked = [0x82u8, 0x02, b'O', b'K'];
        assert!(try_parse_frame(&unmasked).is_err());

        // Masked client frame parses cleanly.
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let masked = [
            0x82u8,
            0x82,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
            b'O' ^ mask[0],
            b'K' ^ mask[1],
        ];
        match try_parse_frame(&masked).unwrap() {
            ParsedFrame::Complete {
                opcode,
                payload,
                consumed,
            } => {
                assert_eq!(opcode, 0x02);
                assert_eq!(payload, b"OK");
                assert_eq!(consumed, 8);
            }
            ParsedFrame::Incomplete => panic!("expected complete frame"),
        }
    }
}

#[cfg(test)]
#[path = "ws_rfc6455_tests.rs"]
mod rfc6455_corpus;
