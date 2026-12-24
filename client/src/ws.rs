//! Minimal RFC 6455 WebSocket client adapter over an existing stream (TLS or TCP).

use std::io::{self, Read, Write};
use std::time::Duration;

use crate::ClientStream;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES: usize = 4096;
const MAX_FRAME_PAYLOAD: usize = 131_072;

pub struct WsClientStream<S> {
    inner: S,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
}

impl<S: ClientStream> WsClientStream<S> {
    pub fn upgrade(mut inner: S, host: &str) -> io::Result<Self> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| io::Error::other("random source unavailable"))?;
        let key = base64_encode(&nonce);
        let expected_accept = ws_accept_key(&key);

        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        inner.write_all(req.as_bytes())?;
        inner.flush()?;

        let mut resp = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            if resp.len() >= MAX_HANDSHAKE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket handshake response too large",
                ));
            }
            if inner.read(&mut byte)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during websocket handshake",
                ));
            }
            resp.push(byte[0]);
        }
        let text = std::str::from_utf8(&resp).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid websocket response")
        })?;
        let mut lines = text.split("\r\n");
        let status = lines.next().unwrap_or("");
        if !status.starts_with("HTTP/1.1 101") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("websocket upgrade rejected: {status}"),
            ));
        }
        let accept = lines.find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("sec-websocket-accept") {
                Some(v.trim())
            } else {
                None
            }
        });
        if accept != Some(expected_accept.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Sec-WebSocket-Accept header",
            ));
        }

        Ok(Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
        })
    }

    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        getrandom::fill(&mut mask).map_err(|_| io::Error::other("random source unavailable"))?;
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.inner.write_all(&frame)?;
        self.inner.flush()
    }

    fn read_next_frame(&mut self) -> io::Result<bool> {
        loop {
            let mut first = [0u8; 1];
            match self.inner.read(&mut first) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(false);
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
            let mut second = [0u8; 1];
            self.inner.read_exact(&mut second)?;
            let opcode = first[0] & 0x0f;
            let masked = (second[0] & 0x80) != 0;
            let len_code = second[0] & 0x7f;
            let len: usize = if len_code < 126 {
                len_code as usize
            } else if len_code == 126 {
                let mut ext = [0u8; 2];
                self.inner.read_exact(&mut ext)?;
                u16::from_be_bytes(ext) as usize
            } else {
                let mut ext = [0u8; 8];
                self.inner.read_exact(&mut ext)?;
                u64::from_be_bytes(ext) as usize
            };
            if len > MAX_FRAME_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "websocket frame exceeds maximum size",
                ));
            }
            let mut mask = [0u8; 4];
            if masked {
                self.inner.read_exact(&mut mask)?;
            }
            let mut payload = vec![0u8; len];
            self.inner.read_exact(&mut payload)?;
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match opcode {
                0x08 => {
                    self.eof = true;
                    return Ok(false);
                }
                0x09 => {
                    let _ = self.write_frame(0x0a, &payload);
                }
                0x0a => {}
                0x00 | 0x02 => {
                    self.read_buf = payload;
                    self.read_pos = 0;
                    if !self.read_buf.is_empty() {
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
    }
}

impl<S: ClientStream> Read for WsClientStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if self.read_pos >= self.read_buf.len() && !self.read_next_frame()? {
            return Ok(0);
        }
        let avail = &self.read_buf[self.read_pos..];
        let n = avail.len().min(buf.len());
        buf[..n].copy_from_slice(&avail[..n]);
        self.read_pos += n;
        Ok(n)
    }
}

impl<S: ClientStream> Write for WsClientStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let chunk = buf.len().min(MAX_FRAME_PAYLOAD);
        self.write_frame(0x02, &buf[..chunk])?;
        Ok(chunk)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<S: ClientStream> ClientStream for WsClientStream<S> {
    fn set_read_timeout_opt(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout_opt(dur)
    }
}

pub fn ws_accept_key(key: &str) -> String {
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
    fn rfc6455_accept_key_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
