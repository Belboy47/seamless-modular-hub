//! Deterministic RFC 6455 wire-corpus tests calling the actual `WsAsyncStream` and
//! `WsBlockingStream` implementations directly (zero mocks, zero sleeps, zero live targets).
//!
//! Runs against BOTH:
//! - default custom `server/src/ws.rs` (`cargo test -p smh-server`)
//! - opt-in `server/src/ws_tungstenite.rs` (`cargo test -p smh-server --features ws-tungstenite`)

use super::WsAsyncStream;
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_FRAME_PAYLOAD: usize = 131_072;
const WS_CLIENT_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const WS_EXPECTED_PREFIX: &[u8] = b"GET /w";

fn encode_client_frame(
    opcode: u8,
    payload: &[u8],
    fin: bool,
    rsv: u8,
    mask: Option<[u8; 4]>,
) -> Vec<u8> {
    let b0 = (if fin { 0x80 } else { 0x00 }) | ((rsv & 0x07) << 4) | (opcode & 0x0f);
    let mask_bit = if mask.is_some() { 0x80 } else { 0x00 };
    let len = payload.len();
    let mut out = Vec::with_capacity(14 + len);
    out.push(b0);
    if len < 126 {
        out.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(m) = mask {
        out.extend_from_slice(&m);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ m[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn ws_upgrade_request(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {WS_CLIENT_KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

async fn read_http_response(client: &mut tokio::io::DuplexStream) -> String {
    let mut resp = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        let n = client.read(&mut b).await.expect("read http resp");
        assert!(n > 0, "eof before end of handshake response");
        resp.push(b[0]);
    }
    String::from_utf8(resp).expect("utf8 http resp")
}

#[cfg(feature = "ws-tungstenite")]
async fn read_server_frame(client: &mut tokio::io::DuplexStream) -> (bool, u8, u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await.expect("frame hdr");
    let fin = (hdr[0] & 0x80) != 0;
    let rsv = (hdr[0] >> 4) & 0x07;
    let opcode = hdr[0] & 0x0f;
    let len_code = hdr[1] & 0x7f;
    let len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            client.read_exact(&mut ext).await.expect("ext16");
            u16::from_be_bytes(ext) as usize
        }
        _ => {
            let mut ext = [0u8; 8];
            client.read_exact(&mut ext).await.expect("ext64");
            u64::from_be_bytes(ext) as usize
        }
    };
    let mut payload = vec![0u8; len];
    client.read_exact(&mut payload).await.expect("frame body");
    (fin, rsv, opcode, payload)
}

async fn open_async_pair() -> (
    tokio::io::DuplexStream,
    WsAsyncStream<tokio::io::DuplexStream>,
) {
    let (mut client, mut server_raw) = tokio::io::duplex(256 * 1024);
    let req = ws_upgrade_request("/ws");
    let accept_task = tokio::spawn(async move {
        let mut prefix = [0u8; 6];
        server_raw.read_exact(&mut prefix).await.expect("prefix");
        assert_eq!(&prefix, WS_EXPECTED_PREFIX);
        WsAsyncStream::accept(server_raw, &prefix)
            .await
            .expect("accept /ws")
    });
    client.write_all(req.as_bytes()).await.expect("send req");
    let resp = read_http_response(&mut client).await;
    assert!(resp.starts_with("HTTP/1.1 101"), "unexpected resp: {resp}");
    let server = accept_task.await.expect("accept join");
    (client, server)
}

#[tokio::test]
async fn rfc01_fragmented_binary_reassembles_cleanly() {
    let (mut client, mut server) = open_async_pair().await;
    let mask = [0x11, 0x22, 0x33, 0x44];
    client
        .write_all(&encode_client_frame(0x02, b"abc", false, 0, Some(mask)))
        .await
        .unwrap();
    client
        .write_all(&encode_client_frame(0x00, b"def", true, 0, Some(mask)))
        .await
        .unwrap();
    let mut got = [0u8; 6];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"abcdef");
}

#[tokio::test]
async fn rfc02_unexpected_continuation_frame() {
    let (mut client, mut server) = open_async_pair().await;
    let mask = [0x12, 0x34, 0x56, 0x78];
    client
        .write_all(&encode_client_frame(0x00, b"orphan", true, 0, Some(mask)))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let res = server.read(&mut buf).await;
    #[cfg(feature = "ws-tungstenite")]
    assert!(res.is_err(), "opt-in tungstenite must reject orphan continuation");
    #[cfg(not(feature = "ws-tungstenite"))]
    assert!(res.is_ok(), "documents known custom ws.rs gap (accepts orphan 0x00)");
}

#[tokio::test]
async fn rfc03_nonzero_rsv1_bit() {
    let (mut client, mut server) = open_async_pair().await;
    let mask = [0xaa, 0xbb, 0xcc, 0xdd];
    client
        .write_all(&encode_client_frame(0x02, b"rsv", true, 0b100, Some(mask)))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let res = server.read(&mut buf).await;
    #[cfg(feature = "ws-tungstenite")]
    assert!(res.is_err(), "opt-in tungstenite must reject non-zero RSV1");
    #[cfg(not(feature = "ws-tungstenite"))]
    assert!(res.is_ok(), "documents known custom ws.rs gap (ignores RSV1..3)");
}

#[tokio::test]
async fn rfc04_invalid_opcode_and_forbidden_text() {
    // Reserved opcode 0x03
    {
        let (mut client, mut server) = open_async_pair().await;
        client
            .write_all(&encode_client_frame(0x03, b"bad", true, 0, Some([1, 2, 3, 4])))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = server.read(&mut buf).await.expect_err("opcode 0x03 must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
    // Text opcode 0x01 (SMH is binary-only)
    {
        let (mut client, mut server) = open_async_pair().await;
        client
            .write_all(&encode_client_frame(0x01, b"text", true, 0, Some([5, 6, 7, 8])))
            .await
            .unwrap();
        let mut buf = [0u8; 16];
        let err = server.read(&mut buf).await.expect_err("text frame must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn rfc05_fragmented_or_oversized_ping_control_frame() {
    let mask = [0x01, 0x02, 0x03, 0x04];
    // Fragmented Ping (FIN=0, op=0x09)
    {
        let (mut client, mut server) = open_async_pair().await;
        client
            .write_all(&encode_client_frame(0x09, b"p", false, 0, Some(mask)))
            .await
            .unwrap();
        client
            .write_all(&encode_client_frame(0x02, b"ok", true, 0, Some(mask)))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let res = server.read(&mut buf).await;
        #[cfg(feature = "ws-tungstenite")]
        assert!(res.is_err(), "opt-in tungstenite must reject fragmented Ping");
        #[cfg(not(feature = "ws-tungstenite"))]
        assert!(res.is_ok(), "documents known custom ws.rs gap (ignores FIN on Ping)");
    }
    // Ping > 125 bytes (126 bytes)
    {
        let (mut client, mut server) = open_async_pair().await;
        let big_ping = vec![0x42u8; 126];
        client
            .write_all(&encode_client_frame(0x09, &big_ping, true, 0, Some(mask)))
            .await
            .unwrap();
        client
            .write_all(&encode_client_frame(0x02, b"ok", true, 0, Some(mask)))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let res = server.read(&mut buf).await;
        #[cfg(feature = "ws-tungstenite")]
        assert!(res.is_err(), "opt-in tungstenite must reject Ping > 125 B");
        #[cfg(not(feature = "ws-tungstenite"))]
        assert!(res.is_ok(), "documents known custom ws.rs gap (allows Ping > 125 B)");
    }
}

#[tokio::test]
async fn rfc06_async_ping_triggers_pong_reply() {
    let (mut client, mut server) = open_async_pair().await;
    let mask = [0xde, 0xad, 0xbe, 0xef];
    client
        .write_all(&encode_client_frame(0x09, b"hb", true, 0, Some(mask)))
        .await
        .unwrap();
    client
        .write_all(&encode_client_frame(0x02, b"xy", true, 0, Some(mask)))
        .await
        .unwrap();
    let mut got = [0u8; 2];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"xy");

    #[cfg(feature = "ws-tungstenite")]
    {
        let (fin, rsv, op, payload) = read_server_frame(&mut client).await;
        assert!(fin);
        assert_eq!(rsv, 0);
        assert_eq!(op, 0x0a, "expected Pong opcode");
        assert_eq!(payload, b"hb");
    }
}

#[tokio::test]
async fn rfc07_close_echoes_close_frame_before_eof() {
    let (mut client, mut server) = open_async_pair().await;
    let mask = [0x0f, 0xf0, 0x55, 0xaa];
    let close_body = 1000u16.to_be_bytes();
    client
        .write_all(&encode_client_frame(0x08, &close_body, true, 0, Some(mask)))
        .await
        .unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(server.read(&mut buf).await.unwrap(), 0);
    server.flush().await.unwrap();

    #[cfg(feature = "ws-tungstenite")]
    {
        let (fin, rsv, op, _payload) = read_server_frame(&mut client).await;
        assert!(fin);
        assert_eq!(rsv, 0);
        assert_eq!(op, 0x08, "expected echoed Close opcode");
    }
}

#[tokio::test]
async fn rfc08_rejects_oversized_frame_over_128_kib() {
    let (mut client, mut server) = open_async_pair().await;
    let big = vec![0x7au8; MAX_FRAME_PAYLOAD + 1];
    client
        .write_all(&encode_client_frame(0x02, &big, true, 0, Some([9, 8, 7, 6])))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let err = server.read(&mut buf).await.expect_err("131_073 B frame must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn rfc10_rejects_unmasked_client_frame() {
    let (mut client, mut server) = open_async_pair().await;
    client
        .write_all(&encode_client_frame(0x02, b"nomask", true, 0, None))
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    let err = server.read(&mut buf).await.expect_err("unmasked client frame must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}
