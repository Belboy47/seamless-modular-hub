mod support;

use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use support::{
    handshake_tls_device, mcp_device_info, read_call_frame, read_device_info_call, seed_db,
    spawn_test_server, write_resp_frame, TempDir, CALL, RESP,
};

const MAX_INFLIGHT_RPC: usize = 16;
const MAX_QUEUED_RPC: usize = 32;

/// Drives the real compiled `smh-server` binary over TLS 1.3 + HTTP `/mcp`
/// in BOTH runtime modes (async tokio and `--threaded` blocking).
#[test]
fn real_server_both_modes_post_send_timeout_no_retry_recovery_and_disconnect() {
    for mode in ["async", "threaded"] {
        let tmp = TempDir::new(mode);
        let device = "synth-dev";
        let token = "synthetic-test-bearer-token-011e";
        let seed_byte = if mode == "async" { 11u8 } else { 22u8 };
        let signing = SigningKey::from_bytes(&[seed_byte; 32]);
        seed_db(&tmp.0, device, &signing.verifying_key().to_bytes(), token);

        let srv = spawn_test_server(&tmp.0, mode, "1000", Duration::from_secs(10));
        let (mut peer, ack) = handshake_tls_device(&srv.listen_addr, srv.hub_fp, device, &signing);
        assert_eq!(&ack, b"OK\n", "mode={mode}");

        // 1) Post-send timeout: peer reads CALL #1 and stalls past 1000ms.
        let dash_clone = srv.dash_addr.clone();
        let call1 = thread::spawn(move || mcp_device_info(&dash_clone, token, device, 1));
        let frame1 = read_device_info_call(&mut peer);
        let call1_id = frame1["id"].as_u64().unwrap();
        let resp1 = call1.join().unwrap();
        let text1 = resp1["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(resp1["result"]["isError"], true, "mode={mode}");
        assert!(
            text1.contains("timed out") && text1.contains("delivery state unknown"),
            "mode={mode} expected honest post-send timeout, got: {text1}"
        );
        assert!(!text1.contains("request not sent"), "mode={mode}: {text1}");

        // 2) Zero eager retries & clean recovery.
        let dash_clone = srv.dash_addr.clone();
        let call2 = thread::spawn(move || mcp_device_info(&dash_clone, token, device, 2));
        let frame2 = read_device_info_call(&mut peer);
        let call2_id = frame2["id"].as_u64().unwrap();
        assert_ne!(call1_id, call2_id, "mode={mode} saw unexpected retry of call 1");
        write_resp_frame(&mut peer, call2_id, true, json!({ "mode": mode, "ok": true }));
        let resp2 = call2.join().unwrap();
        assert_ne!(resp2["result"]["isError"], true, "mode={mode} recovery failed: {resp2}");

        // 3) Post-send disconnect: peer reads CALL #3 and immediately drops socket.
        let dash_clone = srv.dash_addr.clone();
        let call3 = thread::spawn(move || mcp_device_info(&dash_clone, token, device, 3));
        let _frame3 = read_device_info_call(&mut peer);
        drop(peer);
        let resp3 = call3.join().unwrap();
        let text3 = resp3["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(resp3["result"]["isError"], true, "mode={mode}");
        assert!(
            text3.contains("disconnected") && text3.contains("delivery state unknown"),
            "mode={mode} expected honest post-send disconnect, got: {text3}"
        );
    }
}

/// Deterministic synthetic loopback TCP harness reproducing the exact 005E
/// queue + expiry dispatch contract (`MAX_INFLIGHT_RPC = 16`, `MAX_QUEUED_RPC = 32`).
/// Distinct from the real HTTP `/mcp` test above because `tiny_http` dashboard
/// uses `HTTP_WORKERS = 8` and cannot hold 48+ concurrent HTTP calls at once.
struct SynthRpcCall {
    id: u64,
    deadline: Instant,
    reply: mpsc::Sender<std::io::Result<Vec<u8>>>,
}

fn dispatch_or_expire(call: SynthRpcCall, now: Instant) -> Option<SynthRpcCall> {
    if now >= call.deadline {
        let _ = call.reply.send(Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "hub rpc expired in queue before dispatch (request not sent)",
        )));
        return None;
    }
    Some(call)
}

#[test]
fn loopback_saturation_unsent_expiry_never_observed_and_recovery() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::sync_channel::<SynthRpcCall>(MAX_QUEUED_RPC);

    let dispatcher = thread::spawn(move || {
        let (mut srv, _) = listener.accept().unwrap();
        srv.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        type PendingMap = HashMap<u64, (Instant, mpsc::Sender<std::io::Result<Vec<u8>>>)>;
        let mut pending: PendingMap = HashMap::new();
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            let now = Instant::now();
            pending.retain(|_, (deadline, _)| now < *deadline);
            while pending.len() < MAX_INFLIGHT_RPC {
                let Ok(call) = rx.try_recv() else {
                    break;
                };
                let Some(call) = dispatch_or_expire(call, Instant::now()) else {
                    continue;
                };
                let payload = serde_json::to_vec(&json!({ "id": call.id })).unwrap();
                srv.write_all(CALL).unwrap();
                srv.write_all(&(payload.len() as u32).to_be_bytes())
                    .unwrap();
                srv.write_all(&payload).unwrap();
                srv.flush().unwrap();
                pending.insert(call.id, (call.deadline, call.reply));
            }
            let mut tag = [0u8; 5];
            match srv.read_exact(&mut tag) {
                Ok(()) if &tag == RESP => {
                    let mut len_buf = [0u8; 4];
                    srv.read_exact(&mut len_buf).unwrap();
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut payload = vec![0u8; len];
                    srv.read_exact(&mut payload).unwrap();
                    let val: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                    let id = val["id"].as_u64().unwrap();
                    if let Some((_, reply)) = pending.remove(&id) {
                        let _ = reply.send(Ok(payload));
                    }
                }
                Ok(()) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
    });

    let mut peer = TcpStream::connect(addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(250))).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut inflight_rxs = Vec::new();
    for id in 1..=(MAX_INFLIGHT_RPC as u64) {
        let (reply, r) = mpsc::channel();
        tx.try_send(SynthRpcCall {
            id,
            deadline: Instant::now() + Duration::from_secs(3),
            reply,
        })
        .unwrap();
        inflight_rxs.push((id, r));
    }
    let mut observed_inflight = Vec::new();
    for _ in 0..MAX_INFLIGHT_RPC {
        observed_inflight.push(read_call_frame(&mut peer).unwrap()["id"].as_u64().unwrap());
    }
    assert_eq!(observed_inflight.len(), MAX_INFLIGHT_RPC);

    let mut queued_rxs = Vec::new();
    let short_deadline = Instant::now() + Duration::from_millis(150);
    for offset in 1..=(MAX_QUEUED_RPC as u64) {
        let id = 100 + offset;
        let (reply, r) = mpsc::channel();
        tx.try_send(SynthRpcCall {
            id,
            deadline: short_deadline,
            reply,
        })
        .unwrap();
        queued_rxs.push((id, r));
    }

    let (overflow_reply, _) = mpsc::channel();
    assert!(matches!(
        tx.try_send(SynthRpcCall {
            id: 999,
            deadline: Instant::now() + Duration::from_secs(2),
            reply: overflow_reply,
        }),
        Err(mpsc::TrySendError::Full(_))
    ));

    thread::sleep(Duration::from_millis(220));
    for id in observed_inflight {
        write_resp_frame(&mut peer, id, true, json!({ "ok": true }));
    }
    for (id, r) in inflight_rxs {
        assert!(r.recv_timeout(Duration::from_secs(1)).unwrap().is_ok(), "inflight {id}");
    }
    for (id, r) in queued_rxs {
        let err = r.recv_timeout(Duration::from_secs(1)).unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut, "queued {id}");
        assert!(err.to_string().contains("request not sent"), "queued {id}");
    }

    let (rec_reply, rec_rx) = mpsc::channel();
    tx.try_send(SynthRpcCall {
        id: 500,
        deadline: Instant::now() + Duration::from_secs(2),
        reply: rec_reply,
    })
    .unwrap();
    let rec_frame = read_call_frame(&mut peer).unwrap();
    assert_eq!(rec_frame["id"].as_u64().unwrap(), 500);
    write_resp_frame(&mut peer, 500, true, json!({ "recovered": true }));
    assert!(rec_rx.recv_timeout(Duration::from_secs(1)).unwrap().is_ok());

    drop(tx);
    drop(peer);
    let _ = dispatcher.join();
}
