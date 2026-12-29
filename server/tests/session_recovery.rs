mod support;

use ed25519_dalek::SigningKey;
use serde_json::json;
use std::{thread, time::Duration};
use support::{
    handshake_tls_device, mcp_device_info, read_device_info_call, seed_db, spawn_test_server,
    write_resp_frame, TempDir,
};

#[test]
fn duplicate_connection_rejected_without_evicting_active_and_reconnect_has_no_replay() {
    for mode in ["async", "threaded"] {
        let tmp = TempDir::new(mode);
        let device = "synth-rec-dev";
        let token = "synthetic-recovery-token-011e";
        let signing = SigningKey::from_bytes(&[if mode == "async" { 31u8 } else { 42u8 }; 32]);
        seed_db(&tmp.0, device, &signing.verifying_key().to_bytes(), token);

        let srv = spawn_test_server(&tmp.0, mode, "2000", Duration::from_secs(10));

        // 1) Session 1 connects cleanly.
        let (mut s1, ack1) = handshake_tls_device(&srv.listen_addr, srv.hub_fp, device, &signing);
        assert_eq!(&ack1, b"OK\n", "mode={mode}");

        // 2) Duplicate Session 2 is rejected with NO\n and must NOT evict Session 1.
        let (s2, ack2) = handshake_tls_device(&srv.listen_addr, srv.hub_fp, device, &signing);
        assert_eq!(&ack2, b"NO\n", "mode={mode} duplicate must be rejected");
        drop(s2);

        // 3) Confirm Session 1 is still active and handles RPC #1 cleanly.
        let d = srv.dash_addr.clone();
        let c1 = thread::spawn(move || mcp_device_info(&d, token, device, 1));
        let f1 = read_device_info_call(&mut s1);
        let id1 = f1["id"].as_u64().unwrap();
        write_resp_frame(&mut s1, id1, true, json!({ "session": 1 }));
        assert_ne!(c1.join().unwrap()["result"]["isError"], true, "mode={mode} s1 evicted!");

        // 4) In-flight RPC #2 drops mid-flight -> honest disconnected + unknown delivery state.
        let d = srv.dash_addr.clone();
        let c2 = thread::spawn(move || mcp_device_info(&d, token, device, 2));
        let f2 = read_device_info_call(&mut s1);
        let id2 = f2["id"].as_u64().unwrap();
        drop(s1);
        let r2 = c2.join().unwrap();
        let t2 = r2["result"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(r2["result"]["isError"], true, "mode={mode}");
        assert!(
            t2.contains("disconnected") && t2.contains("delivery state unknown"),
            "mode={mode} {t2}"
        );

        // 5) Reconnect as Session 3 -> verify OK\n and NO replay of id2.
        let mut s3_opt = None;
        for _ in 0..20 {
            let (s, ack) = handshake_tls_device(&srv.listen_addr, srv.hub_fp, device, &signing);
            if &ack == b"OK\n" {
                s3_opt = Some(s);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        let mut s3 = s3_opt.expect("reconnect after disconnect must succeed");
        let d = srv.dash_addr.clone();
        let c3 = thread::spawn(move || mcp_device_info(&d, token, device, 3));
        let f3 = read_device_info_call(&mut s3);
        let id3 = f3["id"].as_u64().unwrap();
        assert_ne!(id3, id2, "mode={mode} replayed lost RPC id2 on reconnect!");
        write_resp_frame(&mut s3, id3, true, json!({ "session": 3 }));
        assert_ne!(c3.join().unwrap()["result"]["isError"], true, "mode={mode} s3 failed");
    }
}
