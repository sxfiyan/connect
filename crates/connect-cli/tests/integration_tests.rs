use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, TcpStream};

use connect::daemon::{spawn_daemon_with_listener, validate_der_cert, DaemonConfig, DaemonState};
use connect_clipboard::{AntiLoopTracker, ClipboardService, Sanitizer};
use connect_core::crypto::{compute_fingerprint, KnownPeers, PeerEntry};
use connect_core::discovery::PeerRouter;
use connect_core::protocol::Message;
use connect_core::transport::FramedStream;

fn make_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("connect-test-{}-{}", label, nanos));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_valid_der_cert(fill: u8) -> Vec<u8> {
    let mut der = vec![0x30, 0x40];
    der.extend(std::iter::repeat(fill).take(64));
    der
}

#[tokio::test]
async fn clipboard_anti_loop_and_sensitivity_filter() {
    let tracker = AntiLoopTracker::new("local-node".to_string());
    assert!(tracker.check_and_update_hash("h1").await);
    assert!(!tracker.check_and_update_hash("h1").await);
    assert!(tracker.check_and_update_hash("h2").await);

    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let svc = ClipboardService::new("local-node".to_string(), tx);

    // Self-origin message must be ignored
    let self_msg = Message::ClipboardSync {
        origin_id: "local-node".to_string(),
        sequence: 1,
        blake3_hash: "abc".to_string(),
        content_type: "text".to_string(),
        payload_b64: data_encoding::BASE64.encode(b"echo-test"),
        is_sensitive: false,
    };
    svc.apply_remote_sync(&self_msg).await.unwrap();
    assert!(!svc.tracker().is_inhibited());

    // Sensitive token must be detected and ignored
    assert!(Sanitizer::is_password_or_token("ghp_1234567890abcdef"));
    let sensitive_msg = Message::ClipboardSync {
        origin_id: "remote-node".to_string(),
        sequence: 2,
        blake3_hash: "def".to_string(),
        content_type: "text".to_string(),
        payload_b64: data_encoding::BASE64.encode(b"ghp_1234567890abcdef"),
        is_sensitive: true,
    };
    svc.apply_remote_sync(&sensitive_msg).await.unwrap();
    assert!(!svc.tracker().is_inhibited());
}

#[tokio::test]
async fn peer_router_resolution_and_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reachable_addr = listener.local_addr().unwrap();

    let mut known = KnownPeers::default();
    known.peers.insert(
        "DE:AD:BE:EF".to_string(),
        PeerEntry {
            id: "peer-router-test".to_string(),
            name: "workstation".to_string(),
            fingerprint: "DE:AD:BE:EF".to_string(),
            cert_der_b64: data_encoding::BASE64.encode(&make_valid_der_cert(0x11)),
            added_at: 1,
            last_seen_ip: Some("127.0.0.1:1".to_string()),
            tailscale_ip: Some(reachable_addr.to_string()),
            tailscale_hostname: Some("workstation-ts".to_string()),
        },
    );

    let candidates = PeerRouter::resolve_candidates("workstation", &known);
    assert_eq!(candidates[0].route_type, "LAN");
    assert_eq!(candidates[1].route_type, "Tailscale (Cached)");
    assert_eq!(candidates[2].route_type, "mDNS");

    let (_stream, route) =
        PeerRouter::connect_to_peer("workstation", &known, Duration::from_millis(500))
            .await
            .unwrap();
    assert_eq!(route.route_type, "Tailscale (Cached)");
    assert_eq!(route.addr, reachable_addr.to_string());
}

#[tokio::test]
async fn loopback_daemon_pairing_clipboard_handoff_transfer_and_state() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("debug")
        .with_test_writer()
        .try_init();
    std::env::set_var("CONNECT_HEADLESS", "1");

    let root = make_temp_dir("loopback");
    let config_dir = root.join("config");
    let download_dir = root.join("downloads");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&download_dir).unwrap();

    let daemon_der = make_valid_der_cert(0xAA);
    let daemon_fp = compute_fingerprint(&daemon_der);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cfg = DaemonConfig {
        device_id: "daemon-test-id".to_string(),
        device_name: "daemon-test".to_string(),
        cert_der: daemon_der.clone(),
        fingerprint: daemon_fp.clone(),
        config_dir: config_dir.clone(),
        download_dir: download_dir.clone(),
        auto_approve: true,
        enable_mdns: false,
        enable_clipboard_monitor: false,
        enable_mesh_watcher: false,
        state_write_interval: Duration::from_millis(100),
        initial_known_peers: Some(KnownPeers::default()),
    };

    let handle = spawn_daemon_with_listener(listener, cfg).await.unwrap();
    let daemon_addr = handle.local_addr;

    // 1. Pairing: invalid DER should be rejected, valid DER should be approved & persisted
    {
        let stream = TcpStream::connect(daemon_addr).await.unwrap();
        let mut framed = FramedStream::new(stream);

        framed
            .send_msg(&Message::PairRequest {
                device_id: "bad-peer".to_string(),
                device_name: "bad-peer".to_string(),
                cert_der_b64: "not-valid-der".to_string(),
                sas_code: "000000".to_string(),
            })
            .await
            .unwrap();

        match framed.recv_msg().await.unwrap() {
            Message::PairResponse { approved, .. } => assert!(!approved),
            other => panic!("Expected PairResponse, got {:?}", other),
        }

        let client_der = make_valid_der_cert(0xBB);
        let client_fp = compute_fingerprint(&client_der);
        framed
            .send_msg(&Message::PairRequest {
                device_id: "client-1".to_string(),
                device_name: "client-mac".to_string(),
                cert_der_b64: data_encoding::BASE64.encode(&client_der),
                sas_code: "123456".to_string(),
            })
            .await
            .unwrap();

        match framed.recv_msg().await.unwrap() {
            Message::PairResponse {
                approved,
                device_id,
                cert_der_b64,
                ..
            } => {
                assert!(approved);
                assert_eq!(device_id, "daemon-test-id");
                let decoded = validate_der_cert(&cert_der_b64).unwrap();
                assert_eq!(compute_fingerprint(&decoded), daemon_fp);
            }
            other => panic!("Expected PairResponse, got {:?}", other),
        }

        let kp_json = std::fs::read_to_string(config_dir.join("known_peers.json")).unwrap();
        let kp: KnownPeers = serde_json::from_str(&kp_json).unwrap();
        assert!(kp.is_trusted(&client_fp));
    }

    // 2. ContextHandoff -> ContextHandoffAck + latest_handoff.json
    {
        let stream = TcpStream::connect(daemon_addr).await.unwrap();
        let mut framed = FramedStream::new(stream);

        framed
            .send_msg(&Message::ContextHandoff {
                origin_id: "client-1".to_string(),
                origin_name: "client-mac".to_string(),
                app_name: "Safari".to_string(),
                title: "Connect Docs".to_string(),
                url: Some("https://example.com/connect".to_string()),
                media_pos_secs: None,
                task_command: None,
                task_cwd: None,
                timestamp: 1700000123,
            })
            .await
            .unwrap();

        match framed.recv_msg().await.unwrap() {
            Message::ContextHandoffAck { success, status } => {
                assert!(success);
                assert_eq!(status, "applied");
            }
            other => panic!("Expected ContextHandoffAck, got {:?}", other),
        }

        assert!(config_dir.join("latest_handoff.json").exists());
    }

    // 3. File transfer: FileOffer -> FileAccept -> FileChunk -> FileComplete
    {
        let stream = TcpStream::connect(daemon_addr).await.unwrap();
        let mut framed = FramedStream::new(stream);

        let payload = b"hello connect mesh transfer!";
        let checksum = blake3::hash(payload).to_hex().to_string();
        let transfer_id = "xfer-1".to_string();

        framed
            .send_msg(&Message::FileOffer {
                transfer_id: transfer_id.clone(),
                filename: "greeting.txt".to_string(),
                total_size: payload.len() as u64,
                blake3_checksum: checksum.clone(),
            })
            .await
            .unwrap();

        match framed.recv_msg().await.unwrap() {
            Message::FileAccept {
                transfer_id: tid,
                start_offset,
            } => {
                assert_eq!(tid, transfer_id);
                assert_eq!(start_offset, 0);
            }
            other => panic!("Expected FileAccept, got {:?}", other),
        }

        framed
            .send_msg(&Message::FileChunk {
                transfer_id: transfer_id.clone(),
                offset: 0,
                chunk_b64: data_encoding::BASE64.encode(payload),
                is_last: true,
            })
            .await
            .unwrap();

        framed
            .send_msg(&Message::FileComplete {
                transfer_id,
                blake3_checksum: checksum,
            })
            .await
            .unwrap();

        // Wait briefly for daemon to write and rename the file
        let saved_path = download_dir.join("greeting.txt");
        for _ in 0..20 {
            if saved_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(std::fs::read(&saved_path).unwrap(), payload);
    }

    // 4. Outbound ClipboardSync broadcast to a reachable paired peer
    {
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();

        let peer_der = make_valid_der_cert(0xCC);
        let peer_fp = compute_fingerprint(&peer_der);
        {
            let mut kp = handle.known_peers.lock().await;
            kp.peers.insert(
                peer_fp.clone(),
                PeerEntry {
                    id: "mock-peer-id".to_string(),
                    name: "mock-peer".to_string(),
                    fingerprint: peer_fp,
                    cert_der_b64: data_encoding::BASE64.encode(&peer_der),
                    added_at: 1,
                    last_seen_ip: Some(peer_addr.to_string()),
                    tailscale_ip: None,
                    tailscale_hostname: None,
                },
            );
        }

        let clip_msg = Message::ClipboardSync {
            origin_id: "daemon-test-id".to_string(),
            sequence: 42,
            blake3_hash: blake3::hash(b"copied text").to_hex().to_string(),
            content_type: "text".to_string(),
            payload_b64: data_encoding::BASE64.encode(b"copied text"),
            is_sensitive: false,
        };

        handle.outbound_tx.send(clip_msg.clone()).await.unwrap();

        let (socket, _) = tokio::time::timeout(Duration::from_secs(2), peer_listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut peer_framed = FramedStream::new(socket);
        let received = peer_framed.recv_msg().await.unwrap();
        assert_eq!(received, clip_msg);
    }

    // 5. Verify daemon_state.json is written with live state
    tokio::time::sleep(Duration::from_millis(200)).await;
    let state_json = std::fs::read_to_string(config_dir.join("daemon_state.json")).unwrap();
    let state: DaemonState = serde_json::from_str(&state_json).unwrap();
    assert_eq!(state.device_id, "daemon-test-id");
    assert_eq!(state.device_name, "daemon-test");
    assert!(!state.connected_peers.is_empty());
    assert_eq!(state.active_route.as_deref(), Some("LAN"));
    assert!(state.latest_handoff.is_some());

    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);
}
