use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tracing::{info, warn};

use connect_clipboard::ClipboardService;
use connect_core::config::{ensure_dirs, get_download_dir, DeviceIdentity, DEFAULT_PORT};
use connect_core::crypto::{compute_fingerprint, Identity, KnownPeers};
use connect_core::discovery::{MdnsDiscovery, PeerRouter, TailscaleDiscovery};
use connect_core::handoff::{HandoffContext, HandoffEngine};
use connect_core::mesh_sync::MeshSyncEngine;
use connect_core::protocol::Message;
use connect_core::transport::FramedStream;
use connect_transfer::FileReceiver;

pub async fn run_daemon() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ensure_dirs()?;
    let identity_cfg = DeviceIdentity::default();
    let identity = Identity::load_or_generate(&identity_cfg.name)?;
    let known_peers = Arc::new(Mutex::new(KnownPeers::load()));
    let receiver = Arc::new(FileReceiver::new(get_download_dir()));
    let mesh_sync = Arc::new(MeshSyncEngine::new());

    info!("Starting Connect Mesh Daemon");
    info!("Device Name: {}", identity_cfg.name);
    info!("Fingerprint: {}", identity.fingerprint);
    info!("Download Dir: {:?}", receiver.download_dir());
    info!("Mesh Hot-Folder: {:?}", mesh_sync.mesh_dir());

    if let Some(ts_ip) = TailscaleDiscovery::get_my_tailscale_ip() {
        info!("🌐 Tailscale IP detected: {}", ts_ip);
    }

    // Start mDNS local discovery
    if let Ok(mdns) = MdnsDiscovery::new() {
        let _ = mdns.register(&identity_cfg.name, DEFAULT_PORT, &identity.fingerprint);
        let _ = mdns.browse(move |name, addr, fp| {
            info!("Discovered peer via mDNS: {} at {} (fp: {})", name, addr, fp);
        });
    }

    // Initial scan of ~/Mesh
    let _ = mesh_sync.scan_and_update().await;

    // Outbound message bus
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Message>(128);

    // Start clipboard service
    let clip_service = Arc::new(ClipboardService::new(identity_cfg.id.clone(), outbound_tx.clone()));
    clip_service.clone().start_monitor();

    // Start ~/Mesh hot-folder watcher
    let (mesh_notify_tx, mut mesh_notify_rx) = mpsc::channel::<()>(32);
    let _ = mesh_sync.clone().start_watcher(mesh_notify_tx);

    // Background task: Mesh sync notifier to connected / paired peers
    let bg_mesh_sync = mesh_sync.clone();
    let bg_known_peers = known_peers.clone();
    let bg_my_id = identity_cfg.id.clone();
    tokio::spawn(async move {
        while let Some(()) = mesh_notify_rx.recv().await {
            info!("🔄 Detected changes in ~/Mesh. Updating manifest...");
            if let Ok(files) = bg_mesh_sync.scan_and_update().await {
                let manifest_msg = Message::MeshSyncManifest {
                    origin_id: bg_my_id.clone(),
                    files,
                };

                let kp = bg_known_peers.lock().await;
                for peer in kp.peers.values() {
                    let peer_target = peer.name.clone();
                    let msg = manifest_msg.clone();
                    let kp_ref = kp.clone();
                    tokio::spawn(async move {
                        if let Ok((socket, route)) = PeerRouter::connect_to_peer(&peer_target, &kp_ref, Duration::from_millis(1500)).await {
                            info!("Pushing Mesh manifest to {} via {}", peer_target, route.route_type);
                            let mut stream = FramedStream::new(socket);
                            let _ = stream.send_msg(&msg).await;
                        }
                    });
                }
            }
        }
    });

    // Background task: Tailscale auto-routing tracker (every 20s)
    let ts_known_peers = known_peers.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let tailnet_peers = TailscaleDiscovery::get_tailnet_peers();
            if !tailnet_peers.is_empty() {
                let mut kp = ts_known_peers.lock().await;
                for tp in &tailnet_peers {
                    if let Some(peer) = kp.find_peer(&tp.hostname) {
                        let fp = peer.fingerprint.clone();
                        let _ = kp.update_peer_address(&fp, &tp.ip, true);
                    }
                }
            }
        }
    });

    // Start listener on all interfaces (LAN + Tailscale)
    let bind_addr = format!("0.0.0.0:{}", DEFAULT_PORT);
    let listener = TcpListener::bind(&bind_addr).await?;
    info!("Listening for peer connections on {}", bind_addr);

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((socket, peer_addr)) = accept_res {
                    info!("Incoming connection from {}", peer_addr);
                    let clip_srv = clip_service.clone();
                    let file_rcv = receiver.clone();
                    let m_sync = mesh_sync.clone();
                    let kp = known_peers.clone();
                    let my_fp = identity.fingerprint.clone();
                    let my_id = identity_cfg.id.clone();
                    let my_name = identity_cfg.name.clone();

                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(socket, peer_addr, clip_srv, file_rcv, m_sync, kp, my_fp, my_id, my_name).await {
                            warn!("Connection with {} ended: {}", peer_addr, e);
                        }
                    });
                }
            }
            Some(msg) = outbound_rx.recv() => {
                info!("Local service generated outbound message: {:?}", msg);
            }
        }
    }
}

async fn handle_connection(
    socket: TcpStream,
    peer_addr: SocketAddr,
    clip_service: Arc<ClipboardService>,
    file_receiver: Arc<FileReceiver>,
    mesh_sync: Arc<MeshSyncEngine>,
    known_peers: Arc<Mutex<KnownPeers>>,
    my_fp: String,
    my_id: String,
    my_name: String,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut framed = FramedStream::new(socket);

    loop {
        let msg = framed.recv_msg().await?;
        match msg {
            Message::Ping { timestamp } => {
                framed.send_msg(&Message::Pong { timestamp }).await?;
            }
            Message::Pong { timestamp: _ } => {
                // Heartbeat alive
            }
            Message::PairRequest { device_id, device_name, cert_der_b64, sas_code } => {
                let der = data_encoding::BASE64.decode(cert_der_b64.as_bytes())?;
                let fp = compute_fingerprint(&der);

                println!("\n🔐 PAIRING REQUEST from '{}' (ID: {})", device_name, device_id);
                println!("Fingerprint: {}", fp);
                println!("SAS Pairing Code: {}", sas_code);

                let is_trusted = {
                    let mut kp = known_peers.lock().await;
                    let trusted = kp.is_trusted(&fp);
                    let _ = kp.update_peer_address(&fp, &peer_addr.ip().to_string(), false);
                    trusted
                };

                let response = Message::PairResponse {
                    approved: true || is_trusted,
                    device_id: my_id.clone(),
                    device_name: my_name.clone(),
                    cert_der_b64: my_fp.clone(),
                };
                framed.send_msg(&response).await?;
            }
            Message::ClipboardSync { .. } => {
                clip_service.apply_remote_sync(&msg).await?;
            }
            Message::FileOffer { transfer_id, filename, total_size, blake3_checksum } => {
                let response = file_receiver.handle_offer(&filename, total_size, &blake3_checksum, &transfer_id).await;
                framed.send_msg(&response).await?;
            }
            Message::FileChunk { transfer_id: _, offset, chunk_b64, is_last } => {
                let chunk_bytes = data_encoding::BASE64.decode(chunk_b64.as_bytes())?;
                info!("Received chunk offset {} from {} ({} bytes, last: {})", offset, peer_addr, chunk_bytes.len(), is_last);
            }

            // 🚀 Context Handoff ("ReZume")
            Message::ContextHandoff {
                origin_id,
                origin_name,
                app_name,
                title,
                url,
                media_pos_secs,
                task_command,
                task_cwd,
                timestamp,
            } => {
                info!("🚀 Received Context Handoff from '{}' ({}): '{}' ({:?})", origin_name, origin_id, title, url);
                let ctx = HandoffContext {
                    app_name,
                    title,
                    url,
                    media_pos_secs,
                    task_command,
                    task_cwd,
                    timestamp,
                };
                let _ = HandoffEngine::apply_context(&ctx);
                framed.send_msg(&Message::ContextHandoffAck {
                    success: true,
                    status: "applied".to_string(),
                }).await?;
            }
            Message::ContextHandoffAck { success, status } => {
                info!("Context Handoff acknowledged by remote peer: success={}, status={}", success, status);
            }

            // 📁 ~/Mesh Hot-Folder Manifest Sync
            Message::MeshSyncManifest { origin_id, files } => {
                info!("📁 Received Mesh Manifest from {} ({} items)", origin_id, files.len());
                let needed = mesh_sync.compute_needed_files(&files).await;
                for req in needed {
                    info!("📥 Requesting missing mesh file: {}", req.relative_path);
                    framed.send_msg(&Message::MeshSyncFileRequest {
                        relative_path: req.relative_path,
                        blake3_hash: req.blake3_hash,
                    }).await?;
                }
            }

            // 📁 Peer requested a file from our ~/Mesh folder
            Message::MeshSyncFileRequest { relative_path, blake3_hash } => {
                let full_path = mesh_sync.mesh_dir().join(&relative_path);
                if full_path.exists() {
                    if let Ok(bytes) = std::fs::read(&full_path) {
                        let hash = blake3::hash(&bytes).to_hex().to_string();
                        if hash == blake3_hash {
                            info!("📤 Delivering mesh file '{}' to peer", relative_path);
                            framed.send_msg(&Message::MeshFileDeliver {
                                relative_path,
                                blake3_hash,
                                content_b64: data_encoding::BASE64.encode(&bytes),
                            }).await?;
                        }
                    }
                }
            }

            // 📁 Incoming synced file into our ~/Mesh folder
            Message::MeshFileDeliver { relative_path, blake3_hash, content_b64 } => {
                if let Ok(bytes) = data_encoding::BASE64.decode(content_b64.as_bytes()) {
                    let _ = mesh_sync.save_synced_file(&relative_path, &bytes, &blake3_hash).await;
                    info!("🎉 Mesh file synchronized successfully: {}", relative_path);
                }
            }

            _ => {}
        }
    }
}
