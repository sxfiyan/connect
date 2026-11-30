use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex};
use tracing::{debug, info, warn};

use connect_clipboard::ClipboardService;
use connect_core::config::{
    ensure_dirs, get_config_dir, get_download_dir, DeviceIdentity, DEFAULT_PORT,
};
use connect_core::crypto::{compute_fingerprint, Identity, KnownPeers, PeerEntry};
use connect_core::discovery::{MdnsDiscovery, PeerRouter, TailscaleDiscovery};
use connect_core::handoff::{HandoffContext, HandoffEngine};
use connect_core::mesh_sync::MeshSyncEngine;
use connect_core::protocol::Message;
use connect_core::transport::FramedStream;
use connect_transfer::FileReceiver;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConnectedPeerState {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub route_type: String,
    pub addr: String,
    pub last_seen: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct DaemonState {
    pub device_id: String,
    pub device_name: String,
    pub updated_at: u64,
    pub active_route: Option<String>,
    pub mesh_count: usize,
    pub connected_peers: Vec<ConnectedPeerState>,
    pub latest_handoff: Option<HandoffContext>,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub device_id: String,
    pub device_name: String,
    pub cert_der: Vec<u8>,
    pub fingerprint: String,
    pub config_dir: PathBuf,
    pub download_dir: PathBuf,
    pub auto_approve: bool,
    pub enable_mdns: bool,
    pub enable_clipboard_monitor: bool,
    pub enable_mesh_watcher: bool,
    pub state_write_interval: Duration,
    pub initial_known_peers: Option<KnownPeers>,
}

impl DaemonConfig {
    pub fn from_system(
        auto_approve: bool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        ensure_dirs()?;
        let identity_cfg = DeviceIdentity::default();
        let identity = Identity::load_or_generate(&identity_cfg.name)?;
        Ok(Self {
            device_id: identity_cfg.id,
            device_name: identity_cfg.name,
            cert_der: identity.cert_der,
            fingerprint: identity.fingerprint,
            config_dir: get_config_dir(),
            download_dir: get_download_dir(),
            auto_approve,
            enable_mdns: true,
            enable_clipboard_monitor: true,
            enable_mesh_watcher: true,
            state_write_interval: Duration::from_secs(2),
            initial_known_peers: None,
        })
    }
}

#[allow(dead_code)]
pub struct DaemonHandle {
    pub local_addr: SocketAddr,
    pub outbound_tx: mpsc::Sender<Message>,
    pub known_peers: Arc<Mutex<KnownPeers>>,
    pub shutdown_tx: watch::Sender<bool>,
    pub join_handle: tokio::task::JoinHandle<()>,
}

#[allow(dead_code)]
impl DaemonHandle {
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Validates that `cert_der_b64` decodes to a non-empty ASN.1 DER SEQUENCE (X.509 certificate).
pub fn validate_der_cert(cert_der_b64: &str) -> Result<Vec<u8>, String> {
    let der = data_encoding::BASE64
        .decode(cert_der_b64.as_bytes())
        .map_err(|e| format!("Invalid base64 certificate: {}", e))?;

    if der.len() < 32 || der[0] != 0x30 {
        return Err("Certificate is not a valid ASN.1 DER SEQUENCE".to_string());
    }

    let expected_len = if der[1] & 0x80 == 0 {
        2 + (der[1] as usize)
    } else {
        let num_len_bytes = (der[1] & 0x7f) as usize;
        if num_len_bytes == 0 || num_len_bytes > 4 || der.len() < 2 + num_len_bytes {
            return Err("Invalid ASN.1 DER length encoding".to_string());
        }
        let mut len: usize = 0;
        for &b in &der[2..2 + num_len_bytes] {
            len = (len << 8) | (b as usize);
        }
        2 + num_len_bytes + len
    };

    if expected_len != der.len() {
        return Err(format!(
            "DER certificate length mismatch: header says {}, actual {}",
            expected_len,
            der.len()
        ));
    }

    Ok(der)
}

fn save_known_peers_to_dir(config_dir: &Path, kp: &KnownPeers) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir)?;
    let path = config_dir.join("known_peers.json");
    let data = serde_json::to_string_pretty(kp).map_err(std::io::Error::other)?;
    std::fs::write(path, data)
}

fn load_known_peers_from_dir(config_dir: &Path) -> KnownPeers {
    let path = config_dir.join("known_peers.json");
    if path.exists() {
        if let Ok(data) = std::fs::read_to_string(&path) {
            if let Ok(kp) = serde_json::from_str(&data) {
                return kp;
            }
        }
    }
    KnownPeers::default()
}

async fn record_connected_peer(
    connected_peers: &Arc<Mutex<HashMap<String, ConnectedPeerState>>>,
    id: &str,
    name: &str,
    fingerprint: &str,
    route_type: &str,
    addr: &str,
) {
    let normalized_route = if route_type.contains("Tailscale") {
        "Tailscale".to_string()
    } else if route_type.contains("LAN")
        || route_type.contains("mDNS")
        || route_type.contains("Direct")
    {
        "LAN".to_string()
    } else {
        route_type.to_string()
    };

    let mut guard = connected_peers.lock().await;
    guard.insert(
        fingerprint.to_string(),
        ConnectedPeerState {
            id: id.to_string(),
            name: name.to_string(),
            fingerprint: fingerprint.to_string(),
            route_type: normalized_route,
            addr: addr.to_string(),
            last_seen: now_secs(),
        },
    );
}

fn write_daemon_state(config_dir: &Path, state: &DaemonState) -> std::io::Result<()> {
    std::fs::create_dir_all(config_dir)?;
    let tmp_path = config_dir.join("daemon_state.json.tmp");
    let final_path = config_dir.join("daemon_state.json");
    let data = serde_json::to_string_pretty(state).map_err(std::io::Error::other)?;
    std::fs::write(&tmp_path, data)?;
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

async fn build_daemon_state(
    config: &DaemonConfig,
    connected_peers: &Arc<Mutex<HashMap<String, ConnectedPeerState>>>,
    mesh_count: &Arc<AtomicUsize>,
) -> DaemonState {
    let peers: Vec<ConnectedPeerState> = {
        let guard = connected_peers.lock().await;
        guard.values().cloned().collect()
    };

    let active_route = if peers.iter().any(|p| p.route_type == "LAN") {
        Some("LAN".to_string())
    } else if peers.iter().any(|p| p.route_type == "Tailscale") {
        Some("Tailscale".to_string())
    } else {
        peers.first().map(|p| p.route_type.clone())
    };

    DaemonState {
        device_id: config.device_id.clone(),
        device_name: config.device_name.clone(),
        updated_at: now_secs(),
        active_route,
        mesh_count: mesh_count.load(Ordering::Relaxed),
        connected_peers: peers,
        latest_handoff: HandoffEngine::get_latest_in_dir(&config.config_dir),
    }
}

pub async fn run_daemon(
    auto_approve: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config = DaemonConfig::from_system(auto_approve)?;
    let bind_addr = format!("0.0.0.0:{}", DEFAULT_PORT);
    let listener = TcpListener::bind(&bind_addr).await?;
    info!("Listening for peer connections on {}", bind_addr);

    let handle = spawn_daemon_with_listener(listener, config).await?;
    let _ = handle.join_handle.await;
    Ok(())
}

pub async fn spawn_daemon_with_listener(
    listener: TcpListener,
    config: DaemonConfig,
) -> Result<DaemonHandle, Box<dyn std::error::Error + Send + Sync>> {
    let local_addr = listener.local_addr()?;
    let initial_kp = config
        .initial_known_peers
        .clone()
        .unwrap_or_else(|| load_known_peers_from_dir(&config.config_dir));
    let known_peers = Arc::new(Mutex::new(initial_kp));
    let receiver = Arc::new(FileReceiver::new(config.download_dir.clone()));
    let mesh_sync = Arc::new(MeshSyncEngine::new());
    let connected_peers = Arc::new(Mutex::new(HashMap::<String, ConnectedPeerState>::new()));
    let mesh_count = Arc::new(AtomicUsize::new(0));

    info!("Starting Connect Mesh Daemon");
    info!("Device Name: {}", config.device_name);
    info!("Fingerprint: {}", config.fingerprint);
    info!("Download Dir: {:?}", receiver.download_dir());
    info!("Mesh Hot-Folder: {:?}", mesh_sync.mesh_dir());

    if let Some(ts_ip) = TailscaleDiscovery::get_my_tailscale_ip() {
        info!("🌐 Tailscale IP detected: {}", ts_ip);
    }

    // mDNS local discovery
    let (mdns_tx, mut mdns_rx) = mpsc::channel::<(String, String)>(32);
    if config.enable_mdns {
        if let Ok(mdns) = MdnsDiscovery::new() {
            let _ = mdns.register(&config.device_name, local_addr.port(), &config.fingerprint);
            let _ = mdns.browse(move |name, addr, fp| {
                info!(
                    "Discovered peer via mDNS: {} at {} (fp: {})",
                    name, addr, fp
                );
                let _ = mdns_tx.try_send((fp, addr.ip().to_string()));
            });
        }
    }

    // Initial scan of ~/Mesh
    if config.enable_mesh_watcher {
        if let Ok(files) = mesh_sync.scan_and_update().await {
            let count = files.iter().filter(|f| !f.is_deleted).count();
            mesh_count.store(count, Ordering::Relaxed);
        }
    }

    // Outbound message bus
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Message>(128);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Start clipboard service
    let clip_service = Arc::new(ClipboardService::new(
        config.device_id.clone(),
        outbound_tx.clone(),
    ));
    if config.enable_clipboard_monitor {
        clip_service.clone().start_monitor();
    }

    // Start ~/Mesh hot-folder watcher
    let (mesh_notify_tx, mut mesh_notify_rx) = mpsc::channel::<()>(32);
    if config.enable_mesh_watcher {
        let _ = mesh_sync.clone().start_watcher(mesh_notify_tx);
    }

    // Write initial daemon_state.json immediately
    let initial_state = build_daemon_state(&config, &connected_peers, &mesh_count).await;
    if let Err(e) = write_daemon_state(&config.config_dir, &initial_state) {
        warn!("Failed to write initial daemon_state.json: {}", e);
    }

    let outbound_tx_ret = outbound_tx.clone();
    let known_peers_ret = known_peers.clone();

    let join_handle = tokio::spawn(async move {
        // Background task: mDNS IP updates
        let mdns_kp = known_peers.clone();
        let mdns_cfg_dir = config.config_dir.clone();
        let mut mdns_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = mdns_shutdown.changed() => break,
                    Some((fp, ip)) = mdns_rx.recv() => {
                        let mut kp = mdns_kp.lock().await;
                        if let Some(peer) = kp.peers.get_mut(&fp) {
                            peer.last_seen_ip = Some(ip);
                            let _ = save_known_peers_to_dir(&mdns_cfg_dir, &kp);
                        }
                    }
                }
            }
        });

        // Background task: Mesh sync notifier to paired peers
        if config.enable_mesh_watcher {
            let bg_mesh_sync = mesh_sync.clone();
            let bg_known_peers = known_peers.clone();
            let bg_my_id = config.device_id.clone();
            let bg_mesh_count = mesh_count.clone();
            let bg_conn_peers = connected_peers.clone();
            let mut mesh_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = mesh_shutdown.changed() => break,
                        Some(()) = mesh_notify_rx.recv() => {
                            info!("🔄 Detected changes in ~/Mesh. Updating manifest...");
                            if let Ok(files) = bg_mesh_sync.scan_and_update().await {
                                let count = files.iter().filter(|f| !f.is_deleted).count();
                                bg_mesh_count.store(count, Ordering::Relaxed);
                                let manifest_msg = Message::MeshSyncManifest {
                                    origin_id: bg_my_id.clone(),
                                    files,
                                };

                                let (peers_list, kp_ref) = {
                                    let kp = bg_known_peers.lock().await;
                                    (kp.peers.values().cloned().collect::<Vec<_>>(), kp.clone())
                                };
                                for peer in peers_list {
                                    let msg = manifest_msg.clone();
                                    let kp_snap = kp_ref.clone();
                                    let conn = bg_conn_peers.clone();
                                    tokio::spawn(async move {
                                        if let Ok((socket, route)) = PeerRouter::connect_to_peer(&peer.fingerprint, &kp_snap, Duration::from_millis(1500)).await {
                                            info!("Pushing Mesh manifest to {} via {}", peer.name, route.route_type);
                                            let mut stream = FramedStream::new(socket);
                                            if stream.send_msg(&msg).await.is_ok() {
                                                record_connected_peer(&conn, &peer.id, &peer.name, &peer.fingerprint, route.route_type, &route.addr).await;
                                            }
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
            });
        }

        // Background task: Tailscale auto-routing tracker (every 20s)
        let ts_known_peers = known_peers.clone();
        let ts_cfg_dir = config.config_dir.clone();
        let mut ts_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = ts_shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(20)) => {
                        let tailnet_peers = TailscaleDiscovery::get_tailnet_peers();
                        if !tailnet_peers.is_empty() {
                            let mut kp = ts_known_peers.lock().await;
                            let mut updated = false;
                            for tp in &tailnet_peers {
                                if let Some(peer) = kp.find_peer(&tp.hostname) {
                                    let fp = peer.fingerprint.clone();
                                    if let Some(p) = kp.peers.get_mut(&fp) {
                                        p.tailscale_ip = Some(tp.ip.clone());
                                        updated = true;
                                    }
                                }
                            }
                            if updated {
                                let _ = save_known_peers_to_dir(&ts_cfg_dir, &kp);
                            }
                        }
                    }
                }
            }
        });

        // Background task: Periodic daemon_state.json writer
        let state_cfg = config.clone();
        let state_conn_peers = connected_peers.clone();
        let state_mesh_count = mesh_count.clone();
        let mut state_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(state_cfg.state_write_interval);
            loop {
                tokio::select! {
                    _ = state_shutdown.changed() => break,
                    _ = interval.tick() => {
                        let state = build_daemon_state(&state_cfg, &state_conn_peers, &state_mesh_count).await;
                        if let Err(e) = write_daemon_state(&state_cfg.config_dir, &state) {
                            warn!("Failed to write daemon_state.json: {}", e);
                        }
                    }
                }
            }
        });

        // Main accept + outbound broadcast loop
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    info!("Daemon shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    if let Ok((socket, peer_addr)) = accept_res {
                        info!("Incoming connection from {}", peer_addr);
                        let clip_srv = clip_service.clone();
                        let file_rcv = receiver.clone();
                        let m_sync = mesh_sync.clone();
                        let kp = known_peers.clone();
                        let conn_peers = connected_peers.clone();
                        let cfg = config.clone();

                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(
                                socket,
                                peer_addr,
                                clip_srv,
                                file_rcv,
                                m_sync,
                                kp,
                                conn_peers,
                                cfg,
                            ).await {
                                warn!("Connection with {} ended: {}", peer_addr, e);
                            }
                        });
                    }
                }
                Some(msg) = outbound_rx.recv() => {
                    let (peers_list, kp_snapshot) = {
                        let kp = known_peers.lock().await;
                        (kp.peers.values().cloned().collect::<Vec<_>>(), kp.clone())
                    };

                    if peers_list.is_empty() {
                        debug!("No paired peers to broadcast outbound message to");
                        continue;
                    }

                    for peer in peers_list {
                        if peer.id == config.device_id || peer.fingerprint == config.fingerprint {
                            continue;
                        }
                        let msg_clone = msg.clone();
                        let kp_ref = kp_snapshot.clone();
                        let conn_peers = connected_peers.clone();
                        tokio::spawn(async move {
                            match PeerRouter::connect_to_peer(&peer.fingerprint, &kp_ref, Duration::from_millis(1500)).await {
                                Ok((socket, route)) => {
                                    let mut stream = FramedStream::new(socket);
                                    if let Err(e) = stream.send_msg(&msg_clone).await {
                                        warn!("Failed to send outbound message to {} ({}): {}", peer.name, route.addr, e);
                                    } else {
                                        debug!("Broadcasted outbound message to {} via {}", peer.name, route.route_type);
                                        record_connected_peer(
                                            &conn_peers,
                                            &peer.id,
                                            &peer.name,
                                            &peer.fingerprint,
                                            route.route_type,
                                            &route.addr,
                                        ).await;
                                    }
                                }
                                Err(e) => {
                                    debug!("Peer {} unreachable for outbound broadcast: {}", peer.name, e);
                                }
                            }
                        });
                    }
                }
            }
        }
    });

    Ok(DaemonHandle {
        local_addr,
        outbound_tx: outbound_tx_ret,
        known_peers: known_peers_ret,
        shutdown_tx,
        join_handle,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    socket: TcpStream,
    peer_addr: SocketAddr,
    clip_service: Arc<ClipboardService>,
    file_receiver: Arc<FileReceiver>,
    mesh_sync: Arc<MeshSyncEngine>,
    known_peers: Arc<Mutex<KnownPeers>>,
    connected_peers: Arc<Mutex<HashMap<String, ConnectedPeerState>>>,
    config: DaemonConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut framed = FramedStream::new(socket);
    let mut active_transfers: HashMap<String, (String, String)> = HashMap::new();

    loop {
        let msg = framed.recv_msg().await?;
        match msg {
            Message::Ping { timestamp } => {
                framed.send_msg(&Message::Pong { timestamp }).await?;
            }
            Message::Pong { timestamp: _ } => {
                // Heartbeat alive
            }
            Message::PairRequest {
                device_id,
                device_name,
                cert_der_b64,
                sas_code,
            } => {
                let der = match validate_der_cert(&cert_der_b64) {
                    Ok(d) => d,
                    Err(err) => {
                        warn!(
                            "Rejecting PairRequest from '{}' ({}): {}",
                            device_name, peer_addr, err
                        );
                        let reject = Message::PairResponse {
                            approved: false,
                            device_id: config.device_id.clone(),
                            device_name: config.device_name.clone(),
                            cert_der_b64: data_encoding::BASE64.encode(&config.cert_der),
                        };
                        framed.send_msg(&reject).await?;
                        continue;
                    }
                };

                let fp = compute_fingerprint(&der);

                println!(
                    "\n🔐 PAIRING REQUEST from '{}' (ID: {})",
                    device_name, device_id
                );
                println!("Fingerprint: {}", fp);
                println!("SAS Pairing Code: {}", sas_code);

                let is_trusted = {
                    let kp = known_peers.lock().await;
                    kp.is_trusted(&fp)
                };

                let approved = if is_trusted {
                    true
                } else if config.auto_approve {
                    info!(
                        "Auto-approving pairing request from '{}' ({})",
                        device_name, fp
                    );
                    true
                } else {
                    let dev_name = device_name.clone();
                    let fp_clone = fp.clone();
                    let sas_clone = sas_code.clone();
                    tokio::task::spawn_blocking(move || {
                        use std::io::{self, Write};
                        print!(
                            "Approve pairing with '{}' (fp: {}, SAS: {})? [y/N]: ",
                            dev_name, fp_clone, sas_clone
                        );
                        let _ = io::stdout().flush();
                        let mut input = String::new();
                        if io::stdin().read_line(&mut input).is_ok() {
                            matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
                        } else {
                            false
                        }
                    })
                    .await
                    .unwrap_or(false)
                };

                if approved {
                    let mut kp = known_peers.lock().await;
                    let existing_ts_ip = kp.peers.get(&fp).and_then(|p| p.tailscale_ip.clone());
                    let existing_ts_host =
                        kp.peers.get(&fp).and_then(|p| p.tailscale_hostname.clone());
                    let entry = PeerEntry {
                        id: device_id.clone(),
                        name: device_name.clone(),
                        fingerprint: fp.clone(),
                        cert_der_b64,
                        added_at: now_secs(),
                        last_seen_ip: Some(peer_addr.ip().to_string()),
                        tailscale_ip: existing_ts_ip,
                        tailscale_hostname: existing_ts_host,
                    };
                    kp.peers.insert(fp.clone(), entry);
                    let _ = save_known_peers_to_dir(&config.config_dir, &kp);
                    drop(kp);

                    record_connected_peer(
                        &connected_peers,
                        &device_id,
                        &device_name,
                        &fp,
                        "LAN",
                        &peer_addr.to_string(),
                    )
                    .await;
                }

                let response = Message::PairResponse {
                    approved,
                    device_id: config.device_id.clone(),
                    device_name: config.device_name.clone(),
                    cert_der_b64: data_encoding::BASE64.encode(&config.cert_der),
                };
                framed.send_msg(&response).await?;
            }
            Message::ClipboardSync { .. } => {
                clip_service.apply_remote_sync(&msg).await?;
            }
            Message::FileOffer {
                transfer_id,
                filename,
                total_size,
                blake3_checksum,
            } => {
                active_transfers.insert(
                    transfer_id.clone(),
                    (filename.clone(), blake3_checksum.clone()),
                );
                let response = file_receiver
                    .handle_offer(&filename, total_size, &blake3_checksum, &transfer_id)
                    .await;
                framed.send_msg(&response).await?;
            }
            Message::FileChunk {
                transfer_id,
                offset,
                chunk_b64,
                is_last,
            } => {
                let chunk_bytes = data_encoding::BASE64.decode(chunk_b64.as_bytes())?;
                if active_transfers.contains_key(&transfer_id) {
                    match file_receiver
                        .handle_chunk(&transfer_id, offset, &chunk_bytes, is_last)
                        .await
                    {
                        Ok(Some(dest_path)) => {
                            info!("🎉 Received file saved to {:?}", dest_path);
                            active_transfers.remove(&transfer_id);
                        }
                        Ok(None) => {
                            debug!(
                                "Wrote chunk offset {} ({} bytes) for transfer {}",
                                offset,
                                chunk_bytes.len(),
                                transfer_id
                            );
                        }
                        Err(e) => {
                            warn!("Failed handling chunk for transfer {}: {}", transfer_id, e);
                            active_transfers.remove(&transfer_id);
                            let _ = framed
                                .send_msg(&Message::FileReject {
                                    transfer_id,
                                    reason: e.to_string(),
                                })
                                .await;
                        }
                    }
                } else {
                    warn!(
                        "Received FileChunk for unknown transfer_id '{}'",
                        transfer_id
                    );
                }
            }
            Message::FileComplete {
                transfer_id,
                blake3_checksum,
            } => {
                if let Some((filename, expected_checksum)) = active_transfers.remove(&transfer_id) {
                    if blake3_checksum != expected_checksum {
                        warn!(
                            "FileComplete checksum mismatch for {} ({}): expected {}, got {}",
                            filename, transfer_id, expected_checksum, blake3_checksum
                        );
                    } else {
                        info!("FileComplete confirmed for {} ({})", filename, transfer_id);
                    }
                } else {
                    debug!("FileComplete acknowledged for transfer_id {}", transfer_id);
                }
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
                info!(
                    "🚀 Received Context Handoff from '{}' ({}): '{}' ({:?})",
                    origin_name, origin_id, title, url
                );
                let ctx = HandoffContext {
                    app_name,
                    title,
                    url,
                    media_pos_secs,
                    task_command,
                    task_cwd,
                    timestamp,
                };
                let _ = HandoffEngine::apply_context_to_dir(&ctx, &config.config_dir);
                framed
                    .send_msg(&Message::ContextHandoffAck {
                        success: true,
                        status: "applied".to_string(),
                    })
                    .await?;
            }
            Message::ContextHandoffAck { success, status } => {
                info!(
                    "Context Handoff acknowledged by remote peer: success={}, status={}",
                    success, status
                );
            }

            // 📁 ~/Mesh Hot-Folder Manifest Sync
            Message::MeshSyncManifest { origin_id, files } => {
                info!(
                    "📁 Received Mesh Manifest from {} ({} items)",
                    origin_id,
                    files.len()
                );
                let needed = mesh_sync.compute_needed_files(&files).await;
                for req in needed {
                    info!("📥 Requesting missing mesh file: {}", req.relative_path);
                    framed
                        .send_msg(&Message::MeshSyncFileRequest {
                            relative_path: req.relative_path,
                            blake3_hash: req.blake3_hash,
                        })
                        .await?;
                }
            }

            // 📁 Peer requested a file from our ~/Mesh folder
            Message::MeshSyncFileRequest {
                relative_path,
                blake3_hash,
            } => {
                let full_path = mesh_sync.mesh_dir().join(&relative_path);
                if full_path.exists() {
                    if let Ok(bytes) = std::fs::read(&full_path) {
                        let hash = blake3::hash(&bytes).to_hex().to_string();
                        if hash == blake3_hash {
                            info!("📤 Delivering mesh file '{}' to peer", relative_path);
                            framed
                                .send_msg(&Message::MeshFileDeliver {
                                    relative_path,
                                    blake3_hash,
                                    content_b64: data_encoding::BASE64.encode(&bytes),
                                })
                                .await?;
                        }
                    }
                }
            }

            // 📁 Incoming synced file into our ~/Mesh folder
            Message::MeshFileDeliver {
                relative_path,
                blake3_hash,
                content_b64,
            } => {
                if let Ok(bytes) = data_encoding::BASE64.decode(content_b64.as_bytes()) {
                    let _ = mesh_sync
                        .save_synced_file(&relative_path, &bytes, &blake3_hash)
                        .await;
                    info!("🎉 Mesh file synchronized successfully: {}", relative_path);
                }
            }

            _ => {}
        }
    }
}
