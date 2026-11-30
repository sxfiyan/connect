mod daemon;
mod service;

use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

use connect_core::config::{ensure_dirs, get_mesh_dir, DeviceIdentity, DEFAULT_PORT};
use connect_core::crypto::{compute_fingerprint, compute_sas, Identity, KnownPeers, PeerEntry};
use connect_core::discovery::{PeerRouter, TailscaleDiscovery};
use connect_core::handoff::HandoffEngine;
use connect_core::mesh_sync::MeshSyncEngine;
use connect_core::protocol::Message;
use connect_core::transport::FramedStream;
use connect_transfer::FileSender;
use service::ServiceManager;

#[derive(Parser)]
#[command(name = "connect")]
#[command(about = "🔗 Connect — High-speed, E2E encrypted cross-device mesh for Mac & Linux", long_about = None)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the background mesh daemon
    Daemon {
        /// Automatically approve incoming pairing requests without interactive prompt
        #[arg(long)]
        auto_approve: bool,
    },

    /// Show current status, identity, and discovered peers
    Status,

    /// Pair with a remote device via SAS handshake (auto-routes via LAN or Tailscale)
    Pair {
        /// Target IP, hostname, or Tailnet node name
        target: String,
    },

    /// List all trusted/paired devices
    Peers,

    /// Revoke trust for a device
    Unpair {
        /// Name or fingerprint of the peer to remove
        target: String,
    },

    /// Send a file to a remote peer (auto-routes via LAN or Tailscale)
    Send {
        /// Path to the local file to send
        file: PathBuf,
        /// Target peer address, name, or Tailnet node
        target: String,
    },

    /// Clipboard utilities
    Clip {
        #[command(subcommand)]
        sub: Option<ClipCommands>,
    },

    /// Context Handoff ("ReZume"): seamlessly beam browser tabs & work state across devices
    Handoff {
        #[command(subcommand)]
        action: Option<HandoffCommands>,
    },

    /// ~/Mesh P2P Hot-Folder utilities
    Mesh {
        #[command(subcommand)]
        action: Option<MeshCommands>,
    },

    /// Launch the native Dynamic Island floating desktop overlay
    Island,

    /// Manage system background service (launchd on macOS, systemd on Linux)
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
}

#[derive(Subcommand)]
enum ClipCommands {
    /// Show current local clipboard contents
    Show,
    /// Send a text snippet directly to a peer (auto-routes via LAN or Tailscale)
    Send { text: String, target: String },
}

#[derive(Subcommand)]
enum HandoffCommands {
    /// Capture current active browser tab or task and beam it to a peer
    Send {
        /// Target peer name, IP, or Tailnet node
        target: String,
    },
    /// View the latest handoff context received or active locally
    Status,
}

#[derive(Subcommand)]
enum MeshCommands {
    /// Show status of the ~/Mesh hot-folder
    Status,
    /// Manually push ~/Mesh folder manifest to a peer
    Sync {
        /// Target peer name, IP, or Tailnet node
        target: String,
    },
}

#[derive(Subcommand)]
enum ServiceCommands {
    /// Install and register background service
    Install,
    /// View background service status
    Status,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(tracing::Level::INFO.into()))
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Daemon { auto_approve } => {
            daemon::run_daemon(auto_approve).await?;
        }

        Commands::Status => {
            ensure_dirs()?;
            let identity_cfg = DeviceIdentity::default();
            let identity = Identity::load_or_generate(&identity_cfg.name)?;
            let known = KnownPeers::load();

            println!("╭───────────────────────────────────────────────────╮");
            println!("│ 🔗 Connect Mesh Node Status                       │");
            println!("╰───────────────────────────────────────────────────╯");
            println!("  Device Name:   {}", identity_cfg.name);
            println!("  Fingerprint:   {}", identity.fingerprint);
            println!("  Pairing Code:  {}", identity.pairing_code());
            println!("  Listen Port:   {}", DEFAULT_PORT);
            println!("  Mesh Folder:   {:?}", get_mesh_dir());

            if let Some(ip) = TailscaleDiscovery::get_my_tailscale_ip() {
                println!("  Tailscale IP:  {} (Active)", ip);
            } else {
                println!("  Tailscale:     Not detected or offline");
            }

            println!("\n📋 Trusted Peers ({}):", known.peers.len());
            if known.peers.is_empty() {
                println!(
                    "  (No devices paired yet. Run `connect pair <target>` to link a machine)"
                );
            } else {
                for (fp, p) in &known.peers {
                    let ts_info = p.tailscale_ip.as_deref().unwrap_or("no tailscale ip");
                    println!("  • {} (fp: {}) [TS: {}]", p.name, fp, ts_info);
                }
            }

            let tailscale_peers = TailscaleDiscovery::get_tailnet_peers();
            if !tailscale_peers.is_empty() {
                println!("\n🌐 Discovered Tailnet Peers ({}):", tailscale_peers.len());
                for tp in tailscale_peers {
                    let status = if tp.online { "online" } else { "offline" };
                    println!("  • {} ({}) - {} [{}]", tp.hostname, tp.ip, tp.os, status);
                }
            }
        }

        Commands::Pair { target } => {
            ensure_dirs()?;
            let identity_cfg = DeviceIdentity::default();
            let identity = Identity::load_or_generate(&identity_cfg.name)?;
            let known = KnownPeers::load();

            println!("Probing best route to '{}'...", target);
            let (socket, route) =
                PeerRouter::connect_to_peer(&target, &known, Duration::from_millis(2000)).await?;
            println!("🔗 Connected via {} ({})", route.route_type, route.addr);

            let mut stream = FramedStream::new(socket);

            // Compute temporary SAS for request
            let sas = compute_sas(&identity.cert_der, b"handshake_salt");
            let req = Message::PairRequest {
                device_id: identity_cfg.id,
                device_name: identity_cfg.name,
                cert_der_b64: data_encoding::BASE64.encode(&identity.cert_der),
                sas_code: sas.clone(),
            };

            println!("Sending pairing request...");
            println!("🔐 SAS Verification Code: {}", sas);
            stream.send_msg(&req).await?;

            let res = stream.recv_msg().await?;
            if let Message::PairResponse {
                approved,
                device_id,
                device_name,
                cert_der_b64,
            } = res
            {
                if approved {
                    let der = daemon::validate_der_cert(&cert_der_b64)
                        .map_err(|e| format!("Invalid peer certificate in PairResponse: {}", e))?;
                    let fingerprint = compute_fingerprint(&der);
                    let mut known = KnownPeers::load();
                    let is_ts = route.route_type.contains("Tailscale");
                    let entry = PeerEntry {
                        id: device_id,
                        name: device_name.clone(),
                        fingerprint: fingerprint.clone(),
                        cert_der_b64,
                        added_at: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_secs(),
                        last_seen_ip: if !is_ts {
                            Some(route.addr.clone())
                        } else {
                            None
                        },
                        tailscale_ip: if is_ts {
                            Some(route.addr.clone())
                        } else {
                            None
                        },
                        tailscale_hostname: if is_ts { Some(target.clone()) } else { None },
                    };
                    known.add_peer(entry)?;
                    println!(
                        "✅ Pairing successful with '{}' (fp: {})!",
                        device_name, fingerprint
                    );
                } else {
                    println!("❌ Pairing was rejected by remote peer.");
                }
            }
        }

        Commands::Peers => {
            let known = KnownPeers::load();
            if known.peers.is_empty() {
                println!("No paired devices. Use `connect pair <target>` to pair.");
            } else {
                println!("Trusted Peers:");
                for (fp, p) in &known.peers {
                    println!(
                        "  • {} | Fingerprint: {} | Tailscale: {:?}",
                        p.name, fp, p.tailscale_ip
                    );
                }
            }
        }

        Commands::Unpair { target } => {
            let mut known = KnownPeers::load();
            if known.remove_peer(&target)? {
                println!("✅ Removed peer '{}'.", target);
            } else {
                println!("❌ Peer '{}' not found in trusted list.", target);
            }
        }

        Commands::Send { file, target } => {
            if !file.exists() {
                eprintln!("Error: File '{:?}' does not exist", file);
                return Ok(());
            }

            let known = KnownPeers::load();
            println!("Preparing transfer for {:?}...", file);
            let (offer, transfer_id) = FileSender::prepare_offer(&file).await?;
            let total_size = if let Message::FileOffer { total_size, .. } = &offer {
                *total_size
            } else {
                0
            };

            println!("Probing route to '{}'...", target);
            let (socket, route) =
                PeerRouter::connect_to_peer(&target, &known, Duration::from_millis(2000)).await?;
            println!("🔗 Connected via {} ({})", route.route_type, route.addr);

            let mut stream = FramedStream::new(socket);

            println!("Sending file offer...");
            stream.send_msg(&offer).await?;

            let resp = stream.recv_msg().await?;
            let start_offset = match resp {
                Message::FileAccept { start_offset, .. } => start_offset,
                Message::FileReject { reason, .. } => {
                    println!("❌ File transfer rejected: {}", reason);
                    return Ok(());
                }
                _ => return Err("Unexpected response from peer".into()),
            };

            let pb = ProgressBar::new(total_size);
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta})")?
                    .progress_chars("#>-"),
            );
            pb.set_position(start_offset);

            let stream = std::sync::Arc::new(tokio::sync::Mutex::new(stream));
            FileSender::stream_file(&file, &transfer_id, start_offset, |msg, current, _total| {
                pb.set_position(current);
                let stream = std::sync::Arc::clone(&stream);
                async move {
                    let mut guard = stream.lock().await;
                    guard
                        .send_msg(&msg)
                        .await
                        .map_err(|e| connect_core::error::ConnectError::Transfer(e.to_string()))
                }
            })
            .await?;

            pb.finish_with_message("Transfer complete! 🎉");
        }

        Commands::Clip { sub } => match sub {
            Some(ClipCommands::Show) | None => {
                let mut clip = arboard::Clipboard::new()?;
                let text = clip
                    .get_text()
                    .unwrap_or_else(|_| "(no text content)".to_string());
                println!("{}", text);
            }
            Some(ClipCommands::Send { text, target }) => {
                let known = KnownPeers::load();
                let hash = blake3::hash(text.as_bytes()).to_hex().to_string();
                let msg = Message::ClipboardSync {
                    origin_id: "cli".to_string(),
                    sequence: 1,
                    blake3_hash: hash,
                    content_type: "text".to_string(),
                    payload_b64: data_encoding::BASE64.encode(text.as_bytes()),
                    is_sensitive: false,
                };

                println!("Probing route to '{}'...", target);
                let (socket, route) =
                    PeerRouter::connect_to_peer(&target, &known, Duration::from_millis(2000))
                        .await?;
                println!("🔗 Connected via {} ({})", route.route_type, route.addr);

                let mut stream = FramedStream::new(socket);
                stream.send_msg(&msg).await?;
                println!("✅ Sent clipboard snippet to {}!", target);
            }
        },

        // 🚀 Context Handoff ("ReZume")
        Commands::Handoff { action } => match action {
            Some(HandoffCommands::Send { target }) => {
                let identity_cfg = DeviceIdentity::default();
                let known = KnownPeers::load();

                println!("Capturing active application and browser context...");
                let ctx = HandoffEngine::capture_active_context()?;
                println!("📱 Active: {} — '{}'", ctx.app_name, ctx.title);
                if let Some(url) = &ctx.url {
                    println!("🌐 URL:    {}", url);
                }

                let msg = Message::ContextHandoff {
                    origin_id: identity_cfg.id,
                    origin_name: identity_cfg.name,
                    app_name: ctx.app_name,
                    title: ctx.title,
                    url: ctx.url,
                    media_pos_secs: ctx.media_pos_secs,
                    task_command: ctx.task_command,
                    task_cwd: ctx.task_cwd,
                    timestamp: ctx.timestamp,
                };

                println!("Probing route to '{}'...", target);
                let (socket, route) =
                    PeerRouter::connect_to_peer(&target, &known, Duration::from_millis(2000))
                        .await?;
                println!("🔗 Connected via {} ({})", route.route_type, route.addr);

                let mut stream = FramedStream::new(socket);
                stream.send_msg(&msg).await?;

                let resp = stream.recv_msg().await?;
                if let Message::ContextHandoffAck { status, .. } = resp {
                    println!(
                        "✅ Handoff delivered successfully (acknowledged: {})!",
                        status
                    );
                } else {
                    println!("✅ Handoff beacon dispatched.");
                }
            }
            Some(HandoffCommands::Status) | None => {
                println!("╭───────────────────────────────────────────────────╮");
                println!("│ 🚀 Context Handoff Status                         │");
                println!("╰───────────────────────────────────────────────────╯");
                if let Ok(local) = HandoffEngine::capture_active_context() {
                    println!("  [Local Active State]");
                    println!("    App:   {}", local.app_name);
                    println!("    Title: {}", local.title);
                    if let Some(u) = local.url {
                        println!("    URL:   {}", u);
                    }
                }
                if let Some(latest) = HandoffEngine::get_latest() {
                    println!("\n  [Latest Remote Context Received]");
                    println!("    App:   {}", latest.app_name);
                    println!("    Title: {}", latest.title);
                    if let Some(u) = latest.url {
                        println!("    URL:   {}", u);
                    }
                } else {
                    println!("\n  No remote handoff received yet.");
                }
            }
        },

        // 📁 ~/Mesh Hot-Folder
        Commands::Mesh { action } => {
            match action {
                Some(MeshCommands::Status) | None => {
                    let engine = MeshSyncEngine::new();
                    let files = engine.scan_and_update().await.unwrap_or_default();
                    let mesh_dir = engine.mesh_dir();
                    println!("╭───────────────────────────────────────────────────╮");
                    println!("│ 📁 Connect ~/Mesh Hot-Folder Status               │");
                    println!("╰───────────────────────────────────────────────────╯");
                    println!(
                        "  Directory: {:?} (Auto-syncs across paired mesh)",
                        mesh_dir
                    );
                    println!("  Tracked Items: {}", files.len());
                    for entry in files {
                        let status = if entry.is_deleted {
                            "deleted"
                        } else {
                            "synced"
                        };
                        let hash_preview = if entry.blake3_hash.len() >= 8 {
                            &entry.blake3_hash[..8]
                        } else {
                            &entry.blake3_hash
                        };
                        println!(
                            "    • {} ({} bytes, hash: {}...) [{}]",
                            entry.relative_path, entry.size, hash_preview, status
                        );
                    }
                    println!("\n💡 Any file dropped into {:?} automatically replicates to paired devices.", mesh_dir);
                }
                Some(MeshCommands::Sync { target }) => {
                    let identity_cfg = DeviceIdentity::default();
                    let known = KnownPeers::load();
                    let engine = MeshSyncEngine::new();

                    println!("Scanning {:?}...", engine.mesh_dir());
                    let files = engine.scan_and_update().await?;
                    println!(
                        "Found {} items in manifest. Connecting to '{}'...",
                        files.len(),
                        target
                    );

                    let (socket, route) =
                        PeerRouter::connect_to_peer(&target, &known, Duration::from_millis(2000))
                            .await?;
                    println!("🔗 Connected via {} ({})", route.route_type, route.addr);

                    let mut stream = FramedStream::new(socket);
                    let msg = Message::MeshSyncManifest {
                        origin_id: identity_cfg.id,
                        files,
                    };
                    stream.send_msg(&msg).await?;
                    println!(
                        "✅ Manifest pushed to {}! Waiting for sync requests...",
                        target
                    );
                }
            }
        }

        Commands::Island => {
            println!("🚀 Launching Connect Dynamic Island overlay...");
            let mut candidates = vec![
                PathBuf::from("./target/release/connect-island"),
                PathBuf::from("./target/debug/connect-island"),
            ];
            if let Ok(exe) = std::env::current_exe() {
                if let Some(parent) = exe.parent() {
                    candidates.push(parent.join("connect-island"));
                }
            }

            let island_bin = candidates.into_iter().find(|p| p.exists());
            if let Some(bin) = island_bin {
                let _ = std::process::Command::new(bin).spawn()?;
                println!("✨ Dynamic Island is active at the top of your screen!");
            } else {
                eprintln!("❌ Dynamic Island binary not found.");
            }
        }

        Commands::Service { action } => match action {
            ServiceCommands::Install => {
                ServiceManager::install()?;
            }
            ServiceCommands::Status => {
                ServiceManager::status();
            }
        },
    }

    Ok(())
}
