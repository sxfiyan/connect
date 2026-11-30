# 🌐 Personal Mesh (`connect`)

[![CI](https://github.com/sxfiyan/personal-mesh/actions/workflows/ci.yml/badge.svg)](https://github.com/sxfiyan/personal-mesh/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20Edition-orange.svg)](https://www.rust-lang.org/)

> **High-speed, end-to-end encrypted personal device mesh for macOS & Linux.**  
> Native compiled Rust workspace with zero cloud dependencies and minimal memory footprint (~12 MB RSS).

---

## ✨ Core Pillars

- **🌐 PeerRouter (LAN ↔ Tailscale WAN Auto-Routing):** Automatically resolves candidate addresses: attempts high-speed local LAN (Gigabit Wi-Fi/Ethernet via mDNS) first, falling back seamlessly to your private **Tailscale** overlay network (`100.x.y.z`) when outside home or on cellular data.
- **🚀 Context Handoff ("ReZume" Wire Protocol):** Beams active browser tabs (Safari, Chrome, Brave, Arc, Edge) and open application state between macOS and Linux with a single command or Island click.
- **📁 `~/Mesh` P2P Hot-Folder Sync:** Serverless bi-directional folder synchronization. Drop any file into `~/Mesh` and it replicates to paired nodes over an encrypted chunked pipe with BLAKE3 hashing and automatic conflict preservation.
- **📋 Zero-Lag Clipboard Sync:** Real-time encrypted clipboard synchronization with anti-loop origin tracking and password manager sanitization (1Password, Bitwarden, KeePassXC, Apple Keychain).
- **📂 Line-Speed Resumable Transfers:** 64 KB chunked streaming engine with journaled `.part`/`.state` files that resume interrupted transfers where they left off.
- **🔐 Hardware mTLS & Visual SAS Verification:** Pure peer-to-peer security with zero accounts or third-party relays. Devices authenticate via mutual TLS (`rustls`) with pinned certificates and 6-digit BLAKE3 Short Authentication Strings (SAS).
- **🏝️ Dynamic Island Desktop HUD:** Native macOS floating pill overlay resting beneath the MacBook camera notch, displaying live daemon/peer status, `~/Mesh` state, and 1-click Handoff resume.
- **⚙️ OS Service Management:** Background daemon registration via `launchd` (macOS) and `systemd` (Linux).

---

## 📦 Architecture

```text
personal-mesh/
├── crates/
│   ├── connect-core/       # Identity, mTLS, BLAKE3 SAS, mDNS/Tailscale discovery, PeerRouter, Handoff & Mesh Sync
│   ├── connect-clipboard/  # Pasteboard monitor, origin tracking, password sanitization
│   ├── connect-transfer/   # 64 KB chunked stream, journaled .part/.state resume, BLAKE3 checksums
│   └── connect-cli/        # Unified CLI binary (daemon, status, pair, peers, unpair, send, clip, handoff, mesh, island, service)
└── ui/
    └── island/             # Native Objective-C/AppKit Dynamic Island floating HUD (macOS)
```

---

## 🔐 Security Model

- **Zero Central Servers:** All communication is direct peer-to-peer over TCP port `53717` (LAN or Tailscale).
- **Mutual TLS & Certificate Pinning:** Nodes generate persistent X.509 identities (`identity.crt` / `identity.key`) and pin trusted peers by BLAKE3 certificate fingerprint in `known_peers.json`.
- **6-Digit SAS Pairing:** Initial pairing derives a symmetric 6-digit Short Authentication String from both peers' DER certificates using BLAKE3 to protect against MitM attacks.
- **Path & Frame Hardening:** Incoming file transfers and `~/Mesh` paths are sanitized against path traversal (`..`, leading `/`, null bytes), and protocol frames are bounded by `MAX_FRAME_SIZE` (16 MiB).

For full details and vulnerability reporting, see [SECURITY.md](SECURITY.md).

---

## 🚀 Build & Run

### 1. Build from Source

Requires [Rust](https://rustup.rs/) (stable toolchain, 2021 edition).

```bash
# Clone the repository
git clone https://github.com/sxfiyan/personal-mesh.git
cd personal-mesh

# Build optimized release binary
cargo build --release

# The compiled binary is at target/release/connect
./target/release/connect status
```

On macOS, build the Dynamic Island HUD overlay:

```bash
clang -Wall -Wextra -Werror -O2 -fobjc-arc -framework Cocoa -framework QuartzCore \
  ui/island/island.m -o target/release/connect-island
```

### 2. Pair Two Devices

```bash
# Start the background daemon on both devices:
connect daemon

# On Machine B, pair directly via hostname, IP, or Tailnet node:
connect pair <target>

# List or revoke paired devices:
connect peers
connect unpair <target>
```

### 3. Context Handoff, File Transfer & `~/Mesh`

```bash
# Beam your active browser tab to a peer:
connect handoff send <target>
connect handoff status

# Send a file with resumable 64 KB chunking:
connect send ./archive.tar.gz <target>

# Inspect ~/Mesh hot-folder status:
connect mesh status
```

---

## 🧪 Testing & Verification

Run the full CI check suite locally:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and PR guidelines, and [CHANGELOG.md](CHANGELOG.md) for release history.

---

## 📜 License

[MIT License](LICENSE). Copyright (c) 2026 Sufiyan Khan.
