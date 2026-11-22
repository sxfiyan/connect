# 🌐 Personal Mesh

> **High-speed, end-to-end encrypted personal device mesh for macOS, Linux & Android.**  
> Native compiled Rust workspace with zero cloud dependencies and minimal memory footprint (~12MB RSS).

---

## ✨ Core Pillars

- **🌐 PeerRouter (LAN ↔ Tailscale WAN Auto-Routing):** Seamless ambient connectivity. Automatically resolves candidate addresses: attempts high-speed local LAN (Gigabit Wi-Fi/Ethernet) first, falling back instantly to private **Tailscale** overlay network (`100.x.y.z`) when outside home or on cellular data. No port forwarding or manual IP configuration needed.
- **🚀 Context Handoff ("ReZume" Wire Protocol):** Cross-platform ambient continuity. Beams active browser tabs (Safari, Chrome, Brave, Arc, Edge) and open application state between macOS and Kali Linux with a single command or Island click.
- **📁 `~/Mesh` P2P Hot-Folder Sync:** Serverless bi-directional folder synchronization. Drop any file or script into `~/Mesh` and it instantly replicates to paired nodes over an encrypted chunked pipe with SIMD-accelerated BLAKE3 hashing and automatic conflict preservation.
- **📋 Zero-Lag Clipboard Sync:** Real-time encrypted clipboard synchronization with anti-loop origin tracking and password manager sanitization (1Password, Bitwarden, KeePassXC, Apple Keychain).
- **📂 Line-Speed Resumable Transfers:** 64 KB chunked streaming engine with journaled `.state` files that resume interrupted multi-gigabyte transfers exactly where they left off.
- **🔐 Hardware mTLS & Visual SAS Verification:** Pure peer-to-peer security. Zero accounts, zero telemetries, and zero third-party relays. Devices establish mutual TLS with 6-digit cryptographic Short Authentication Strings (SAS).
- **🏝️ Dynamic Island Desktop HUD:** Native macOS floating pill overlay that rests cleanly beneath the MacBook camera notch. Expands on hover with 1-click IP copy, active 6-digit PIN, remote pair input, clipboard preview, and a drag-and-drop file target.
- **⚙️ OS Service Management:** Automatic background daemon registration via `launchd` (macOS) and `systemd` (Linux).

---

## 📦 Architecture

```
personal-mesh/
├── crates/
│   ├── connect-core/       # mTLS, BLAKE3 SAS, Tailscale discovery, PeerRouter, Handoff & Mesh Sync
│   ├── connect-clipboard/  # Pasteboard monitor, origin tracking, password sanitization
│   ├── connect-transfer/   # 64KB chunked stream, journaled resume, BLAKE3 checksums
│   └── connect-cli/        # Unified CLI binary (daemon, handoff, mesh, pair, send, clip)
└── ui/
    └── island/             # Native Objective-C/AppKit Dynamic Island floating HUD
```

---

## 🚀 Quick Start

### 1. Build from Source

```bash
# Clone the repository
git clone https://github.com/sxfiyan/personal-mesh.git
cd personal-mesh

# Build optimized release binary
cargo build --release

# The compiled binary is at target/release/connect (~5.3 MB)
./target/release/connect status
```

### 2. Pair Two Devices

```bash
# On Machine A (or view pairing code):
connect status

# On Machine B: pair directly via hostname, IP, or Tailnet node:
connect pair <target>
```

### 3. Context Handoff (Resume Tabs & Tasks)

```bash
# Beam your active browser tab from Mac to Kali:
connect handoff send kali

# View latest received context:
connect handoff status
```

### 4. Continuous Folder Sync (`~/Mesh`)

```bash
# View synced files in ~/Mesh:
connect mesh status

# Drop any file into ~/Mesh:
cp payload.sh ~/Mesh/
# Automatically replicates across your mesh!
```

---

## 📜 License

MIT License. Copyright (c) 2026 Sufiyan Khan.
