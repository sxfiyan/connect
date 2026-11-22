# 🔗 Connect — v0.1.0 Architecture & Specification (Industry Standard)

> **Status:** Production Specification & Implementation  
> **Core Platforms:** macOS (Apple Silicon & Intel) · Linux (Kali / Debian / Arch — X11 & Wayland)  
> **Deferred:** Remote Desktop (Phase 2 — WebRTC) · Android (Phase 3 — Native App)  
> **Binary Distribution:** 100% Native Compiled Standalone Binary (`connect`) — Zero Dependencies.

---

## 1. Executive Summary & Design Philosophy

**Connect** is an open-source, peer-to-peer device mesh designed to bridge macOS and Linux workstations with zero cloud footprint. 

Unlike bloated multi-tools that try to do everything poorly, **Connect v0.1** executes on two killer workflows with absolute reliability and cryptographic security:
1. **Instant, Zero-Lag Clipboard Sync** (Text, URLs, and Images).
2. **Line-Speed, Resumable File Drop** (Files and Folders with BLAKE3 checksums).

### The Four Pillars
- **Zero Runtime Dependencies:** Shipped as a single, statically linked binary. No Python runtime, no node modules, no system library conflicts.
- **Cryptographic Trust (mTLS):** Mutual TLS with public-key pinning. No custom unverified crypto; peer connections are authenticated at the TLS transport layer.
- **Tailscale Native:** Automatically interfaces with local `tailscaled` to route traffic over private WireGuard tunnels when off-LAN, falling back to local mDNS when on the same Wi-Fi.
- **First-Class OS Integration:** Native macOS pasteboard (NSPasteboard) and Linux X11/Wayland clipboard engines with native system service installation (`launchd` on Mac, `systemd` on Kali).

---

## 2. Technology Stack Selection: Rust

To guarantee thread safety, zero GC pauses, native OS pasteboard hooks, and a clean future upgrade path to WebRTC (Phase 2), **Rust** is the chosen implementation language.

| Layer | Component | Technical Selection | Rationale |
|---|---|---|---|
| **Language** | Native Core | **Rust 2021 Edition** | High concurrency, zero-cost abstractions, memory safety, single binary compilation. |
| **Async Runtime** | Network & I/O | **`tokio`** | Industry standard async runtime for high-throughput networking. |
| **Security & Transport** | Encrypted Channels | **`rustls` (mTLS)** | Modern, safe TLS library (no OpenSSL C dependency). Peer certs pinned on pairing. |
| **Discovery (LAN)** | Local Multicast | **`mdns-sd` / `zeroconf`** | Zero-configuration local network peer detection. |
| **Discovery (WAN)** | Mesh Routing | **Tailscale Local API** | Communicates with local `tailscaled` socket (`/var/run/tailscale/tailscaled.sock`). |
| **Clipboard** | System Pasteboard | **`arboard`** | Battle-tested cross-platform clipboard library supporting macOS, Linux X11, and Wayland. |
| **File Integrity** | Hashing Engine | **`blake3`** | SIMD-accelerated cryptographic hashing, ~10x faster than SHA-256. |
| **CLI & TUI** | User Interface | **`clap` + `indicatif` + `ratatui`** | Professional terminal UX with streaming progress bars and status dashboards. |
| **Service Control** | Background Daemons | Native `launchd` / `systemd` | Direct generation of OS service unit files (`connect service install`). |

---

## 3. Cryptographic & Security Model

```
[Device A: Mac]                                      [Device B: Kali Linux]
       │                                                       │
       │ ────────────── 1. mDNS Discovery / Tailscale ──────── │
       │                                                       │
       │ ── 2. Ephemeral TLS Handshake (Self-Signed Ed25519) ─ │
       │                                                       │
       │ <═══════════ 3. SAS Out-of-Band Verification ═══════> │
       │              (User compares 6-digit code)             │
       │                                                       │
       │ ── 4. Pin Certificate Hashes in Trusted Keystore ──── │
       │                                                       │
       │ <════════════ 5. Authenticated mTLS Stream ══════════> │
       │             (All traffic mutually encrypted)          │
```

### The Trust Workflow
1. **Key Generation:** On first run, Connect generates a local Ed25519 identity key and self-signed certificate, stored in:
   - macOS: `~/Library/Application Support/connect/identity.pem`
   - Linux: `~/.config/connect/identity.pem` (Permissions: `0600`).
2. **Pairing Handshake:**
   - Initiated via `connect pair <ip>`.
   - Both nodes compute a Short Authentication String (SAS) / 6-digit pairing code derived from the combination of both TLS public keys:
     $$\text{Code} = \text{BLAKE3}(\text{Cert}_A \mathbin{\Vert} \text{Cert}_B)[0..3] \pmod{10^6}$$
   - The user visually confirms the codes match on both screens.
3. **Mutual Certificate Pinning:**
   - Once confirmed, each node records the other’s certificate fingerprint in `known_peers.json`.
   - From then on, any connection attempt without an exact fingerprint match is dropped before data exchange.

---

## 4. Production Resilience & Edge-Case Engineering

To guarantee industry-standard stability and security, Connect implements 4 critical resilience mechanisms:

### 4.1 Password Manager Sanitization
- On macOS, inspects `NSPasteboard` metadata for:
  - `org.nspasteboard.ConcealedType`
  - `org.nspasteboard.AutoGeneratedType`
  - `com.agilebits.onepassword`
- On Linux, inspects X11/Wayland mime-types for `x-kde-passwordManagerHint`.
- Entries flagged as passwords or sensitive tokens are excluded from clipboard broadcasting and never written to disk history.

### 4.2 Anti-Loop & Origin Tracking
- Every clipboard broadcast carries:
  - `origin_device_id`: UUID of the originating machine.
  - `sequence_number`: Monotonically increasing 64-bit integer.
  - `payload_blake3`: Hash of the content.
- Receiving devices set an atomic `inhibit_local_echo` lock prior to writing to the OS pasteboard.
- Any local change event matching the active hash or originating ID within a 1500ms debounce window is dropped.

### 4.3 Zombie Socket & Sleep/Wake Recovery
- Bi-directional keepalive heartbeats every 8 seconds.
- Failure of 2 consecutive heartbeats (16s total) forcibly triggers socket closure and puts the peer state into exponential backoff reconnection (`1s`, `2s`, `4s`, max `15s`).
- Subscribes to system sleep/wake notifications (via `IOPMregisterForSystemPower` on macOS and `systemd-logind` D-Bus on Linux). On wake, active connections are reset immediately without waiting for TCP timeout.

### 4.4 Resumable, Atomically Finalized File Streaming
- Incoming transfers stream into `filename.ext.part` alongside a state journal (`filename.ext.state`).
- Upon connection drop, reconnecting peers exchange `FILE_RESUME` with the verified byte offset.
- The stream resumes from the exact boundary without re-transmitting previous chunks.
- Upon 100% completion, the full BLAKE3 checksum is validated before the `.part` file is atomically renamed to its destination path.

---

## 5. Core Services Specification (v0.1.0)

### 5.1 Clipboard Synchronization
- **Event-Driven Polling:** Watches system clipboard at 250ms intervals.
- **Payload Types Supported:**
  - `Text`: UTF-8 strings.
  - `URL`: Auto-detected web links.
  - `Image`: Raw PNG buffer synchronization.
- **Safety Cap:** Payloads exceeding 25MB trigger a confirmation prompt to prevent accidental memory spikes.

### 5.2 High-Speed File Drop
- **Streaming Pipeline:** Reads file in 64KB memory-aligned buffers directly into the TLS socket (zero unnecessary copying).
- **Directory Support:** Directories are automatically streamed as a compressed archive on-the-fly without intermediate disk writes.
- **Integrity Guarantee:** Sender and receiver compute streaming BLAKE3 checksums concurrently; files are only finalized upon checksum validation.
- **Collision Protection:** Files are written to `~/Downloads/Connect/` with automatic rename incrementing (`file (1).ext`) to prevent overwrites.

---

## 6. CLI Command Architecture

```bash
# --- Service Management ---
connect service install        # Registers systemd (Linux) or launchd (macOS) service
connect service status         # Displays background daemon state & resource usage
connect service restart        # Restarts the background listener

# --- Pairing & Mesh ---
connect status                 # Shows all discovered LAN & Tailscale peers + ping
connect pair 100.64.0.5        # Initiates secure mTLS pairing handshake
connect unpair @kali           # Revokes trust for a peer
connect peers                  # Lists all trusted, pinned devices

# --- File Operations ---
connect send myfile.tar.gz @kali    # Streams file with an interactive progress bar
connect send ~/MyFolder @kali       # Recursively streams an entire directory
connect transfers                   # Displays active and recent transfer logs

# --- Clipboard Operations ---
connect clip                   # Prints current synchronized clipboard contents
connect clip pause             # Temporarily stops local clipboard broadcasting
connect clip resume            # Resumes synchronization
```

---

## 7. Project Layout (Rust Workspace)

```
connect/
├── Cargo.toml                       # Multi-crate workspace config
├── PLAN.md                          # This architecture specification
├── LICENSE                          # MIT License
├── README.md
│
├── crates/
│   ├── connect-core/                # Shared protocol, crypto, and network primitives
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── crypto/              # mTLS cert generation & fingerprinting
│   │       ├── discovery/           # mDNS + Tailscale socket adapter
│   │       ├── protocol/            # Binary framing & message structures
│   │       └── transport/           # TCP/TLS stream management & heartbeats
│   │
│   ├── connect-clipboard/           # Native clipboard monitor & injector
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── sanitize.rs          # Password manager metadata filtering
│   │       ├── dedupe.rs            # Origin IDs & anti-echo locking
│   │       ├── mac.rs               # macOS NSPasteboard bindings
│   │       ├── linux_x11.rs         # X11 clipboard handler
│   │       └── linux_wayland.rs     # Wayland data control handler
│   │
│   ├── connect-transfer/            # Chunked streaming & BLAKE3 verification
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── sender.rs            # Zero-copy reader & progress callback
│   │       ├── receiver.rs          # Atomic disk writer & validator
│   │       └── resume.rs            # .part state journal & offset resumption
│   │
│   └── connect-cli/                 # Standalone binary entry point
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs              # Clap CLI router
│           ├── commands/            # CLI subcommands implementation
│           └── daemon/              # Background event loop & service hooks
│
└── packaging/                       # Service installation scripts
    ├── com.connect.daemon.plist     # macOS launchd definition
    └── connect.service              # Linux systemd definition
```

---

## 8. Development Roadmap

| Phase | Milestone | Deliverables |
|---|---|---|
| **Phase 1** *(Current)* | **v0.1.0 Core** | Standalone Rust binary, mTLS identity pairing, Tailscale/mDNS routing, clipboard sync with password sanitization, high-speed resumable file drop, and system service installers for macOS & Kali Linux. |
| **Phase 2** *(Future)* | **v0.2.0 Remote Desktop** | High-performance WebRTC streaming pipeline using hardware acceleration (VideoToolbox on macOS, VA-API/NVENC on Linux) with sub-50ms latency. |
| **Phase 3** *(Future)* | **v0.3.0 Mobile Expansion** | Native Android application (Kotlin + Jetpack Compose) running an Android Foreground Service for phone clipboard sync and file drop. |
