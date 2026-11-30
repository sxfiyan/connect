# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Threat Model & Security Architecture

Personal Mesh (`connect`) is a peer-to-peer device mesh with **no central servers, accounts, or third-party relays**. All peer-to-peer traffic runs over TCP port `53717` (configurable) on either the local LAN or a private Tailscale overlay network (`100.x.y.z`).

### 1. Device Identity & Certificate Pinning

- Each node generates a persistent `DeviceIdentity` (UUID, name, port) and a self-signed X.509 identity certificate (`identity.crt` / `identity.key`) stored in the platform configuration directory (e.g., `~/Library/Application Support/connect/` on macOS, `~/.config/connect/` on Linux).
- Peer trust is managed via **certificate pinning** in `known_peers.json`. Each trusted peer entry records the peer's BLAKE3 certificate fingerprint (`compute_fingerprint`) and base64-encoded DER certificate.
- Unknown or unpinned certificates are rejected on authenticated mTLS connections.

### 2. Mutual TLS (mTLS) & Short Authentication String (SAS)

- **Transport Security:** Peer connections use `rustls` / `tokio-rustls` mutual TLS so both initiator and responder authenticate each other against their pinned identities.
- **Pairing Verification (SAS):** During initial pairing (Trust-On-First-Use), both devices compute a symmetric 6-digit Short Authentication String (`compute_sas`) by hashing the lexicographically ordered DER certificates with **BLAKE3** and taking the first 4 bytes modulo `1,000,000`.
- Users should visually confirm that the 6-digit SAS matches on both devices before approving pairing to prevent active man-in-the-middle (MitM) attacks during initial key exchange.

### 3. File Transfer & `~/Mesh` Path Sanitization

- **Integrity:** All chunked file transfers and `~/Mesh` sync payloads are verified with **BLAKE3** checksums before committing to disk. Corrupted or mismatched chunks are rejected.
- **Path Traversal Protection:** Incoming filenames and relative paths are strictly sanitized to reject `..` traversal components, leading `/` absolute paths, null bytes, and any path escaping the target directory (`~/Downloads/Connect` or `~/Mesh`).
- **Frame Bounds:** Protocol frames enforce `MAX_FRAME_SIZE` (16 MiB) to prevent unbounded memory allocation from malformed or malicious length prefixes.

### 4. Clipboard Sanitization & Anti-Loop

- **Sensitive Content Filtering:** `connect-clipboard` detects and suppresses synchronization of sensitive clipboard entries (such as secrets from password managers including 1Password, Bitwarden, KeePassXC, and Apple Keychain) before they leave the device.
- **Origin Tracking:** Clipboard updates carry origin metadata so nodes do not echo remote updates back into the mesh.

### 5. Out-of-Scope / Assumptions

- **Local Device Compromise:** If an attacker has read/write access to your local user account, `identity.key`, or `known_peers.json`, they can impersonate that node until unpaired (`connect unpair <target>`).
- **Network Metadata:** While payloads are encrypted end-to-end via mTLS, local network observers or Tailscale coordination servers can still observe connection metadata (IPs, ports, packet timing).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately by emailing **sufiyankhan98860@gmail.com** or using GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability" on `sxfiyan/personal-mesh`).

Please include:
- A clear description of the vulnerability and affected crate/component.
- Steps to reproduce or a minimal proof-of-concept.
- Potential impact (e.g., MitM, path traversal, arbitrary file write, credential leak).

We aim to acknowledge reports within 48 hours and provide a remediation timeline once verified.
