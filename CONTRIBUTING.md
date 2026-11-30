# Contributing to Personal Mesh (`connect`)

Thank you for your interest in contributing to Personal Mesh! This guide covers local development setup, coding and testing standards, and the pull request checklist.

## Development Setup

### Prerequisites

- **Rust toolchain** (stable, edition 2021) with `rustfmt` and `clippy`:
  ```bash
  rustup update stable
  rustup component add rustfmt clippy
  ```
- **macOS (optional, for the Dynamic Island HUD):** Xcode Command Line Tools (`clang` with AppKit/Cocoa & QuartzCore frameworks).
- **Tailscale (optional):** Installed and authenticated if testing WAN overlay routing (`100.x.y.z`).

### Build & Run Locally

```bash
# Clone the repository
git clone https://github.com/sxfiyan/personal-mesh.git
cd personal-mesh

# Build all workspace crates
cargo build --workspace

# Build optimized release binary (target/release/connect)
cargo build --release
```

On macOS, build the Dynamic Island HUD overlay:

```bash
clang -Wall -Wextra -Werror -O2 -fobjc-arc -framework Cocoa -framework QuartzCore \
  ui/island/island.m -o target/release/connect-island
```

## Workspace Layout

- `crates/connect-core`: Identity, mTLS/SAS cryptography, protocol framing, mDNS/Tailscale discovery, `PeerRouter`, Context Handoff, and `~/Mesh` sync engine.
- `crates/connect-clipboard`: Cross-platform pasteboard monitor, origin anti-loop tracking, and password-manager sanitization.
- `crates/connect-transfer`: 64 KB chunked file transfer engine with `.part`/`.state` journaled resume and BLAKE3 integrity verification.
- `crates/connect-cli`: Unified `connect` binary (`daemon`, `status`, `pair`, `peers`, `unpair`, `send`, `clip`, `handoff`, `mesh`, `island`, `service`).
- `ui/island`: Native macOS Objective-C/AppKit Dynamic Island floating HUD.

## Testing Standards

All changes must pass formatting, linting, and the workspace test suite before opening a PR:

```bash
# 1. Formatting check
cargo fmt --all -- --check

# 2. Strict lint check (warnings are errors)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Full workspace unit & integration tests
cargo test --workspace

# 4. Release build verification
cargo build --release
```

### Writing Tests

- **Cryptography & Transport (`connect-core`):** Cover identity persistence, symmetric SAS derivation, `KnownPeers` persistence, and mTLS handshakes (including rejection of untrusted certificates).
- **File Transfer & Mesh Sync (`connect-transfer`, `connect-core`):** Cover 64 KB chunked transfers, `.part`/`.state` resume, BLAKE3 checksum mismatch rejection, conflict preservation, and path-traversal rejection (e.g., `../`, leading `/`, null bytes).
- **Daemon & Routing (`connect-cli`, `connect-clipboard`):** Cover clipboard anti-loop behavior, `PeerRouter` LAN/Tailscale resolution, and loopback pairing/handoff flows.
- Never write tests that require external internet access or unmocked third-party services.

## Pull Request Checklist

- [ ] Code is formatted with `cargo fmt --all`.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings.
- [ ] `cargo test --workspace` passes with all tests green.
- [ ] New public APIs and non-obvious invariants are documented.
- [ ] Security-sensitive changes (mTLS, pairing, file paths, clipboard sanitization) include regression tests and, if applicable, updates to `SECURITY.md`.
- [ ] User-facing changes are noted under `[Unreleased]` in `CHANGELOG.md`.
- [ ] If `ui/island/island.m` was modified, `clang -Wall -Wextra -Werror` compiles cleanly on macOS.
