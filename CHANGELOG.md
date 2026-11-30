# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- MIT `LICENSE`, `CONTRIBUTING.md`, `SECURITY.md`, `CHANGELOG.md`, and GitHub Actions CI workflow (`.github/workflows/ci.yml`).
- Persistent `DeviceIdentity` (`device.json`) and mTLS transport helpers via `tokio-rustls`.
- Live daemon state reporting (`daemon_state.json`) and Dynamic Island HUD integration.
- Path-traversal sanitization, `SeekFrom::Start` resumable chunk writes, and chunked `~/Mesh` replication.

### Fixed
- Outbound `ClipboardSync` broadcasting, `FileChunk`/`FileComplete` daemon handling, and strict pairing certificate validation.
- Portable `connect` binary resolution in `ui/island/island.m`.

## [0.1.0] - 2026-11-23

### Added
- Initial release of `personal-mesh` (`connect`) Rust workspace:
  - `connect-core`: Identity, BLAKE3 fingerprint & 6-digit SAS verification, length-prefixed framing, mDNS & Tailscale discovery, `PeerRouter`, Context Handoff ("ReZume"), and `~/Mesh` sync engine.
  - `connect-clipboard`: Real-time clipboard monitoring with anti-loop origin tracking and password-manager sanitization.
  - `connect-transfer`: 64 KB chunked file transfer engine with `.part`/`.state` journaled resume and BLAKE3 checksums.
  - `connect-cli`: Unified `connect` CLI (`daemon`, `status`, `pair`, `peers`, `unpair`, `send`, `clip`, `handoff`, `mesh`, `island`, `service`).
  - `ui/island`: Native macOS Objective-C/AppKit Dynamic Island floating HUD.
