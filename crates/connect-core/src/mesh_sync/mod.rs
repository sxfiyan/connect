use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::fs::{self as async_fs, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::sync::{mpsc, Mutex};
use tracing::{error, info, warn};

use crate::config::{get_config_dir, get_mesh_dir};
use crate::error::{ConnectError, Result};
use crate::protocol::{MeshManifestEntry, Message};

pub const MESH_CHUNK_SIZE: usize = 64 * 1024; // 64 KB
/// Maximum raw file size that fits safely inside a single `MeshFileDeliver` JSON/base64 frame
/// below `MAX_FRAME_SIZE` (16 MB). Larger files should use `stream_file_chunks` / `save_synced_chunk`.
pub const MESH_MAX_SINGLE_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Validates that `rel_path` is a safe relative path within `mesh_dir` with no path traversal,
/// leading slashes, null bytes, or symlink escapes.
pub fn sanitize_mesh_path(mesh_dir: &Path, rel_path: &str) -> Result<PathBuf> {
    if rel_path.is_empty() {
        return Err(ConnectError::Transfer(
            "Relative path cannot be empty".into(),
        ));
    }
    if rel_path.contains('\0') {
        return Err(ConnectError::Transfer(
            "Relative path contains null byte".into(),
        ));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(ConnectError::Transfer(format!(
            "Relative path cannot be absolute: {}",
            rel_path
        )));
    }
    if rel_path.contains('\\') || rel_path.contains("..") {
        return Err(ConnectError::Transfer(format!(
            "Path traversal not allowed in relative path: {}",
            rel_path
        )));
    }

    let path = Path::new(rel_path);
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(ConnectError::Transfer(format!(
                    "Invalid path component in relative path: {}",
                    rel_path
                )));
            }
        }
    }

    let joined = mesh_dir.join(path);

    // If mesh_dir exists on disk, ensure no existing ancestor is a symlink escaping mesh_dir.
    if let Ok(canon_root) = fs::canonicalize(mesh_dir) {
        let mut check = joined.as_path();
        while check != mesh_dir {
            if check.exists() {
                let canon_check = fs::canonicalize(check)?;
                if !canon_check.starts_with(&canon_root) {
                    return Err(ConnectError::Transfer(format!(
                        "Path escapes mesh root directory: {}",
                        rel_path
                    )));
                }
                break;
            }
            match check.parent() {
                Some(p) => check = p,
                None => break,
            }
        }
    }

    Ok(joined)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn stream_blake3_hash_sync(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

async fn stream_blake3_hash_async(path: &Path) -> Result<String> {
    let mut file = File::open(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshManifest {
    pub files: HashMap<String, MeshManifestEntry>,
}

impl MeshManifest {
    pub fn file_path() -> PathBuf {
        get_config_dir().join("mesh_manifest.json")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::file_path())
    }

    pub fn load_from(path: &Path) -> Self {
        if path.exists() {
            if let Ok(data) = fs::read_to_string(path) {
                if let Ok(manifest) = serde_json::from_str(&data) {
                    return manifest;
                }
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::file_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let data = serde_json::to_string_pretty(self)?;
        fs::write(path, data)?;
        Ok(())
    }
}

pub struct MeshSyncEngine {
    mesh_dir: PathBuf,
    manifest_path: PathBuf,
    manifest: Arc<Mutex<MeshManifest>>,
}

impl Default for MeshSyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MeshSyncEngine {
    pub fn new() -> Self {
        let mesh_dir = get_mesh_dir();
        let _ = fs::create_dir_all(&mesh_dir);
        let manifest_path = MeshManifest::file_path();
        let manifest = Arc::new(Mutex::new(MeshManifest::load_from(&manifest_path)));

        Self {
            mesh_dir,
            manifest_path,
            manifest,
        }
    }

    /// Creates a `MeshSyncEngine` rooted at a custom directory (isolated from `~/Mesh` and global config).
    pub fn with_dir(mesh_dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&mesh_dir);
        let manifest_path = mesh_dir.join(".mesh_manifest.json");
        let manifest = Arc::new(Mutex::new(MeshManifest::load_from(&manifest_path)));

        Self {
            mesh_dir,
            manifest_path,
            manifest,
        }
    }

    pub fn mesh_dir(&self) -> &Path {
        &self.mesh_dir
    }

    pub fn can_deliver_single_frame(size: u64) -> bool {
        size <= MESH_MAX_SINGLE_FRAME_BYTES as u64
    }

    /// Recursively scans the ~/Mesh folder and updates the local manifest
    pub async fn scan_and_update(&self) -> Result<Vec<MeshManifestEntry>> {
        let mut updated = Vec::new();
        let mut seen_paths = HashMap::new();

        self.walk_dir(&self.mesh_dir, &mut seen_paths)?;

        let mut manifest = self.manifest.lock().await;

        // Check for new or modified files
        for (rel_path, (size, mtime)) in seen_paths.iter() {
            let full_path = self.mesh_dir.join(rel_path);
            let mut need_hash = true;

            if let Some(existing) = manifest.files.get(rel_path) {
                if !existing.is_deleted && existing.size == *size && existing.modified_ms == *mtime
                {
                    need_hash = false;
                }
            }

            if need_hash {
                if let Ok(hash) = stream_blake3_hash_sync(&full_path) {
                    let entry = MeshManifestEntry {
                        relative_path: rel_path.clone(),
                        size: *size,
                        blake3_hash: hash,
                        modified_ms: *mtime,
                        is_deleted: false,
                    };
                    manifest.files.insert(rel_path.clone(), entry.clone());
                    updated.push(entry);
                    info!("📁 Mesh hot-folder indexed: {} ({} bytes)", rel_path, size);
                }
            }
        }

        // Check for deleted files
        for (rel_path, entry) in manifest.files.iter_mut() {
            if !entry.is_deleted && !seen_paths.contains_key(rel_path) {
                entry.is_deleted = true;
                entry.modified_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64;
                updated.push(entry.clone());
                info!("🗑️ Mesh hot-folder marked deleted: {}", rel_path);
            }
        }

        manifest.save_to(&self.manifest_path)?;
        Ok(manifest.files.values().cloned().collect())
    }

    fn walk_dir(&self, dir: &Path, seen: &mut HashMap<String, (u64, u64)>) -> Result<()> {
        if !dir.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();

            // Ignore hidden files and conflict files
            if name.starts_with('.') || name.contains(".conflict.") {
                continue;
            }

            if path.is_dir() {
                self.walk_dir(&path, seen)?;
            } else if path.is_file() {
                if let Ok(meta) = path.metadata() {
                    let rel_path = path
                        .strip_prefix(&self.mesh_dir)
                        .map_err(|e| ConnectError::Other(e.to_string()))?
                        .to_string_lossy()
                        .to_string();

                    let mtime = meta
                        .modified()
                        .unwrap_or(SystemTime::now())
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as u64;

                    seen.insert(rel_path, (meta.len(), mtime));
                }
            }
        }
        Ok(())
    }

    /// Compare remote manifest against local manifest and return entries we need to pull
    pub async fn compute_needed_files(
        &self,
        remote_files: &[MeshManifestEntry],
    ) -> Vec<MeshManifestEntry> {
        let manifest = self.manifest.lock().await;
        let mut needed = Vec::new();

        for r_entry in remote_files {
            let local_path = match sanitize_mesh_path(&self.mesh_dir, &r_entry.relative_path) {
                Ok(p) => p,
                Err(e) => {
                    warn!(
                        "Ignoring unsafe remote mesh path '{}': {}",
                        r_entry.relative_path, e
                    );
                    continue;
                }
            };

            if r_entry.is_deleted {
                // If deleted remotely, delete locally if present
                if local_path.exists() {
                    let _ = fs::remove_file(local_path);
                }
                continue;
            }

            match manifest.files.get(&r_entry.relative_path) {
                Some(l_entry) => {
                    if l_entry.blake3_hash != r_entry.blake3_hash
                        && r_entry.modified_ms > l_entry.modified_ms
                    {
                        needed.push(r_entry.clone());
                    }
                }
                None => {
                    needed.push(r_entry.clone());
                }
            }
        }
        needed
    }

    fn preserve_conflict_if_needed(&self, rel_path: &str, target_path: &Path, remote_hash: &str) {
        if target_path.exists() {
            if let Ok(existing_hash) = stream_blake3_hash_sync(target_path) {
                if existing_hash != remote_hash {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let conflict_name = format!("{}.conflict.{}.old", rel_path, ts);
                    let conflict_path = self.mesh_dir.join(&conflict_name);
                    let _ = fs::rename(target_path, conflict_path);
                    warn!(
                        "⚠️ Mesh conflict detected on {}. Saved backup copy.",
                        rel_path
                    );
                }
            }
        }
    }

    /// Write incoming synced file with automatic conflict preservation
    pub async fn save_synced_file(
        &self,
        rel_path: &str,
        content: &[u8],
        remote_hash: &str,
    ) -> Result<()> {
        let target_path = sanitize_mesh_path(&self.mesh_dir, rel_path)?;

        // Ensure parent directories exist
        if let Some(parent) = target_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        // Conflict check
        self.preserve_conflict_if_needed(rel_path, &target_path, remote_hash);

        fs::write(&target_path, content)?;
        info!("✅ Mesh synced file saved: {:?}", target_path);

        // Update manifest
        let mut manifest = self.manifest.lock().await;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        manifest.files.insert(
            rel_path.to_string(),
            MeshManifestEntry {
                relative_path: rel_path.to_string(),
                size: content.len() as u64,
                blake3_hash: remote_hash.to_string(),
                modified_ms: now_ms,
                is_deleted: false,
            },
        );
        manifest.save_to(&self.manifest_path)?;

        Ok(())
    }

    /// Streams a file from `~/Mesh` in 64KB `Message::FileChunk` frames without loading the entire file into memory.
    /// Returns the computed BLAKE3 hex hash of the streamed file.
    pub async fn stream_file_chunks<F, Fut>(
        &self,
        rel_path: &str,
        transfer_id: &str,
        mut on_chunk: F,
    ) -> Result<String>
    where
        F: FnMut(Message, u64, u64) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let full_path = sanitize_mesh_path(&self.mesh_dir, rel_path)?;
        let metadata = async_fs::metadata(&full_path).await?;
        let total_size = metadata.len();

        let mut file = File::open(&full_path).await?;
        let mut hasher = blake3::Hasher::new();

        if total_size == 0 {
            let hash = hasher.finalize().to_hex().to_string();
            let msg = Message::FileChunk {
                transfer_id: transfer_id.to_string(),
                offset: 0,
                chunk_b64: String::new(),
                is_last: true,
            };
            on_chunk(msg, 0, 0).await?;
            return Ok(hash);
        }

        let mut current_offset = 0u64;
        let mut buffer = vec![0u8; MESH_CHUNK_SIZE];

        while current_offset < total_size {
            let bytes_to_read =
                std::cmp::min(MESH_CHUNK_SIZE as u64, total_size - current_offset) as usize;
            file.read_exact(&mut buffer[..bytes_to_read]).await?;

            let chunk = &buffer[..bytes_to_read];
            hasher.update(chunk);
            let is_last = (current_offset + bytes_to_read as u64) >= total_size;

            let msg = Message::FileChunk {
                transfer_id: transfer_id.to_string(),
                offset: current_offset,
                chunk_b64: encode_base64(chunk),
                is_last,
            };

            current_offset += bytes_to_read as u64;
            on_chunk(msg, current_offset, total_size).await?;
        }

        Ok(hasher.finalize().to_hex().to_string())
    }

    /// Writes a chunk of an incoming synced mesh file to a hidden `.meshpart.<transfer_id>` file using `SeekFrom::Start(offset)`.
    /// When `is_last` is true, verifies the BLAKE3 checksum, preserves any conflicting local file, and atomically renames into place.
    pub async fn save_synced_chunk(
        &self,
        rel_path: &str,
        transfer_id: &str,
        offset: u64,
        chunk: &[u8],
        is_last: bool,
        remote_hash: &str,
    ) -> Result<Option<PathBuf>> {
        let target_path = sanitize_mesh_path(&self.mesh_dir, rel_path)?;
        if transfer_id.is_empty()
            || transfer_id.contains('/')
            || transfer_id.contains('\\')
            || transfer_id.contains("..")
            || transfer_id.contains('\0')
        {
            return Err(ConnectError::Transfer(format!(
                "Invalid transfer_id: {}",
                transfer_id
            )));
        }

        let part_path = self.mesh_dir.join(format!(".meshpart.{}", transfer_id));
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part_path)
            .await?;
        file.seek(SeekFrom::Start(offset)).await?;
        file.write_all(chunk).await?;
        file.flush().await?;

        if !is_last {
            return Ok(None);
        }

        let computed_hash = stream_blake3_hash_async(&part_path).await?;
        if computed_hash != remote_hash {
            let _ = async_fs::remove_file(&part_path).await;
            return Err(ConnectError::Transfer(format!(
                "Mesh chunked checksum mismatch for {}: expected {}, got {}",
                rel_path, remote_hash, computed_hash
            )));
        }

        let size = async_fs::metadata(&part_path).await?.len();

        if let Some(parent) = target_path.parent() {
            async_fs::create_dir_all(parent).await?;
        }

        self.preserve_conflict_if_needed(rel_path, &target_path, remote_hash);
        async_fs::rename(&part_path, &target_path).await?;
        info!("✅ Mesh chunked file saved: {:?}", target_path);

        let mut manifest = self.manifest.lock().await;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        manifest.files.insert(
            rel_path.to_string(),
            MeshManifestEntry {
                relative_path: rel_path.to_string(),
                size,
                blake3_hash: remote_hash.to_string(),
                modified_ms: now_ms,
                is_deleted: false,
            },
        );
        manifest.save_to(&self.manifest_path)?;

        Ok(Some(target_path))
    }

    /// Starts a background file watcher on ~/Mesh that notifies an outbound channel
    pub fn start_watcher(self: Arc<Self>, notify_tx: mpsc::Sender<()>) -> Result<()> {
        let watch_dir = self.mesh_dir.clone();

        tokio::task::spawn_blocking(move || {
            let (tx, rx) = std::sync::mpsc::channel();

            let mut watcher: RecommendedWatcher = match RecommendedWatcher::new(
                tx,
                Config::default().with_poll_interval(Duration::from_millis(500)),
            ) {
                Ok(w) => w,
                Err(e) => {
                    error!("Failed to create Mesh notify watcher: {}", e);
                    return;
                }
            };

            if let Err(e) = watcher.watch(&watch_dir, RecursiveMode::Recursive) {
                error!("Failed to watch Mesh folder {:?}: {}", watch_dir, e);
                return;
            }

            info!("👀 Watching ~/Mesh for real-time peer replication");

            while let Ok(event_res) = rx.recv() {
                match event_res {
                    Ok(Event { .. }) => {
                        // Debounce by draining queued events
                        while rx.recv_timeout(Duration::from_millis(300)).is_ok() {}
                        let _ = notify_tx.blocking_send(());
                    }
                    Err(e) => {
                        warn!("Watch error: {}", e);
                    }
                }
            }
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "{}_{}_{}_{}",
                prefix,
                std::process::id(),
                ts,
                id
            ));
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn decode_base64(input: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let bytes = input.as_bytes();
        let val = |b: u8| -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => 0,
            }
        };
        for chunk in bytes.chunks(4) {
            if chunk.len() < 4 {
                break;
            }
            let n = ((val(chunk[0]) as u32) << 18)
                | ((val(chunk[1]) as u32) << 12)
                | ((val(chunk[2]) as u32) << 6)
                | (val(chunk[3]) as u32);
            out.push(((n >> 16) & 0xFF) as u8);
            if chunk[2] != b'=' {
                out.push(((n >> 8) & 0xFF) as u8);
            }
            if chunk[3] != b'=' {
                out.push((n & 0xFF) as u8);
            }
        }
        out
    }

    #[tokio::test]
    async fn test_mesh_path_traversal_rejection() {
        let root = TempDir::new("mesh_traversal");
        let outside_file = root.path.join("outside.txt");
        fs::write(&outside_file, b"keep me").unwrap();

        let mesh_dir = root.path.join("mesh");
        let engine = MeshSyncEngine::with_dir(mesh_dir.clone());

        for bad in [
            "../etc/passwd",
            "sub/../../etc/passwd",
            "/etc/passwd",
            "\\etc\\passwd",
            "foo\0bar",
            "",
            ".",
            "..",
        ] {
            assert!(
                sanitize_mesh_path(&mesh_dir, bad).is_err(),
                "expected rejection for {:?}",
                bad
            );
            assert!(
                engine
                    .save_synced_file(bad, b"evil", "deadbeef")
                    .await
                    .is_err(),
                "expected save_synced_file rejection for {:?}",
                bad
            );
            assert!(
                engine
                    .save_synced_chunk(bad, "tx1", 0, b"evil", true, "deadbeef")
                    .await
                    .is_err(),
                "expected save_synced_chunk rejection for {:?}",
                bad
            );
        }

        // Ensure compute_needed_files ignores malicious delete entries
        let malicious = vec![MeshManifestEntry {
            relative_path: "../outside.txt".to_string(),
            size: 0,
            blake3_hash: String::new(),
            modified_ms: 1,
            is_deleted: true,
        }];
        let needed = engine.compute_needed_files(&malicious).await;
        assert!(needed.is_empty());
        assert!(outside_file.exists(), "outside file must not be deleted");
    }

    #[tokio::test]
    async fn test_mesh_conflict_backup_creation() {
        let root = TempDir::new("mesh_conflict");
        let engine = MeshSyncEngine::with_dir(root.path.clone());

        let original = b"local version";
        let orig_hash = blake3::hash(original).to_hex().to_string();
        engine
            .save_synced_file("notes.txt", original, &orig_hash)
            .await
            .unwrap();

        let remote = b"remote version";
        let remote_hash = blake3::hash(remote).to_hex().to_string();
        engine
            .save_synced_file("notes.txt", remote, &remote_hash)
            .await
            .unwrap();

        assert_eq!(fs::read(root.path.join("notes.txt")).unwrap(), remote);

        let backups: Vec<_> = fs::read_dir(&root.path)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name.starts_with("notes.txt.conflict.") && name.ends_with(".old")
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected 1 conflict backup file");
        assert_eq!(fs::read(backups[0].path()).unwrap(), original);
    }

    #[tokio::test]
    async fn test_mesh_chunked_streaming_and_checksum() {
        let src_dir = TempDir::new("mesh_src");
        let dst_dir = TempDir::new("mesh_dst");
        let src_engine = MeshSyncEngine::with_dir(src_dir.path.clone());
        let dst_engine = MeshSyncEngine::with_dir(dst_dir.path.clone());

        // > 200 KB file spanning multiple 64KB chunks
        let payload: Vec<u8> = (0..(200 * 1024 + 123)).map(|i| (i % 251) as u8).collect();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();
        fs::create_dir_all(src_dir.path.join("nested")).unwrap();
        fs::write(src_dir.path.join("nested/big.bin"), &payload).unwrap();

        let mut chunks = Vec::new();
        let streamed_hash = src_engine
            .stream_file_chunks("nested/big.bin", "mesh-tx-1", |msg, _cur, _tot| {
                chunks.push(msg);
                async { Ok(()) }
            })
            .await
            .unwrap();
        assert_eq!(streamed_hash, expected_hash);
        assert_eq!(chunks.len(), 4); // 64+64+64+8.1KB

        let mut saved_path = None;
        for msg in chunks {
            if let Message::FileChunk {
                transfer_id,
                offset,
                chunk_b64,
                is_last,
            } = msg
            {
                let bytes = decode_base64(&chunk_b64);
                saved_path = dst_engine
                    .save_synced_chunk(
                        "nested/big.bin",
                        &transfer_id,
                        offset,
                        &bytes,
                        is_last,
                        &expected_hash,
                    )
                    .await
                    .unwrap();
            }
        }

        let final_path = saved_path.expect("expected final path on last chunk");
        assert_eq!(fs::read(&final_path).unwrap(), payload);
        assert!(!dst_dir.path.join(".meshpart.mesh-tx-1").exists());

        // Verify checksum mismatch rejection
        let err = dst_engine
            .save_synced_chunk(
                "nested/bad.bin",
                "mesh-tx-bad",
                0,
                b"corrupted",
                true,
                "0000000000000000000000000000000000000000000000000000000000000000",
            )
            .await;
        assert!(err.is_err());
        assert!(!dst_dir.path.join("nested/bad.bin").exists());
        assert!(!dst_dir.path.join(".meshpart.mesh-tx-bad").exists());
    }

    #[test]
    fn test_mesh_single_frame_limit() {
        assert!(MeshSyncEngine::can_deliver_single_frame(
            MESH_MAX_SINGLE_FRAME_BYTES as u64
        ));
        assert!(!MeshSyncEngine::can_deliver_single_frame(
            MESH_MAX_SINGLE_FRAME_BYTES as u64 + 1
        ));
    }
}
