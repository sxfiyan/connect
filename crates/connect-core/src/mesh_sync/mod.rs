use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use notify::{Config, Event, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex};
use tracing::{error, info, warn};

use crate::config::{get_config_dir, get_mesh_dir};
use crate::error::{ConnectError, Result};
use crate::protocol::MeshManifestEntry;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeshManifest {
    pub files: HashMap<String, MeshManifestEntry>,
}

impl MeshManifest {
    pub fn file_path() -> PathBuf {
        get_config_dir().join("mesh_manifest.json")
    }

    pub fn load() -> Self {
        let p = Self::file_path();
        if p.exists() {
            if let Ok(data) = fs::read_to_string(&p) {
                if let Ok(manifest) = serde_json::from_str(&data) {
                    return manifest;
                }
            }
        }
        Self::default()
    }

    pub fn save(&self) -> Result<()> {
        let p = Self::file_path();
        let data = serde_json::to_string_pretty(self)?;
        fs::write(p, data)?;
        Ok(())
    }
}

pub struct MeshSyncEngine {
    mesh_dir: PathBuf,
    manifest: Arc<Mutex<MeshManifest>>,
}

impl MeshSyncEngine {
    pub fn new() -> Self {
        let mesh_dir = get_mesh_dir();
        let _ = fs::create_dir_all(&mesh_dir);
        let manifest = Arc::new(Mutex::new(MeshManifest::load()));

        Self {
            mesh_dir,
            manifest,
        }
    }

    pub fn mesh_dir(&self) -> &Path {
        &self.mesh_dir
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
                if !existing.is_deleted && existing.size == *size && existing.modified_ms == *mtime {
                    need_hash = false;
                }
            }

            if need_hash {
                if let Ok(bytes) = fs::read(&full_path) {
                    let hash = blake3::hash(&bytes).to_hex().to_string();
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
                entry.modified_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
                updated.push(entry.clone());
                info!("🗑️ Mesh hot-folder marked deleted: {}", rel_path);
            }
        }

        manifest.save()?;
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
                    let rel_path = path.strip_prefix(&self.mesh_dir)
                        .map_err(|e| ConnectError::Other(e.to_string()))?
                        .to_string_lossy()
                        .to_string();

                    let mtime = meta.modified()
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
    pub async fn compute_needed_files(&self, remote_files: &[MeshManifestEntry]) -> Vec<MeshManifestEntry> {
        let manifest = self.manifest.lock().await;
        let mut needed = Vec::new();

        for r_entry in remote_files {
            if r_entry.is_deleted {
                // If deleted remotely, delete locally if present
                let local_path = self.mesh_dir.join(&r_entry.relative_path);
                if local_path.exists() {
                    let _ = fs::remove_file(local_path);
                }
                continue;
            }

            match manifest.files.get(&r_entry.relative_path) {
                Some(l_entry) => {
                    if l_entry.blake3_hash != r_entry.blake3_hash && r_entry.modified_ms > l_entry.modified_ms {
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

    /// Write incoming synced file with automatic conflict preservation
    pub async fn save_synced_file(&self, rel_path: &str, content: &[u8], remote_hash: &str) -> Result<()> {
        let target_path = self.mesh_dir.join(rel_path);

        // Ensure parent directories exist
        if let Some(parent) = target_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        // Conflict check
        if target_path.exists() {
            if let Ok(existing_bytes) = fs::read(&target_path) {
                let existing_hash = blake3::hash(&existing_bytes).to_hex().to_string();
                if existing_hash != remote_hash {
                    // Conflict! Preserve local file
                    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
                    let conflict_name = format!("{}.conflict.{}.old", rel_path, ts);
                    let conflict_path = self.mesh_dir.join(&conflict_name);
                    let _ = fs::rename(&target_path, conflict_path);
                    warn!("⚠️ Mesh conflict detected on {}. Saved backup copy.", rel_path);
                }
            }
        }

        fs::write(&target_path, content)?;
        info!("✅ Mesh synced file saved: {:?}", target_path);

        // Update manifest
        let mut manifest = self.manifest.lock().await;
        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
        manifest.files.insert(rel_path.to_string(), MeshManifestEntry {
            relative_path: rel_path.to_string(),
            size: content.len() as u64,
            blake3_hash: remote_hash.to_string(),
            modified_ms: now_ms,
            is_deleted: false,
        });
        manifest.save()?;

        Ok(())
    }

    /// Starts a background file watcher on ~/Mesh that notifies an outbound channel
    pub fn start_watcher(
        self: Arc<Self>,
        notify_tx: mpsc::Sender<()>,
    ) -> Result<()> {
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
                        while let Ok(_) = rx.recv_timeout(Duration::from_millis(300)) {}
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
