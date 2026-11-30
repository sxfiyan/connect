use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::sync::Mutex;
use tracing::{error, info};

use crate::resume::TransferState;
use connect_core::error::{ConnectError, Result};
use connect_core::protocol::Message;

/// Validates that `filename` is a single safe file name with no path traversal,
/// leading slashes, null bytes, or directory separators.
pub fn sanitize_filename(filename: &str) -> Result<String> {
    if filename.is_empty() {
        return Err(ConnectError::Transfer("Filename cannot be empty".into()));
    }
    if filename.contains('\0') {
        return Err(ConnectError::Transfer("Filename contains null byte".into()));
    }
    if filename.starts_with('/') || filename.starts_with('\\') {
        return Err(ConnectError::Transfer(format!(
            "Filename cannot start with a path separator: {}",
            filename
        )));
    }
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(ConnectError::Transfer(format!(
            "Path traversal or separator not allowed in filename: {}",
            filename
        )));
    }

    let mut components = Path::new(filename).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(filename.to_string()),
        _ => Err(ConnectError::Transfer(format!(
            "Invalid filename: {}",
            filename
        ))),
    }
}

pub struct FileReceiver {
    download_dir: PathBuf,
    active_transfers: Mutex<HashMap<String, TransferState>>,
}

impl FileReceiver {
    pub fn new(download_dir: PathBuf) -> Self {
        Self {
            download_dir,
            active_transfers: Mutex::new(HashMap::new()),
        }
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    pub async fn handle_offer(
        &self,
        filename: &str,
        total_size: u64,
        checksum: &str,
        transfer_id: &str,
    ) -> Message {
        let safe_filename = match sanitize_filename(filename) {
            Ok(name) => name,
            Err(e) => {
                error!("Rejected unsafe file offer '{}': {}", filename, e);
                return Message::FileReject {
                    transfer_id: transfer_id.to_string(),
                    reason: e.to_string(),
                };
            }
        };

        if let Err(e) = fs::create_dir_all(&self.download_dir).await {
            error!(
                "Failed to create download dir {:?}: {}",
                self.download_dir, e
            );
            return Message::FileReject {
                transfer_id: transfer_id.to_string(),
                reason: format!("Failed to prepare download directory: {}", e),
            };
        }

        // Check if an existing .part and .state file exist with matching checksum
        let start_offset = if let Some(state) =
            TransferState::load(&self.download_dir, &safe_filename).await
        {
            if state.blake3_checksum == checksum && state.total_size == total_size {
                let part_path = TransferState::part_file_path(&self.download_dir, &safe_filename);
                if let Ok(meta) = fs::metadata(&part_path).await {
                    if meta.len() <= total_size {
                        meta.len()
                    } else {
                        let _ = fs::remove_file(&part_path).await;
                        0
                    }
                } else {
                    0
                }
            } else {
                0
            }
        } else {
            0
        };

        let state = TransferState {
            transfer_id: transfer_id.to_string(),
            filename: safe_filename.clone(),
            total_size,
            blake3_checksum: checksum.to_string(),
            received_bytes: start_offset,
        };
        let _ = state.save(&self.download_dir).await;

        {
            let mut active = self.active_transfers.lock().await;
            active.insert(transfer_id.to_string(), state);
        }

        info!(
            "Accepting file offer: {} (total: {} bytes, resuming from: {})",
            safe_filename, total_size, start_offset
        );
        Message::FileAccept {
            transfer_id: transfer_id.to_string(),
            start_offset,
        }
    }

    pub async fn handle_chunk(
        &self,
        transfer_id: &str,
        offset: u64,
        chunk_bytes: &[u8],
        is_last: bool,
    ) -> Result<Option<PathBuf>> {
        let mut state = {
            let active = self.active_transfers.lock().await;
            active.get(transfer_id).cloned().ok_or_else(|| {
                ConnectError::Transfer(format!("Unknown transfer_id: {}", transfer_id))
            })?
        };

        let safe_filename = sanitize_filename(&state.filename)?;
        let part_path = TransferState::part_file_path(&self.download_dir, &safe_filename);

        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&part_path)
            .await?;

        file.seek(SeekFrom::Start(offset)).await?;
        file.write_all(chunk_bytes).await?;
        file.flush().await?;

        // Update state
        let end_offset = offset.saturating_add(chunk_bytes.len() as u64);
        state.received_bytes = state.received_bytes.max(end_offset);
        let _ = state.save(&self.download_dir).await;
        {
            let mut active = self.active_transfers.lock().await;
            if let Some(entry) = active.get_mut(transfer_id) {
                entry.received_bytes = state.received_bytes;
            }
        }

        if is_last {
            let dest_path = self.finalize_transfer(&state, &part_path).await?;
            let mut active = self.active_transfers.lock().await;
            active.remove(transfer_id);
            Ok(Some(dest_path))
        } else {
            Ok(None)
        }
    }

    pub async fn handle_complete(
        &self,
        transfer_id: &str,
        blake3_checksum: &str,
    ) -> Result<Option<PathBuf>> {
        let state = {
            let active = self.active_transfers.lock().await;
            match active.get(transfer_id).cloned() {
                Some(s) => s,
                None => return Ok(None),
            }
        };

        if state.blake3_checksum != blake3_checksum {
            return Err(ConnectError::Transfer(format!(
                "Checksum mismatch in FileComplete: expected {}, got {}",
                state.blake3_checksum, blake3_checksum
            )));
        }

        let safe_filename = sanitize_filename(&state.filename)?;
        let part_path = TransferState::part_file_path(&self.download_dir, &safe_filename);
        let dest_path = self.finalize_transfer(&state, &part_path).await?;

        let mut active = self.active_transfers.lock().await;
        active.remove(transfer_id);
        Ok(Some(dest_path))
    }

    async fn finalize_transfer(&self, state: &TransferState, part_path: &Path) -> Result<PathBuf> {
        let computed_hash = Self::compute_file_blake3(part_path).await?;
        if computed_hash != state.blake3_checksum {
            error!(
                "Checksum mismatch for {}: expected {}, computed {}",
                state.filename, state.blake3_checksum, computed_hash
            );
            return Err(ConnectError::Transfer(format!(
                "Checksum mismatch: expected {}, got {}",
                state.blake3_checksum, computed_hash
            )));
        }

        let dest_path = self.get_safe_destination_path(&state.filename).await;
        fs::rename(part_path, &dest_path).await?;
        TransferState::cleanup(&self.download_dir, &state.filename).await;

        info!("File received and verified successfully: {:?}", dest_path);
        Ok(dest_path)
    }

    async fn compute_file_blake3(path: &Path) -> Result<String> {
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

    async fn get_safe_destination_path(&self, filename: &str) -> PathBuf {
        let path = Path::new(filename);
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| format!(".{}", e))
            .unwrap_or_default();

        let mut candidate = self.download_dir.join(filename);
        let mut counter = 1;

        while candidate.exists() {
            candidate = self
                .download_dir
                .join(format!("{} ({}){}", stem, counter, ext));
            counter += 1;
        }

        candidate
    }
}
