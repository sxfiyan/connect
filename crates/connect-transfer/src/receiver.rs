use std::path::{Path, PathBuf};
use tokio::fs::{self, OpenOptions};
use tokio::io::AsyncWriteExt;
use tracing::{error, info};

use crate::resume::TransferState;
use connect_core::error::{ConnectError, Result};
use connect_core::protocol::Message;

pub struct FileReceiver {
    download_dir: PathBuf,
}

impl FileReceiver {
    pub fn new(download_dir: PathBuf) -> Self {
        Self { download_dir }
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    pub async fn handle_offer(&self, filename: &str, total_size: u64, checksum: &str, transfer_id: &str) -> Message {
        fs::create_dir_all(&self.download_dir).await.ok();

        // Check if an existing .part and .state file exist with matching checksum
        let start_offset = if let Some(state) = TransferState::load(&self.download_dir, filename).await {
            if state.blake3_checksum == checksum && state.total_size == total_size {
                let part_path = TransferState::part_file_path(&self.download_dir, filename);
                if let Ok(meta) = fs::metadata(&part_path).await {
                    meta.len()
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
            filename: filename.to_string(),
            total_size,
            blake3_checksum: checksum.to_string(),
            received_bytes: start_offset,
        };
        let _ = state.save(&self.download_dir).await;

        info!("Accepting file offer: {} (total: {} bytes, resuming from: {})", filename, total_size, start_offset);
        Message::FileAccept {
            transfer_id: transfer_id.to_string(),
            start_offset,
        }
    }

    pub async fn handle_chunk(
        &self,
        filename: &str,
        offset: u64,
        chunk_bytes: &[u8],
        is_last: bool,
        expected_checksum: &str,
    ) -> Result<Option<PathBuf>> {
        let part_path = TransferState::part_file_path(&self.download_dir, filename);
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .append(offset > 0)
            .open(&part_path)
            .await?;

        file.write_all(chunk_bytes).await?;
        file.flush().await?;

        // Update state
        if let Some(mut state) = TransferState::load(&self.download_dir, filename).await {
            state.received_bytes = offset + chunk_bytes.len() as u64;
            let _ = state.save(&self.download_dir).await;
        }

        if is_last {
            // Verify final checksum
            let part_data = fs::read(&part_path).await?;
            let computed_hash = blake3::hash(&part_data).to_hex().to_string();

            if computed_hash != expected_checksum {
                error!("Checksum mismatch for {}: expected {}, computed {}", filename, expected_checksum, computed_hash);
                return Err(ConnectError::Transfer(format!(
                    "Checksum mismatch: expected {}, got {}",
                    expected_checksum, computed_hash
                )));
            }

            // Atomic rename to collision-safe destination
            let dest_path = self.get_safe_destination_path(filename).await;
            fs::rename(&part_path, &dest_path).await?;
            TransferState::cleanup(&self.download_dir, filename).await;

            info!("File received and verified successfully: {:?}", dest_path);
            Ok(Some(dest_path))
        } else {
            Ok(None)
        }
    }

    async fn get_safe_destination_path(&self, filename: &str) -> PathBuf {
        let path = Path::new(filename);
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
        let ext = path.extension().and_then(|s| s.to_str()).map(|e| format!(".{}", e)).unwrap_or_default();

        let mut candidate = self.download_dir.join(filename);
        let mut counter = 1;

        while candidate.exists() {
            candidate = self.download_dir.join(format!("{} ({}){}", stem, counter, ext));
            counter += 1;
        }

        candidate
    }
}
