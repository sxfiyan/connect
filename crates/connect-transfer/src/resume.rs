use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use tokio::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferState {
    pub transfer_id: String,
    pub filename: String,
    pub total_size: u64,
    pub blake3_checksum: String,
    pub received_bytes: u64,
}

impl TransferState {
    pub fn state_file_path(base_dir: &Path, filename: &str) -> PathBuf {
        base_dir.join(format!("{}.state", filename))
    }

    pub fn part_file_path(base_dir: &Path, filename: &str) -> PathBuf {
        base_dir.join(format!("{}.part", filename))
    }

    pub async fn load(base_dir: &Path, filename: &str) -> Option<Self> {
        let path = Self::state_file_path(base_dir, filename);
        if let Ok(data) = fs::read_to_string(path).await {
            serde_json::from_str(&data).ok()
        } else {
            None
        }
    }

    pub async fn save(&self, base_dir: &Path) -> std::io::Result<()> {
        let path = Self::state_file_path(base_dir, &self.filename);
        let data = serde_json::to_string(self)?;
        fs::write(path, data).await
    }

    pub async fn cleanup(base_dir: &Path, filename: &str) {
        let state_path = Self::state_file_path(base_dir, filename);
        let _ = fs::remove_file(state_path).await;
    }
}
