use std::path::Path;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tracing::info;
use uuid::Uuid;

use connect_core::error::{ConnectError, Result};
use connect_core::protocol::Message;

pub const CHUNK_SIZE: usize = 64 * 1024; // 64 KB

pub struct FileSender;

impl FileSender {
    pub async fn prepare_offer(path: &Path) -> Result<(Message, String)> {
        if !path.exists() {
            return Err(ConnectError::Transfer(format!(
                "File does not exist: {:?}",
                path
            )));
        }

        let metadata = tokio::fs::metadata(path).await?;
        let total_size = metadata.len();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unnamed_file")
            .to_string();

        info!(
            "Computing BLAKE3 checksum for {:?} ({} bytes)...",
            path, total_size
        );
        let mut file = File::open(path).await?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 128 * 1024];

        loop {
            let n = file.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }

        let checksum = hasher.finalize().to_hex().to_string();
        let transfer_id = Uuid::new_v4().to_string();

        let offer = Message::FileOffer {
            transfer_id: transfer_id.clone(),
            filename,
            total_size,
            blake3_checksum: checksum,
        };

        Ok((offer, transfer_id))
    }

    pub async fn stream_file<F, Fut>(
        path: &Path,
        transfer_id: &str,
        start_offset: u64,
        mut on_chunk: F,
    ) -> Result<()>
    where
        F: FnMut(Message, u64, u64) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let metadata = tokio::fs::metadata(path).await?;
        let total_size = metadata.len();

        let mut file = File::open(path).await?;
        if start_offset > 0 {
            info!("Resuming file transfer from byte offset: {}", start_offset);
            file.seek(SeekFrom::Start(start_offset)).await?;
        }

        if total_size == 0 && start_offset == 0 {
            let msg = Message::FileChunk {
                transfer_id: transfer_id.to_string(),
                offset: 0,
                chunk_b64: String::new(),
                is_last: true,
            };
            on_chunk(msg, 0, 0).await?;
            return Ok(());
        }

        let mut current_offset = start_offset;
        let mut buffer = vec![0u8; CHUNK_SIZE];

        while current_offset < total_size {
            let bytes_to_read =
                std::cmp::min(CHUNK_SIZE as u64, total_size - current_offset) as usize;
            file.read_exact(&mut buffer[..bytes_to_read]).await?;

            let chunk_data = &buffer[..bytes_to_read];
            let is_last = (current_offset + bytes_to_read as u64) >= total_size;

            let msg = Message::FileChunk {
                transfer_id: transfer_id.to_string(),
                offset: current_offset,
                chunk_b64: data_encoding::BASE64.encode(chunk_data),
                is_last,
            };

            current_offset += bytes_to_read as u64;
            on_chunk(msg, current_offset, total_size).await?;
        }

        Ok(())
    }
}
