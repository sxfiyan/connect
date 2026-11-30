use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use connect_core::protocol::Message;
use connect_transfer::{sanitize_filename, FileReceiver, FileSender, TransferState, CHUNK_SIZE};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "{}_{}_{}_{}",
            prefix,
            std::process::id(),
            ts,
            seq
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

#[tokio::test]
async fn test_64kb_chunked_transfer() {
    let src_dir = TempDir::new("transfer_src");
    let dst_dir = TempDir::new("transfer_dst");

    // 200 KB + 777 bytes => 4 chunks (3x 64KB + 1 partial)
    let data: Vec<u8> = (0..(200 * 1024 + 777)).map(|i| (i % 253) as u8).collect();
    let src_file = src_dir.path.join("payload.bin");
    fs::write(&src_file, &data).unwrap();

    let (offer, transfer_id) = FileSender::prepare_offer(&src_file).await.unwrap();
    let receiver = FileReceiver::new(dst_dir.path.clone());

    let (filename, total_size, checksum) = match offer {
        Message::FileOffer {
            filename,
            total_size,
            blake3_checksum,
            ..
        } => (filename, total_size, blake3_checksum),
        _ => panic!("expected FileOffer"),
    };

    let accept = receiver
        .handle_offer(&filename, total_size, &checksum, &transfer_id)
        .await;
    let start_offset = match accept {
        Message::FileAccept { start_offset, .. } => start_offset,
        other => panic!("expected FileAccept, got {:?}", other),
    };
    assert_eq!(start_offset, 0);

    let chunk_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let final_dest = std::sync::Arc::new(tokio::sync::Mutex::new(None));

    // Natively async stream_file without block_in_place/block_on
    FileSender::stream_file(&src_file, &transfer_id, start_offset, |msg, _cur, _tot| {
        let receiver_ref = &receiver;
        let final_dest_ref = final_dest.clone();
        let chunk_count_ref = chunk_count.clone();
        async move {
            chunk_count_ref.fetch_add(1, Ordering::Relaxed);
            if let Message::FileChunk {
                transfer_id,
                offset,
                chunk_b64,
                is_last,
            } = msg
            {
                let bytes = data_encoding::BASE64.decode(chunk_b64.as_bytes()).unwrap();
                assert!(bytes.len() <= CHUNK_SIZE);
                if let Some(dest) = receiver_ref
                    .handle_chunk(&transfer_id, offset, &bytes, is_last)
                    .await?
                {
                    *final_dest_ref.lock().await = Some(dest);
                }
            }
            Ok(())
        }
    })
    .await
    .unwrap();

    assert_eq!(chunk_count.load(Ordering::Relaxed), 4);
    let dest = final_dest
        .lock()
        .await
        .clone()
        .expect("expected final destination path");
    assert_eq!(fs::read(&dest).unwrap(), data);
    assert!(!TransferState::part_file_path(&dst_dir.path, &filename).exists());
    assert!(!TransferState::state_file_path(&dst_dir.path, &filename).exists());
}

#[tokio::test]
async fn test_interrupted_part_state_resume() {
    let src_dir = TempDir::new("resume_src");
    let dst_dir = TempDir::new("resume_dst");

    let data: Vec<u8> = (0..(3 * CHUNK_SIZE + 512)).map(|i| (i % 199) as u8).collect();
    let src_file = src_dir.path.join("video.mp4");
    fs::write(&src_file, &data).unwrap();

    let (offer1, tx1) = FileSender::prepare_offer(&src_file).await.unwrap();
    let (filename, total_size, checksum) = match offer1 {
        Message::FileOffer {
            filename,
            total_size,
            blake3_checksum,
            ..
        } => (filename, total_size, blake3_checksum),
        _ => panic!("expected FileOffer"),
    };

    // Phase 1: receive first 2 chunks, then interrupt
    {
        let receiver1 = FileReceiver::new(dst_dir.path.clone());
        receiver1
            .handle_offer(&filename, total_size, &checksum, &tx1)
            .await;

        let mut sent = 0usize;
        let _ = FileSender::stream_file(&src_file, &tx1, 0, |msg, _cur, _tot| {
            let receiver_ref = &receiver1;
            sent += 1;
            let should_stop = sent > 2;
            async move {
                if should_stop {
                    return Err(connect_core::error::ConnectError::Transfer(
                        "simulated disconnect".into(),
                    ));
                }
                if let Message::FileChunk {
                    transfer_id,
                    offset,
                    chunk_b64,
                    is_last,
                } = msg
                {
                    let bytes = data_encoding::BASE64.decode(chunk_b64.as_bytes()).unwrap();
                    receiver_ref
                        .handle_chunk(&transfer_id, offset, &bytes, is_last)
                        .await?;
                }
                Ok(())
            }
        })
        .await;
    }

    assert!(TransferState::part_file_path(&dst_dir.path, &filename).exists());
    assert!(TransferState::state_file_path(&dst_dir.path, &filename).exists());

    // Phase 2: new FileReceiver resumes from .part/.state
    let receiver2 = FileReceiver::new(dst_dir.path.clone());
    let tx2 = "resumed-transfer-id";
    let start_offset = match receiver2
        .handle_offer(&filename, total_size, &checksum, tx2)
        .await
    {
        Message::FileAccept { start_offset, .. } => start_offset,
        other => panic!("expected FileAccept, got {:?}", other),
    };
    assert_eq!(start_offset, (2 * CHUNK_SIZE) as u64);

    let final_dest = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    FileSender::stream_file(&src_file, tx2, start_offset, |msg, _cur, _tot| {
        let receiver_ref = &receiver2;
        let final_dest_ref = final_dest.clone();
        async move {
            if let Message::FileChunk {
                transfer_id,
                offset,
                chunk_b64,
                is_last,
            } = msg
            {
                let bytes = data_encoding::BASE64.decode(chunk_b64.as_bytes()).unwrap();
                if let Some(dest) = receiver_ref
                    .handle_chunk(&transfer_id, offset, &bytes, is_last)
                    .await?
                {
                    *final_dest_ref.lock().await = Some(dest);
                }
            }
            Ok(())
        }
    })
    .await
    .unwrap();

    let dest = final_dest
        .lock()
        .await
        .clone()
        .expect("expected resumed file to complete");
    assert_eq!(fs::read(&dest).unwrap(), data);
    assert!(!TransferState::part_file_path(&dst_dir.path, &filename).exists());
    assert!(!TransferState::state_file_path(&dst_dir.path, &filename).exists());
}

#[tokio::test]
async fn test_seek_prevents_out_of_order_corruption() {
    let dst_dir = TempDir::new("seek_dst");
    let receiver = FileReceiver::new(dst_dir.path.clone());

    let data = b"AAAABBBBCCCC";
    let checksum = blake3::hash(data).to_hex().to_string();
    let tx = "seek-tx";
    receiver
        .handle_offer("ordered.txt", data.len() as u64, &checksum, tx)
        .await;

    // Write chunk at offset 8 first, then offset 0, then overwrite offset 4
    assert!(receiver
        .handle_chunk(tx, 8, b"CCCC", false)
        .await
        .unwrap()
        .is_none());
    assert!(receiver
        .handle_chunk(tx, 0, b"AAAA", false)
        .await
        .unwrap()
        .is_none());
    let dest = receiver
        .handle_chunk(tx, 4, b"BBBB", true)
        .await
        .unwrap()
        .expect("expected completion");

    assert_eq!(fs::read(dest).unwrap(), data);
}

#[tokio::test]
async fn test_blake3_checksum_mismatch_rejection() {
    let dst_dir = TempDir::new("checksum_dst");
    let receiver = FileReceiver::new(dst_dir.path.clone());

    let tx = "bad-checksum-tx";
    receiver
        .handle_offer(
            "secret.txt",
            11,
            "0000000000000000000000000000000000000000000000000000000000000000",
            tx,
        )
        .await;

    let res = receiver.handle_chunk(tx, 0, b"hello world", true).await;
    assert!(res.is_err(), "expected checksum mismatch error");
    assert!(!dst_dir.path.join("secret.txt").exists());
}

#[tokio::test]
async fn test_path_traversal_rejection() {
    let dst_dir = TempDir::new("traversal_dst");
    let receiver = FileReceiver::new(dst_dir.path.clone());

    for bad in [
        "../etc/passwd",
        "..\\etc\\passwd",
        "/etc/passwd",
        "sub/file.txt",
        "bad\0name.txt",
        "..",
        ".",
        "",
    ] {
        assert!(
            sanitize_filename(bad).is_err(),
            "expected sanitize_filename to reject {:?}",
            bad
        );
        let resp = receiver.handle_offer(bad, 10, "abc", "tx-bad").await;
        match resp {
            Message::FileReject { .. } => {}
            other => panic!("expected FileReject for {:?}, got {:?}", bad, other),
        }
    }
}
