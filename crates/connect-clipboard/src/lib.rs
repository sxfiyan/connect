pub mod dedupe;
pub mod sanitize;

use std::sync::Arc;
use std::time::Duration;
use arboard::Clipboard;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

pub use dedupe::AntiLoopTracker;
pub use sanitize::Sanitizer;
use connect_core::protocol::Message;

pub struct ClipboardService {
    tracker: AntiLoopTracker,
    outbound_tx: mpsc::Sender<Message>,
}

impl ClipboardService {
    pub fn new(origin_id: String, outbound_tx: mpsc::Sender<Message>) -> Self {
        Self {
            tracker: AntiLoopTracker::new(origin_id),
            outbound_tx,
        }
    }

    pub fn tracker(&self) -> AntiLoopTracker {
        self.tracker.clone()
    }

    pub fn start_monitor(self: Arc<Self>) {
        tokio::spawn(async move {
            let mut clipboard = match Clipboard::new() {
                Ok(cb) => cb,
                Err(e) => {
                    error!("Failed to initialize OS clipboard: {}", e);
                    return;
                }
            };

            let mut interval = tokio::time::interval(Duration::from_millis(250));

            loop {
                interval.tick().await;

                if self.tracker.is_inhibited() {
                    continue;
                }

                if let Ok(text) = clipboard.get_text() {
                    if text.is_empty() {
                        continue;
                    }

                    let hash = blake3::hash(text.as_bytes()).to_hex().to_string();
                    if self.tracker.check_and_update_hash(&hash).await {
                        let is_sensitive = Sanitizer::is_password_or_token(&text) || Sanitizer::check_macos_sensitive();
                        let seq = self.tracker.next_sequence();

                        let payload_b64 = data_encoding::BASE64.encode(text.as_bytes());
                        let content_type = if text.starts_with("http://") || text.starts_with("https://") {
                            "url".to_string()
                        } else {
                            "text".to_string()
                        };

                        let msg = Message::ClipboardSync {
                            origin_id: self.tracker.origin_id().to_string(),
                            sequence: seq,
                            blake3_hash: hash,
                            content_type,
                            payload_b64,
                            is_sensitive,
                        };

                        debug!("Broadcasting local clipboard change (seq: {})", seq);
                        let _ = self.outbound_tx.send(msg).await;
                    }
                }
            }
        });
    }

    pub async fn apply_remote_sync(&self, msg: &Message) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let Message::ClipboardSync {
            origin_id,
            sequence: _,
            blake3_hash,
            content_type: _,
            payload_b64,
            is_sensitive,
        } = msg {
            if origin_id == self.tracker.origin_id() {
                return Ok(()); // Ignore our own reflection
            }

            if *is_sensitive {
                info!("Skipping sensitive remote clipboard payload for safety");
                return Ok(());
            }

            let bytes = data_encoding::BASE64.decode(payload_b64.as_bytes())?;
            let text = String::from_utf8(bytes)?;

            // Inhibit local echo so our monitor doesn't send this right back
            self.tracker.set_inhibited(true);
            self.tracker.check_and_update_hash(blake3_hash).await;

            let mut clipboard = Clipboard::new()?;
            clipboard.set_text(text)?;

            // Debounce release
            let tracker = self.tracker.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(500)).await;
                tracker.set_inhibited(false);
            });
        }
        Ok(())
    }
}
