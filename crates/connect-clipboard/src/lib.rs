pub mod dedupe;
pub mod sanitize;

use arboard::Clipboard;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use connect_core::protocol::Message;
pub use dedupe::AntiLoopTracker;
pub use sanitize::Sanitizer;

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
                        let is_sensitive = Sanitizer::is_password_or_token(&text)
                            || Sanitizer::check_macos_sensitive();
                        let seq = self.tracker.next_sequence();

                        let payload_b64 = data_encoding::BASE64.encode(text.as_bytes());
                        let content_type =
                            if text.starts_with("http://") || text.starts_with("https://") {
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

    pub async fn apply_remote_sync(
        &self,
        msg: &Message,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if let Message::ClipboardSync {
            origin_id,
            sequence: _,
            blake3_hash,
            content_type: _,
            payload_b64,
            is_sensitive,
        } = msg
        {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn anti_loop_tracker_dedupes_hashes_and_tracks_inhibition() {
        let tracker = AntiLoopTracker::new("node-a".to_string());
        assert_eq!(tracker.origin_id(), "node-a");
        assert!(!tracker.is_inhibited());

        assert!(tracker.check_and_update_hash("hash1").await);
        assert!(!tracker.check_and_update_hash("hash1").await);
        assert!(tracker.check_and_update_hash("hash2").await);

        tracker.set_inhibited(true);
        assert!(tracker.is_inhibited());
        tracker.set_inhibited(false);
        assert!(!tracker.is_inhibited());

        assert_eq!(tracker.next_sequence(), 1);
        assert_eq!(tracker.next_sequence(), 2);
    }

    #[tokio::test]
    async fn apply_remote_sync_ignores_own_origin_and_sensitive_payloads() {
        let (tx, _rx) = mpsc::channel(4);
        let service = ClipboardService::new("node-self".to_string(), tx);

        // Reflection from self should be ignored without touching OS clipboard
        let own_msg = Message::ClipboardSync {
            origin_id: "node-self".to_string(),
            sequence: 1,
            blake3_hash: "abc".to_string(),
            content_type: "text".to_string(),
            payload_b64: data_encoding::BASE64.encode(b"hello"),
            is_sensitive: false,
        };
        assert!(service.apply_remote_sync(&own_msg).await.is_ok());
        assert!(!service.tracker().is_inhibited());

        // Sensitive payload from another node should be ignored
        let sensitive_msg = Message::ClipboardSync {
            origin_id: "node-other".to_string(),
            sequence: 2,
            blake3_hash: "def".to_string(),
            content_type: "text".to_string(),
            payload_b64: data_encoding::BASE64.encode(b"ghp_secret_token_12345"),
            is_sensitive: true,
        };
        assert!(service.apply_remote_sync(&sensitive_msg).await.is_ok());
        assert!(!service.tracker().is_inhibited());
    }

    #[test]
    fn sanitizer_flags_tokens_and_allows_normal_text() {
        assert!(Sanitizer::is_password_or_token("ghp_1234567890abcdef"));
        assert!(Sanitizer::is_password_or_token("xoxb-1234-5678"));
        assert!(Sanitizer::is_password_or_token(
            "sk-proj-abcdefghijklmnopqrstuvwxyz1234"
        ));
        assert!(!Sanitizer::is_password_or_token("https://example.com/docs"));
    }
}
