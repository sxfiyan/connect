use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct AntiLoopTracker {
    origin_id: String,
    sequence: Arc<AtomicU64>,
    inhibit_local_echo: Arc<AtomicBool>,
    last_hash: Arc<Mutex<Option<String>>>,
}

impl AntiLoopTracker {
    pub fn new(origin_id: String) -> Self {
        Self {
            origin_id,
            sequence: Arc::new(AtomicU64::new(1)),
            inhibit_local_echo: Arc::new(AtomicBool::new(false)),
            last_hash: Arc::new(Mutex::new(None)),
        }
    }

    pub fn origin_id(&self) -> &str {
        &self.origin_id
    }

    pub fn next_sequence(&self) -> u64 {
        self.sequence.fetch_add(1, Ordering::SeqCst)
    }

    pub fn is_inhibited(&self) -> bool {
        self.inhibit_local_echo.load(Ordering::SeqCst)
    }

    pub fn set_inhibited(&self, val: bool) {
        self.inhibit_local_echo.store(val, Ordering::SeqCst);
    }

    pub async fn check_and_update_hash(&self, new_hash: &str) -> bool {
        let mut guard = self.last_hash.lock().await;
        if let Some(ref current) = *guard {
            if current == new_hash {
                return false; // unchanged
            }
        }
        *guard = Some(new_hash.to_string());
        true
    }
}
