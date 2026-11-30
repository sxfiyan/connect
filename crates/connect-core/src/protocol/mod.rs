use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "payload")]
pub enum Message {
    Ping {
        timestamp: u64,
    },
    Pong {
        timestamp: u64,
    },

    PairRequest {
        device_id: String,
        device_name: String,
        cert_der_b64: String,
        sas_code: String,
    },
    PairResponse {
        approved: bool,
        device_id: String,
        device_name: String,
        cert_der_b64: String,
    },

    ClipboardSync {
        origin_id: String,
        sequence: u64,
        blake3_hash: String,
        content_type: String, // "text", "image", "url"
        payload_b64: String,
        is_sensitive: bool, // true if flagged by password manager
    },

    FileOffer {
        transfer_id: String,
        filename: String,
        total_size: u64,
        blake3_checksum: String,
    },
    FileAccept {
        transfer_id: String,
        start_offset: u64,
    },
    FileReject {
        transfer_id: String,
        reason: String,
    },
    FileChunk {
        transfer_id: String,
        offset: u64,
        chunk_b64: String,
        is_last: bool,
    },
    FileComplete {
        transfer_id: String,
        blake3_checksum: String,
    },

    // 🚀 Context Handoff ("ReZume" wire protocol)
    ContextHandoff {
        origin_id: String,
        origin_name: String,
        app_name: String,
        title: String,
        url: Option<String>,
        media_pos_secs: Option<u64>,
        task_command: Option<String>,
        task_cwd: Option<String>,
        timestamp: u64,
    },
    ContextHandoffAck {
        success: bool,
        status: String,
    },

    // 📁 ~/Mesh P2P Hot-Folder Sync protocol
    MeshSyncManifest {
        origin_id: String,
        files: Vec<MeshManifestEntry>,
    },
    MeshSyncFileRequest {
        relative_path: String,
        blake3_hash: String,
    },
    MeshFileDeliver {
        relative_path: String,
        blake3_hash: String,
        content_b64: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MeshManifestEntry {
    pub relative_path: String,
    pub size: u64,
    pub blake3_hash: String,
    pub modified_ms: u64,
    pub is_deleted: bool,
}

impl Message {
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}
