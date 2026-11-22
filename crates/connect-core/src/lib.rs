pub mod config;
pub mod crypto;
pub mod discovery;
pub mod error;
pub mod handoff;
pub mod mesh_sync;
pub mod protocol;
pub mod transport;

pub use config::{ensure_dirs, get_config_dir, get_data_dir, get_download_dir, get_mesh_dir, DeviceIdentity, DEFAULT_PORT};
pub use crypto::{compute_fingerprint, compute_sas, Identity, KnownPeers, PeerEntry};
pub use discovery::{MdnsDiscovery, TailscaleDiscovery, TailscalePeer, PeerRouter, CandidateRoute};
pub use error::{ConnectError, Result};
pub use handoff::{HandoffContext, HandoffEngine};
pub use mesh_sync::{MeshManifest, MeshSyncEngine};
pub use protocol::{Message, MeshManifestEntry};
pub use transport::{FramedStream, HEARTBEAT_INTERVAL_SECS, HEARTBEAT_TIMEOUT_SECS};
