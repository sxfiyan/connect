pub mod mdns;
pub mod tailscale;
pub mod router;

pub use mdns::MdnsDiscovery;
pub use tailscale::{TailscaleDiscovery, TailscalePeer};
pub use router::{PeerRouter, CandidateRoute};
