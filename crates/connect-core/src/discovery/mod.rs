pub mod mdns;
pub mod router;
pub mod tailscale;

pub use mdns::MdnsDiscovery;
pub use router::{CandidateRoute, PeerRouter};
pub use tailscale::{TailscaleDiscovery, TailscalePeer};
