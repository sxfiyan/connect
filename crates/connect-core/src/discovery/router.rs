use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, info};

use crate::config::DEFAULT_PORT;
use crate::crypto::KnownPeers;
use crate::discovery::TailscaleDiscovery;
use crate::error::{ConnectError, Result};

#[derive(Debug, Clone)]
pub struct CandidateRoute {
    pub addr: String,
    pub route_type: &'static str,
}

pub struct PeerRouter;

impl PeerRouter {
    /// Resolves candidate connection endpoints for a given peer query or address
    pub fn resolve_candidates(target: &str, known: &KnownPeers) -> Vec<CandidateRoute> {
        let mut candidates = Vec::new();

        // 1. Direct socket input (e.g. "127.0.0.1:53717")
        if target.parse::<SocketAddr>().is_ok() {
            candidates.push(CandidateRoute {
                addr: target.to_string(),
                route_type: "Direct Socket",
            });
            return candidates;
        }

        // 2. Check KnownPeers entry BEFORE IpAddr (8-octet fingerprints like
        //    "AA:BB:CC:DD:EE:FF:00:11" parse as IPv6 addresses in Rust!)
        let mut known_names: Vec<String> = Vec::new();
        if let Some(peer) = known.find_peer(target) {
            known_names.push(peer.name.to_lowercase());
            if let Some(ts_host) = &peer.tailscale_hostname {
                known_names.push(ts_host.to_lowercase());
            }

            // LAN last seen
            if let Some(lan_ip) = &peer.last_seen_ip {
                let addr = if lan_ip.contains(':') {
                    lan_ip.clone()
                } else {
                    format!("{}:{}", lan_ip, DEFAULT_PORT)
                };
                candidates.push(CandidateRoute {
                    addr,
                    route_type: "LAN",
                });
            }

            // Tailscale recorded IP
            if let Some(ts_ip) = &peer.tailscale_ip {
                let addr = if ts_ip.contains(':') {
                    ts_ip.clone()
                } else {
                    format!("{}:{}", ts_ip, DEFAULT_PORT)
                };
                candidates.push(CandidateRoute {
                    addr,
                    route_type: "Tailscale (Cached)",
                });
            }

            // mDNS hostname fallback
            candidates.push(CandidateRoute {
                addr: format!("{}.local:{}", peer.name, DEFAULT_PORT),
                route_type: "mDNS",
            });
        } else if target.parse::<std::net::IpAddr>().is_ok() {
            candidates.push(CandidateRoute {
                addr: format!("{}:{}", target, DEFAULT_PORT),
                route_type: "Direct IP",
            });
            return candidates;
        }

        // 3. Dynamic Tailscale Tailnet scan
        let tailnet = TailscaleDiscovery::get_tailnet_peers();
        let q = target.to_lowercase();
        for tp in tailnet {
            let tp_host_lower = tp.hostname.to_lowercase();
            let matches_target =
                tp_host_lower == q || tp.ip == target || known_names.contains(&tp_host_lower);
            if tp.online && matches_target {
                let addr = format!("{}:{}", tp.ip, DEFAULT_PORT);
                if !candidates.iter().any(|c| c.addr == addr) {
                    candidates.push(CandidateRoute {
                        addr,
                        route_type: "Tailscale Tailnet",
                    });
                }
            }
        }

        // Fallback: treat string as host with DEFAULT_PORT
        if candidates.is_empty() {
            let addr = if target.contains(':') {
                target.to_string()
            } else {
                format!("{}:{}", target, DEFAULT_PORT)
            };
            candidates.push(CandidateRoute {
                addr,
                route_type: "Direct Hostname",
            });
        }

        candidates
    }

    /// Automatically probes candidate routes in priority order (LAN -> Tailscale)
    /// and establishes a TCP stream over the fastest available route.
    pub async fn connect_to_peer(
        target: &str,
        known: &KnownPeers,
        probe_timeout: Duration,
    ) -> Result<(TcpStream, CandidateRoute)> {
        let candidates = Self::resolve_candidates(target, known);
        debug!("Resolving routes for '{}': {:?}", target, candidates);

        let mut last_err = None;

        for candidate in candidates {
            debug!(
                "Probing candidate route {} ({})",
                candidate.addr, candidate.route_type
            );
            match timeout(probe_timeout, TcpStream::connect(&candidate.addr)).await {
                Ok(Ok(stream)) => {
                    info!(
                        "🔗 Connected to '{}' via {} at {}",
                        target, candidate.route_type, candidate.addr
                    );
                    return Ok((stream, candidate));
                }
                Ok(Err(e)) => {
                    debug!("Route {} failed: {}", candidate.addr, e);
                    last_err = Some(ConnectError::Network(format!(
                        "Failed to connect to {}: {}",
                        candidate.addr, e
                    )));
                }
                Err(_) => {
                    debug!(
                        "Route {} timed out after {:?}",
                        candidate.addr, probe_timeout
                    );
                    last_err = Some(ConnectError::Network(format!(
                        "Connection to {} timed out",
                        candidate.addr
                    )));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ConnectError::Network(format!("No reachable routes found for peer '{}'", target))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PeerEntry;
    use tokio::net::TcpListener;

    fn sample_known_peers() -> KnownPeers {
        let mut kp = KnownPeers::default();
        kp.peers.insert(
            "AA:BB:CC:DD".to_string(),
            PeerEntry {
                id: "peer-1".to_string(),
                name: "macbook".to_string(),
                fingerprint: "AA:BB:CC:DD".to_string(),
                cert_der_b64: "ZHVtbXk=".to_string(),
                added_at: 100,
                last_seen_ip: Some("192.168.1.42".to_string()),
                tailscale_ip: Some("100.64.0.10".to_string()),
                tailscale_hostname: Some("macbook-ts".to_string()),
            },
        );
        kp
    }

    #[test]
    fn resolve_direct_socket_and_ip() {
        let kp = KnownPeers::default();
        let sock = PeerRouter::resolve_candidates("127.0.0.1:9999", &kp);
        assert_eq!(sock.len(), 1);
        assert_eq!(sock[0].addr, "127.0.0.1:9999");
        assert_eq!(sock[0].route_type, "Direct Socket");

        let ip = PeerRouter::resolve_candidates("10.0.0.5", &kp);
        assert_eq!(ip.len(), 1);
        assert_eq!(ip[0].addr, format!("10.0.0.5:{}", DEFAULT_PORT));
        assert_eq!(ip[0].route_type, "Direct IP");
    }

    #[test]
    fn resolve_prefers_lan_over_tailscale_and_mdns() {
        let kp = sample_known_peers();
        let routes = PeerRouter::resolve_candidates("macbook", &kp);
        assert!(routes.len() >= 3);
        assert_eq!(routes[0].route_type, "LAN");
        assert_eq!(routes[0].addr, format!("192.168.1.42:{}", DEFAULT_PORT));
        assert_eq!(routes[1].route_type, "Tailscale (Cached)");
        assert_eq!(routes[1].addr, format!("100.64.0.10:{}", DEFAULT_PORT));
        assert_eq!(routes[2].route_type, "mDNS");
        assert_eq!(routes[2].addr, format!("macbook.local:{}", DEFAULT_PORT));
    }

    #[tokio::test]
    async fn connect_to_peer_falls_back_to_reachable_tailscale_route() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound_addr = listener.local_addr().unwrap();

        let mut kp = KnownPeers::default();
        kp.peers.insert(
            "FP:11:22".to_string(),
            PeerEntry {
                id: "peer-fallback".to_string(),
                name: "fallback-node".to_string(),
                fingerprint: "FP:11:22".to_string(),
                cert_der_b64: "ZHVtbXk=".to_string(),
                added_at: 100,
                // Unreachable closed port on loopback
                last_seen_ip: Some("127.0.0.1:1".to_string()),
                // Reachable listener
                tailscale_ip: Some(bound_addr.to_string()),
                tailscale_hostname: None,
            },
        );

        let (_stream, route) =
            PeerRouter::connect_to_peer("FP:11:22", &kp, Duration::from_millis(500))
                .await
                .unwrap();
        assert_eq!(route.route_type, "Tailscale (Cached)");
        assert_eq!(route.addr, bound_addr.to_string());
    }
}
