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

        // 1. Direct IP/socket input
        if target.parse::<SocketAddr>().is_ok() {
            candidates.push(CandidateRoute {
                addr: target.to_string(),
                route_type: "Direct Socket",
            });
            return candidates;
        }

        if target.parse::<std::net::IpAddr>().is_ok() {
            candidates.push(CandidateRoute {
                addr: format!("{}:{}", target, DEFAULT_PORT),
                route_type: "Direct IP",
            });
            return candidates;
        }

        // 2. Check KnownPeers entry
        if let Some(peer) = known.find_peer(target) {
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
        }

        // 3. Dynamic Tailscale Tailnet scan
        let tailnet = TailscaleDiscovery::get_tailnet_peers();
        let q = target.to_lowercase();
        for tp in tailnet {
            if tp.online && (tp.hostname.to_lowercase() == q || tp.ip == target) {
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
            debug!("Probing candidate route {} ({})", candidate.addr, candidate.route_type);
            match timeout(probe_timeout, TcpStream::connect(&candidate.addr)).await {
                Ok(Ok(stream)) => {
                    info!("🔗 Connected to '{}' via {} at {}", target, candidate.route_type, candidate.addr);
                    return Ok((stream, candidate));
                }
                Ok(Err(e)) => {
                    debug!("Route {} failed: {}", candidate.addr, e);
                    last_err = Some(ConnectError::Network(format!("Failed to connect to {}: {}", candidate.addr, e)));
                }
                Err(_) => {
                    debug!("Route {} timed out after {:?}", candidate.addr, probe_timeout);
                    last_err = Some(ConnectError::Network(format!("Connection to {} timed out", candidate.addr)));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            ConnectError::Network(format!("No reachable routes found for peer '{}'", target))
        }))
    }
}
