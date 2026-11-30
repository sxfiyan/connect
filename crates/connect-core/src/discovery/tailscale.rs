use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscalePeer {
    pub hostname: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
}

pub struct TailscaleDiscovery;

impl TailscaleDiscovery {
    pub fn is_available() -> bool {
        Command::new("tailscale")
            .arg("version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    pub fn get_tailnet_peers() -> Vec<TailscalePeer> {
        let output = match Command::new("tailscale")
            .args(["status", "--json"])
            .output()
        {
            Ok(o) if o.status.success() => o.stdout,
            _ => return Vec::new(),
        };

        let v: serde_json::Value = match serde_json::from_slice(&output) {
            Ok(v) => v,
            Err(_) => return Vec::new(),
        };

        let mut peers = Vec::new();
        if let Some(peer_map) = v.get("Peer").and_then(|p| p.as_object()) {
            for (_key, peer_val) in peer_map {
                let hostname = peer_val
                    .get("HostName")
                    .and_then(|h| h.as_str())
                    .unwrap_or("unknown")
                    .to_string();

                let os = peer_val
                    .get("OS")
                    .and_then(|o| o.as_str())
                    .unwrap_or("unknown")
                    .to_string();

                let online = peer_val
                    .get("Online")
                    .and_then(|o| o.as_bool())
                    .unwrap_or(false);

                let ip = peer_val
                    .get("TailscaleIPs")
                    .and_then(|ips| ips.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|ip| ip.as_str())
                    .unwrap_or("")
                    .to_string();

                if !ip.is_empty() {
                    peers.push(TailscalePeer {
                        hostname,
                        ip,
                        os,
                        online,
                    });
                }
            }
        }
        peers
    }

    pub fn get_my_tailscale_ip() -> Option<String> {
        let output = Command::new("tailscale")
            .arg("ip")
            .arg("-4")
            .output()
            .ok()?;

        if output.status.success() {
            let ip = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !ip.is_empty() {
                return Some(ip);
            }
        }
        None
    }
}
