use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::get_config_dir;
use crate::error::{ConnectError, Result};

pub fn compute_fingerprint(cert_der: &[u8]) -> String {
    let hash = blake3::hash(cert_der);
    let hex = hash.to_hex();
    hex[..16]
        .chars()
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(":")
        .to_uppercase()
}

pub fn compute_sas(cert_a_der: &[u8], cert_b_der: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    if cert_a_der < cert_b_der {
        hasher.update(cert_a_der);
        hasher.update(cert_b_der);
    } else {
        hasher.update(cert_b_der);
        hasher.update(cert_a_der);
    }
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let num = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % 1_000_000;
    format!("{:06}", num)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerEntry {
    pub id: String,
    pub name: String,
    pub fingerprint: String,
    pub cert_der_b64: String,
    pub added_at: u64,
    #[serde(default)]
    pub last_seen_ip: Option<String>,
    #[serde(default)]
    pub tailscale_ip: Option<String>,
    #[serde(default)]
    pub tailscale_hostname: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownPeers {
    pub peers: HashMap<String, PeerEntry>,
}

impl KnownPeers {
    pub fn file_path() -> PathBuf {
        get_config_dir().join("known_peers.json")
    }

    pub fn load_from(path: &Path) -> Self {
        if path.exists() {
            if let Ok(data) = fs::read_to_string(path) {
                if let Ok(kp) = serde_json::from_str(&data) {
                    return kp;
                }
            }
        }
        Self::default()
    }

    pub fn load() -> Self {
        Self::load_from(&Self::file_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(self)?;
        fs::write(path, data)?;
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::file_path())
    }

    pub fn is_trusted(&self, fingerprint: &str) -> bool {
        self.peers.contains_key(fingerprint)
    }

    pub fn find_peer(&self, query: &str) -> Option<&PeerEntry> {
        let q = query.to_lowercase();
        // Exact fingerprint or ID match
        if let Some(entry) = self.peers.get(query) {
            return Some(entry);
        }
        // Name, hostname, or IP match
        self.peers.values().find(|entry| {
            entry.name.to_lowercase() == q
                || entry.id.to_lowercase() == q
                || entry.tailscale_hostname.as_ref().map(|h| h.to_lowercase()) == Some(q.clone())
                || entry.last_seen_ip.as_deref() == Some(query)
                || entry.tailscale_ip.as_deref() == Some(query)
        })
    }

    pub fn update_peer_address(
        &mut self,
        fingerprint: &str,
        ip: &str,
        is_tailscale: bool,
    ) -> Result<()> {
        if let Some(peer) = self.peers.get_mut(fingerprint) {
            if is_tailscale {
                peer.tailscale_ip = Some(ip.to_string());
            } else {
                peer.last_seen_ip = Some(ip.to_string());
            }
            self.save()?;
        }
        Ok(())
    }

    pub fn add_peer(&mut self, peer: PeerEntry) -> Result<()> {
        self.peers.insert(peer.fingerprint.clone(), peer);
        self.save()
    }

    pub fn remove_peer(&mut self, fingerprint_or_name: &str) -> Result<bool> {
        let mut to_remove = None;
        for (fp, entry) in &self.peers {
            if fp == fingerprint_or_name
                || entry.name == fingerprint_or_name
                || entry.id == fingerprint_or_name
            {
                to_remove = Some(fp.clone());
                break;
            }
        }
        if let Some(fp) = to_remove {
            self.peers.remove(&fp);
            self.save()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

pub struct Identity {
    pub cert_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: String,
}

impl Identity {
    pub fn load_or_generate(device_name: &str) -> Result<Self> {
        Self::load_or_generate_in(&get_config_dir(), device_name)
    }

    pub fn load_or_generate_in(cfg: &Path, device_name: &str) -> Result<Self> {
        let cert_path = cfg.join("identity.crt");
        let key_path = cfg.join("identity.key");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)?;
            let key_pem = fs::read_to_string(&key_path)?;

            // Re-read DER from companion file or parse base64
            let der_path = cfg.join("identity.der");
            let cert_der = if der_path.exists() {
                fs::read(&der_path)?
            } else {
                cert_pem.as_bytes().to_vec()
            };

            let fingerprint = compute_fingerprint(&cert_der);
            return Ok(Self {
                cert_der,
                cert_pem,
                key_pem,
                fingerprint,
            });
        }

        // Generate new key and self-signed certificate
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, format!("connect-{}", device_name));
        params.distinguished_name = dn;
        params.subject_alt_names = vec![
            rcgen::SanType::DnsName("localhost".try_into().unwrap()),
            rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
        ];

        let keypair =
            KeyPair::generate().map_err(|e| ConnectError::Cert(format!("Keygen failed: {}", e)))?;
        let cert = params
            .self_signed(&keypair)
            .map_err(|e| ConnectError::Cert(format!("Certgen failed: {}", e)))?;

        let cert_pem = cert.pem();
        let key_pem = keypair.serialize_pem();
        let cert_der = cert.der().to_vec();
        let fingerprint = compute_fingerprint(&cert_der);

        fs::create_dir_all(cfg)?;
        fs::write(&cert_path, &cert_pem)?;
        fs::write(&key_path, &key_pem)?;
        fs::write(cfg.join("identity.der"), &cert_der)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&key_path)?.permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&key_path, perms)?;
        }

        Ok(Self {
            cert_der,
            cert_pem,
            key_pem,
            fingerprint,
        })
    }

    pub fn pairing_code(&self) -> String {
        compute_sas(&self.cert_der, b"connect-sas-node-code")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_symmetric_sas_computation() {
        let cert_a = b"peer-alpha-der-certificate-bytes";
        let cert_b = b"peer-beta-der-certificate-bytes";
        let cert_c = b"peer-gamma-der-certificate-bytes";

        let sas_ab = compute_sas(cert_a, cert_b);
        let sas_ba = compute_sas(cert_b, cert_a);
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.len(), 6);
        assert!(sas_ab.chars().all(|c| c.is_ascii_digit()));

        let sas_ac = compute_sas(cert_a, cert_c);
        assert_ne!(sas_ab, sas_ac);
    }

    #[test]
    fn test_known_peers_persistence() {
        let dir = std::env::temp_dir().join(format!("connect-test-peers-{}", Uuid::new_v4()));
        let path = dir.join("known_peers.json");

        let fp = compute_fingerprint(b"sample-peer-cert");
        let mut peers = KnownPeers::default();
        peers.peers.insert(
            fp.clone(),
            PeerEntry {
                id: "peer-1".to_string(),
                name: "macbook".to_string(),
                fingerprint: fp.clone(),
                cert_der_b64: "c2FtcGxl".to_string(),
                added_at: 1_700_000_000,
                last_seen_ip: Some("192.168.1.42".to_string()),
                tailscale_ip: Some("100.64.0.10".to_string()),
                tailscale_hostname: Some("macbook.tailnet.ts.net".to_string()),
            },
        );
        peers.save_to(&path).expect("save known peers");
        assert!(path.exists());

        let loaded = KnownPeers::load_from(&path);
        assert!(loaded.is_trusted(&fp));
        assert!(!loaded.is_trusted("00:11:22:33:44:55:66:77"));

        let entry = loaded.find_peer("macbook").expect("find peer by name");
        assert_eq!(entry.id, "peer-1");
        assert_eq!(entry.last_seen_ip.as_deref(), Some("192.168.1.42"));
        assert_eq!(entry.tailscale_ip.as_deref(), Some("100.64.0.10"));

        let _ = fs::remove_dir_all(&dir);
    }
}
