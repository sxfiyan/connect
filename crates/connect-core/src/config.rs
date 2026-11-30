use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::Result;

pub const DEFAULT_PORT: u16 = 53717;
pub const APP_NAME: &str = "connect";
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub id: String,
    pub name: String,
    pub port: u16,
}

impl DeviceIdentity {
    pub fn file_path() -> PathBuf {
        get_config_dir().join("device.json")
    }

    pub fn new_ephemeral() -> Self {
        let hostname = match std::env::var("HOSTNAME") {
            Ok(h) => h,
            Err(_) => match std::env::var("HOST") {
                Ok(h) => h,
                Err(_) => "connect-node".to_string(),
            },
        };
        Self {
            id: Uuid::new_v4().to_string(),
            name: hostname,
            port: DEFAULT_PORT,
        }
    }

    /// Loads `device.json` from `dir`, or generates and persists a new `DeviceIdentity`.
    pub fn load_or_create_in(dir: &Path) -> Result<Self> {
        let path = dir.join("device.json");
        if path.exists() {
            let data = std::fs::read_to_string(&path)?;
            if let Ok(identity) = serde_json::from_str::<Self>(&data) {
                return Ok(identity);
            }
        }

        let identity = Self::new_ephemeral();
        identity.save_to(&path)?;
        Ok(identity)
    }

    /// Loads `device.json` from `get_config_dir()`, or generates and persists a new one.
    pub fn load_or_create() -> Self {
        match Self::load_or_create_in(&get_config_dir()) {
            Ok(identity) => identity,
            Err(err) => {
                tracing::warn!("Failed to persist DeviceIdentity: {}", err);
                Self::new_ephemeral()
            }
        }
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_string_pretty(self)?;
        std::fs::write(path, data)?;
        Ok(())
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::file_path())
    }
}

impl Default for DeviceIdentity {
    fn default() -> Self {
        Self::load_or_create()
    }
}

pub fn get_config_dir() -> PathBuf {
    if let Some(base) = dirs::config_dir() {
        base.join(APP_NAME)
    } else {
        PathBuf::from(".connect")
    }
}

pub fn get_data_dir() -> PathBuf {
    if let Some(base) = dirs::data_dir() {
        base.join(APP_NAME)
    } else {
        PathBuf::from(".connect")
    }
}

pub fn get_download_dir() -> PathBuf {
    if let Some(download) = dirs::download_dir() {
        download.join("Connect")
    } else {
        PathBuf::from("Downloads").join("Connect")
    }
}

pub fn get_mesh_dir() -> PathBuf {
    if let Some(home) = dirs::home_dir() {
        home.join("Mesh")
    } else {
        PathBuf::from("Mesh")
    }
}

pub fn ensure_dirs() -> std::io::Result<()> {
    let cfg = get_config_dir();
    let data = get_data_dir();
    let dl = get_download_dir();
    let mesh = get_mesh_dir();
    std::fs::create_dir_all(cfg)?;
    std::fs::create_dir_all(data)?;
    std::fs::create_dir_all(dl)?;
    std::fs::create_dir_all(mesh)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persistent_device_identity_reload() {
        let dir = std::env::temp_dir().join(format!("connect-test-device-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let first = DeviceIdentity::load_or_create_in(&dir).expect("create device identity");
        assert!(dir.join("device.json").exists());

        let second = DeviceIdentity::load_or_create_in(&dir).expect("reload device identity");
        assert_eq!(first, second);
        assert_eq!(first.id, second.id);
        assert_eq!(first.port, DEFAULT_PORT);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
