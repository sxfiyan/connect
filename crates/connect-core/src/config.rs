use std::path::PathBuf;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_PORT: u16 = 53717;
pub const APP_NAME: &str = "connect";
pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub id: String,
    pub name: String,
    pub port: u16,
}

impl Default for DeviceIdentity {
    fn default() -> Self {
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
