use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::info;

pub const SERVICE_TYPE: &str = "_connect._tcp.local.";

pub struct MdnsDiscovery {
    daemon: ServiceDaemon,
}

impl MdnsDiscovery {
    pub fn new() -> Result<Self, mdns_sd::Error> {
        let daemon = ServiceDaemon::new()?;
        Ok(Self { daemon })
    }

    pub fn register(
        &self,
        instance_name: &str,
        port: u16,
        fingerprint: &str,
    ) -> Result<(), mdns_sd::Error> {
        let mut properties = HashMap::new();
        properties.insert("fp".to_string(), fingerprint.to_string());
        properties.insert("ver".to_string(), "1".to_string());

        let host_name = format!("{}.local.", instance_name);
        let service_info = ServiceInfo::new(
            SERVICE_TYPE,
            instance_name,
            &host_name,
            "",
            port,
            properties,
        )?;

        self.daemon.register(service_info)?;
        info!(
            "mDNS registered service: {} on port {}",
            instance_name, port
        );
        Ok(())
    }

    pub fn browse<F>(&self, on_service_found: F) -> Result<(), mdns_sd::Error>
    where
        F: Fn(String, std::net::SocketAddr, String) + Send + Sync + 'static,
    {
        let receiver = self.daemon.browse(SERVICE_TYPE)?;
        let callback = Arc::new(on_service_found);

        tokio::spawn(async move {
            while let Ok(event) = receiver.recv_async().await {
                if let ServiceEvent::ServiceResolved(info) = event {
                    let name = info.get_fullname().to_string();
                    let fp = info.get_property_val_str("fp").unwrap_or("").to_string();
                    if let Some(addr) = info.get_addresses().iter().next() {
                        let socket_addr = std::net::SocketAddr::new(*addr, info.get_port());
                        callback(name, socket_addr, fp);
                    }
                }
            }
        });

        Ok(())
    }
}
