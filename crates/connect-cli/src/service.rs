use std::fs;
use std::process::Command;

pub struct ServiceManager;

impl ServiceManager {
    #[cfg(target_os = "macos")]
    pub fn install() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let home = dirs::home_dir().ok_or("Cannot find home directory")?;
        let launch_agents_dir = home.join("Library/LaunchAgents");
        fs::create_dir_all(&launch_agents_dir)?;

        let plist_path = launch_agents_dir.join("com.connect.daemon.plist");
        let current_exe = std::env::current_exe()?;
        let exe_str = current_exe.to_str().ok_or("Invalid exe path")?;

        let plist_content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.connect.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>{}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{}/Library/Logs/connect.log</string>
    <key>StandardErrorPath</key>
    <string>{}/Library/Logs/connect.err</string>
</dict>
</plist>
"#,
            exe_str,
            home.display(),
            home.display()
        );

        fs::write(&plist_path, plist_content)?;
        println!("✅ Created launchd service at {:?}", plist_path);

        let _ = Command::new("launchctl")
            .arg("load")
            .arg("-w")
            .arg(&plist_path)
            .status();

        println!("🚀 Connect service started via launchctl!");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn install() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let home = dirs::home_dir().ok_or("Cannot find home directory")?;
        let systemd_user_dir = home.join(".config/systemd/user");
        fs::create_dir_all(&systemd_user_dir)?;

        let service_path = systemd_user_dir.join("connect.service");
        let current_exe = std::env::current_exe()?;
        let exe_str = current_exe.to_str().ok_or("Invalid exe path")?;

        let service_content = format!(
            r#"[Unit]
Description=Connect Cross-Device Mesh Daemon
After=network.target

[Service]
ExecStart={} daemon
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"#,
            exe_str
        );

        fs::write(&service_path, service_content)?;
        println!("✅ Created systemd service at {:?}", service_path);

        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();

        let _ = Command::new("systemctl")
            .args(["--user", "enable", "--now", "connect"])
            .status();

        println!("🚀 Connect service enabled and started via systemctl!");
        Ok(())
    }

    #[cfg(target_os = "macos")]
    pub fn status() {
        let _ = Command::new("launchctl")
            .arg("list")
            .arg("com.connect.daemon")
            .status();
    }

    #[cfg(target_os = "linux")]
    pub fn status() {
        let _ = Command::new("systemctl")
            .args(["--user", "status", "connect"])
            .status();
    }
}
