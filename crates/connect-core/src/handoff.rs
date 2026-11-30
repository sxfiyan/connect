use serde::{Deserialize, Serialize};
use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

use crate::config::get_config_dir;
use crate::error::{ConnectError, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandoffContext {
    pub app_name: String,
    pub title: String,
    pub url: Option<String>,
    pub media_pos_secs: Option<u64>,
    pub task_command: Option<String>,
    pub task_cwd: Option<String>,
    pub timestamp: u64,
}

pub struct HandoffEngine;

impl HandoffEngine {
    /// Detects current frontmost application, active browser URL or terminal context
    pub fn capture_active_context() -> Result<HandoffContext> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        #[cfg(target_os = "macos")]
        {
            let script = r#"
                tell application "System Events"
                    set frontApp to name of first application process whose frontmost is true
                end tell

                if frontApp is "Safari" then
                    tell application "Safari"
                        if (count of windows) > 0 then
                            set tName to name of current tab of front window
                            set tUrl to URL of current tab of front window
                            return frontApp & "|||" & tName & "|||" & tUrl
                        end if
                    end tell
                else if frontApp is in {"Google Chrome", "Brave Browser", "Arc", "Microsoft Edge", "Chromium"} then
                    tell application frontApp
                        if (count of windows) > 0 then
                            set tName to title of active tab of front window
                            set tUrl to URL of active tab of front window
                            return frontApp & "|||" & tName & "|||" & tUrl
                        end if
                    end tell
                else if frontApp is in {"Terminal", "iTerm2"} then
                    return frontApp & "|||" & "Active Terminal Session" & "|||"
                end if

                return frontApp & "|||" & frontApp & " Window" & "|||"
            "#;

            let output = Command::new("osascript")
                .arg("-e")
                .arg(script)
                .output()
                .map_err(|e| ConnectError::Other(format!("Failed to run osascript: {}", e)))?;

            if output.status.success() {
                let res = String::from_utf8_lossy(&output.stdout).trim().to_string();
                let parts: Vec<&str> = res.split("|||").collect();
                let app_name = parts.first().unwrap_or(&"Unknown").to_string();
                let title = parts.get(1).unwrap_or(&"Active Context").to_string();
                let url = parts.get(2).and_then(|u| {
                    let s = u.trim();
                    if s.starts_with("http://") || s.starts_with("https://") {
                        Some(s.to_string())
                    } else {
                        None
                    }
                });

                return Ok(HandoffContext {
                    app_name,
                    title,
                    url,
                    media_pos_secs: None,
                    task_command: None,
                    task_cwd: std::env::current_dir()
                        .ok()
                        .map(|p| p.to_string_lossy().to_string()),
                    timestamp: now,
                });
            }
        }

        #[cfg(target_os = "linux")]
        {
            // On Linux, try xdotool or fallback to active session
            let xdotool_res = Command::new("xdotool")
                .args(["getactivewindow", "getwindowname"])
                .output();

            let title = match xdotool_res {
                Ok(out) if out.status.success() => {
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                }
                _ => "Linux Desktop Session".to_string(),
            };

            return Ok(HandoffContext {
                app_name: "Linux Desktop".to_string(),
                title,
                url: None,
                media_pos_secs: None,
                task_command: None,
                task_cwd: std::env::current_dir()
                    .ok()
                    .map(|p| p.to_string_lossy().to_string()),
                timestamp: now,
            });
        }

        // Generic fallback
        Ok(HandoffContext {
            app_name: "Generic Node".to_string(),
            title: "Connect Workspace".to_string(),
            url: None,
            media_pos_secs: None,
            task_command: None,
            task_cwd: std::env::current_dir()
                .ok()
                .map(|p| p.to_string_lossy().to_string()),
            timestamp: now,
        })
    }

    /// Applies a received handoff context (e.g. opens browser URL or logs task)
    pub fn apply_context(ctx: &HandoffContext) -> Result<()> {
        Self::apply_context_to_dir(ctx, &get_config_dir())
    }

    /// Applies a received handoff context, storing `latest_handoff.json` in `config_dir`.
    pub fn apply_context_to_dir(ctx: &HandoffContext, config_dir: &std::path::Path) -> Result<()> {
        info!(
            "Applying handoff context: '{}' ({})",
            ctx.title, ctx.app_name
        );

        // Store latest handoff state file
        let _ = fs::create_dir_all(config_dir);
        let path = config_dir.join("latest_handoff.json");
        if let Ok(data) = serde_json::to_string_pretty(ctx) {
            let _ = fs::write(path, data);
        }

        // Open URL if present (unless running headless/test mode)
        if std::env::var_os("CONNECT_HEADLESS").is_none() {
            if let Some(url) = &ctx.url {
                info!("🚀 Resuming remote browser tab: {}", url);
                #[cfg(target_os = "macos")]
                {
                    let _ = Command::new("open").arg(url).spawn();
                }
                #[cfg(target_os = "linux")]
                {
                    let _ = Command::new("xdg-open").arg(url).spawn();
                }
            }
        }

        Ok(())
    }

    /// Read latest stored handoff context
    pub fn get_latest() -> Option<HandoffContext> {
        Self::get_latest_in_dir(&get_config_dir())
    }

    /// Read latest stored handoff context from a specific config directory
    pub fn get_latest_in_dir(config_dir: &std::path::Path) -> Option<HandoffContext> {
        let path = config_dir.join("latest_handoff.json");
        if path.exists() {
            if let Ok(data) = fs::read_to_string(path) {
                return serde_json::from_str(&data).ok();
            }
        }
        None
    }
}
