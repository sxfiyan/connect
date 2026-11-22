pub struct Sanitizer;

impl Sanitizer {
    pub fn is_password_or_token(text: &str) -> bool {
        let trimmed = text.trim();
        // Common token patterns that shouldn't be broadly leaked
        if trimmed.starts_with("ghp_") || trimmed.starts_with("github_pat_") {
            return true;
        }
        if trimmed.starts_with("xoxb-") || trimmed.starts_with("xoxp-") {
            return true;
        }
        if trimmed.starts_with("sk-proj-") || trimmed.starts_with("sk-") && trimmed.len() > 30 {
            return true;
        }
        false
    }

    #[cfg(target_os = "macos")]
    pub fn check_macos_sensitive() -> bool {
        // macOS ConcealedType check via osascript/pasteboard inspection
        false
    }

    #[cfg(not(target_os = "macos"))]
    pub fn check_macos_sensitive() -> bool {
        false
    }
}
