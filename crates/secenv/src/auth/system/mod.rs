//! Authentication of the current user by the operating system. The platform
//! module owns the prompt.

use anyhow::Result;

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

/// What the operating system tells the person the authentication is for. macOS
/// shows it as "<app> is trying to <reason>". It is not empty and holds no
/// control character, so it cannot rewrite the system dialog.
pub(super) struct Reason(String);

impl Reason {
    /// `action` on the profile `profile`. A name that is empty, long, or holds a
    /// control character is left out.
    pub(super) fn new(action: &'static str, profile: &str) -> Self {
        let presentable =
            !profile.is_empty() && profile.len() <= 64 && profile.chars().all(|character| !character.is_control());
        Self(if presentable {
            format!("{action} profile {profile}")
        } else {
            format!("{action} a secenv profile")
        })
    }

    #[cfg_attr(not(any(target_os = "macos", all(target_os = "linux", not(target_env = "musl")))), allow(dead_code))]
    fn as_str(&self) -> &str {
        &self.0
    }

    /// Ask the operating system to authenticate the current user for this.
    pub(super) fn authenticate(&self) -> Result<()> {
        #[cfg(target_os = "macos")]
        {
            macos::Prompt::new()?.authenticate(self)
        }
        #[cfg(all(target_os = "linux", not(target_env = "musl")))]
        {
            linux::Pam::authenticate_user(self)
        }
        #[cfg(all(target_os = "linux", target_env = "musl"))]
        {
            anyhow::bail!("System authentication is not available in musl builds; use a glibc build");
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            anyhow::bail!("System authentication is only available on macOS and Linux");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reason_never_holds_a_control_character_and_is_never_empty() {
        assert_eq!(
            Reason::new("unlock", "production").as_str(),
            "unlock profile production"
        );
        assert_eq!(Reason::new("seal", "prod\nuction").as_str(), "seal a secenv profile");
        assert_eq!(
            Reason::new("unlock", &"x".repeat(65)).as_str(),
            "unlock a secenv profile"
        );
        assert_eq!(Reason::new("seal", "").as_str(), "seal a secenv profile");
    }
}
