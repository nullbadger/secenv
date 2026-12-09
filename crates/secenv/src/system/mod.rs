//! Current-user authentication. The platform module owns the prompt.

use anyhow::Result;

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

pub(crate) fn authenticate(reason: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        macos::authenticate(reason)
    }
    #[cfg(all(target_os = "linux", not(target_env = "musl")))]
    {
        linux::authenticate(reason)
    }
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        let _ = reason;
        anyhow::bail!("System authentication is not available in musl builds; use a glibc build");
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = reason;
        anyhow::bail!("System authentication is only available on macOS and Linux");
    }
}
