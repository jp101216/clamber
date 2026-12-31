//! Check registry. Platform-specific modules are compiled only on their target
//! OS; the registry returns the right set for whatever clamber is built for.

use crate::engine::Check;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod macos;

/// All checks for the current target platform, in a stable order.
pub fn all_checks() -> Vec<Box<dyn Check>> {
    #[cfg(target_os = "linux")]
    {
        linux::checks()
    }
    #[cfg(target_os = "windows")]
    {
        windows::checks()
    }
    #[cfg(target_os = "macos")]
    {
        macos::checks()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}
