//! The current OS's implementation of the daemon's platform seams.

#[cfg(target_os = "linux")]
pub use crate::linux::LinuxAdapter as Adapter;

#[cfg(windows)]
pub use crate::windows::WindowsAdapter as Adapter;
