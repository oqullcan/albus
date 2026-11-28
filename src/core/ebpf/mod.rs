//! eBPF on Linux, WinDivert manager on Windows: one lifecycle API for the engine.

#[cfg(unix)]
pub mod features;
#[cfg(unix)]
pub mod loader;
#[cfg(unix)]
pub mod manager;

#[cfg(windows)]
pub use crate::platform::windows::privilege as features;
#[cfg(windows)]
pub use crate::platform::windows::privilege::{has_service_privileges, is_root, service_uid};

#[cfg(unix)]
pub use features::is_root;
#[cfg(unix)]
pub use features::{has_service_privileges, service_uid};

#[cfg(unix)]
pub use manager::{PacketManager, PacketManagerConfig};
#[cfg(windows)]
pub use crate::core::windivert::engine::{PacketManager, PacketManagerConfig};
