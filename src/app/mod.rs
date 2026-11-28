//! CLI, configuration, service status and platform re-exports.

pub mod cli;
pub mod config;
pub mod monitor;

#[cfg(unix)]
pub mod service;
#[cfg(windows)]
pub use crate::platform::windows::service;

#[cfg(unix)]
pub mod status;
#[cfg(windows)]
pub use crate::platform::windows::status;
