//! ebpf sock_ops kernel instrumentation and doh resolver library.

// Pinned Rust 1.88 clippy rejects positional `format!` arguments under
// -D warnings; keep the existing call sites instead of rewriting 183 messages.
#![allow(clippy::uninlined_format_args)]

pub mod app;
pub mod core;
pub mod dns;
pub mod output;
#[cfg(windows)]
pub mod platform;

pub use app::cli;
pub use app::config;
#[cfg(unix)]
pub use app::monitor;
pub use app::service;
pub use app::status;

pub use core::autottl;
pub use core::ebpf;
pub use core::engine;
pub use core::fake;
pub use core::firewall;
pub use core::rawsock;
