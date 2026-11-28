//! Hop-distance estimation and optimal TTL calculation for middlebox desync.

pub mod cache;
pub mod probe;

pub use probe::{AutoTtlConfig, AutoTtlEstimator};
