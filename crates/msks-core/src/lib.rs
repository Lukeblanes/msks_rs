//! Shared vocabulary for msks-rs: the VM spec, settings and errors.
//!
//! This is a Rust rewrite of msks (https://github.com/mcdonc/msks,
//! MIT, Chris McDonough). The types follow the original's `msks.spec`
//! and `msks.settings` modules so the external contract stays the same.

pub mod config;
pub mod egress;
pub mod error;
pub mod mounts;
pub mod settings;
pub mod spec;

pub use error::{MicrovmError, Result};
