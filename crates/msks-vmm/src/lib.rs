//! cloud-hypervisor driver for msks-rs (original: `msks.microvm`).

pub mod artifacts;
pub mod chapi;
pub mod config;
pub mod driver;
pub mod fsproc;
pub mod paths;
pub mod procs;
pub mod seed;

pub use driver::LocalCloudHypervisor;
