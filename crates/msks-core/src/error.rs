//! Error vocabulary shared by the driver and the daemon.

use thiserror::Error;

/// A failure of the microVM seam (the original's `MicrovmError`).
#[derive(Debug, Error)]
pub enum MicrovmError {
    /// Generic failure with a message an operator can read.
    #[error("{0}")]
    Failed(String),
    /// A deadline passed (shutdown, console bring-up).
    #[error("{0}")]
    Timeout(String),
    /// The VMM answered with an HTTP error.
    #[error("cloud-hypervisor {path} failed: {status} {detail}")]
    Api {
        path: String,
        status: u16,
        detail: String,
    },
}

impl MicrovmError {
    pub fn failed(msg: impl Into<String>) -> Self {
        Self::Failed(msg.into())
    }
}

impl From<std::io::Error> for MicrovmError {
    fn from(e: std::io::Error) -> Self {
        Self::Failed(e.to_string())
    }
}

pub type Result<T, E = MicrovmError> = std::result::Result<T, E>;
