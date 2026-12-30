use thiserror::Error;

/// Unified error type for `vanaheimr-mmr`.
#[derive(Debug, Error)]
pub enum MmrError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("out of range: {0}")]
    OutOfRange(String),

    #[error("invalid data: {0}")]
    InvalidData(String),

    #[error("not supported: {0}")]
    NotSupported(String),

    #[error("cryptographic error: {0}")]
    Crypto(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP/network error: {0}")]
    Http(String),

    #[error("cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, MmrError>;
