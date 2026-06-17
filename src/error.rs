use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("could not determine a config/data directory for this platform")]
    NoProjectDirs,

    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("{0}")]
    Crypto(String),

    #[error("container format error: {0}")]
    Container(String),
}
