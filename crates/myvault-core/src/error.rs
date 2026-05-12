use thiserror::Error;

#[derive(Error, Debug)]
pub enum VaultError {
    #[error("keychain error: {0}")]
    Keychain(#[from] keyring::Error),
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("invalid vault URI: {0}")]
    InvalidUri(String),
    #[error("env file error: {0}")]
    EnvFile(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not determine data directory")]
    NoDataDir,
}

pub type Result<T> = std::result::Result<T, VaultError>;
