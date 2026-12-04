use thiserror::Error;

pub type Result<T> = std::result::Result<T, AegisError>;

#[derive(Debug, Error)]
pub enum AegisError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("configuration validation failed: {0}")]
    Validation(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("ingestion error: {0}")]
    Ingest(String),

    #[error("detection error: {0}")]
    Detection(String),

    #[error("healing error: {0}")]
    Healing(String),

    #[error("notification error: {0}")]
    Notification(String),

    #[error("invalid duration: {0}")]
    InvalidDuration(String),
}
