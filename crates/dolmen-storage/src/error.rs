// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage or network transport failed")]
    Transport,
    #[error("integrity verification failed")]
    Integrity,
    #[error("path violates repository isolation policy")]
    PathIsolation,
    #[error("repository or snapshot was not found")]
    NotFound,
    #[error("invalid storage request")]
    InvalidRequest,
    #[error("operation is unavailable on this host")]
    Unsupported,
    #[error("background task failed")]
    Task,
    #[error("local encrypted index failed")]
    Index,
}

impl From<opendal::Error> for StorageError {
    fn from(_: opendal::Error) -> Self {
        Self::Transport
    }
}

impl From<std::io::Error> for StorageError {
    fn from(_: std::io::Error) -> Self {
        Self::Transport
    }
}

impl From<dolmen_format::FormatError> for StorageError {
    fn from(error: dolmen_format::FormatError) -> Self {
        match error {
            dolmen_format::FormatError::Integrity => Self::Integrity,
            dolmen_format::FormatError::Range | dolmen_format::FormatError::InvalidEncoding => {
                Self::Integrity
            }
            dolmen_format::FormatError::Io(_) => Self::Transport,
            _ => Self::InvalidRequest,
        }
    }
}

impl From<dolmen_crypto::CryptoError> for StorageError {
    fn from(_: dolmen_crypto::CryptoError) -> Self {
        Self::Integrity
    }
}

impl From<postcard::Error> for StorageError {
    fn from(_: postcard::Error) -> Self {
        Self::Integrity
    }
}

impl From<rusqlite::Error> for StorageError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Index
    }
}

pub type Result<T> = std::result::Result<T, StorageError>;
