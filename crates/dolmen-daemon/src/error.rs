// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("repository is locked or authentication failed")]
    AuthenticationFailed,
    #[error("human re-verification is required")]
    HumanVerificationRequired,
    #[error("repository is locked")]
    Locked,
    #[error("storage or network transport failed")]
    Transport,
    #[error("integrity verification failed")]
    Integrity,
    #[error("invalid request")]
    InvalidRequest,
    #[error("choose a backup source outside the active repository")]
    InvalidSnapshotSource,
    #[error("credential provider or mount is unavailable")]
    Unavailable,
    #[error("daemon is shutting down")]
    Shutdown,
    #[error("encrypted local IPC failed")]
    Protocol,
    #[error("local memory protection unavailable")]
    MemoryLock,
    #[error("background task failed")]
    Task,
}

impl From<dolmen_crypto::CryptoError> for DaemonError {
    fn from(_: dolmen_crypto::CryptoError) -> Self {
        Self::AuthenticationFailed
    }
}

impl From<dolmen_storage::StorageError> for DaemonError {
    fn from(error: dolmen_storage::StorageError) -> Self {
        match error {
            dolmen_storage::StorageError::Integrity => Self::Integrity,
            dolmen_storage::StorageError::Transport | dolmen_storage::StorageError::Index => {
                Self::Transport
            }
            dolmen_storage::StorageError::NotFound
            | dolmen_storage::StorageError::InvalidRequest
            | dolmen_storage::StorageError::PathIsolation => Self::InvalidRequest,
            dolmen_storage::StorageError::Unsupported => Self::Unavailable,
            dolmen_storage::StorageError::Task => Self::Task,
        }
    }
}

impl From<dolmen_format::FormatError> for DaemonError {
    fn from(_: dolmen_format::FormatError) -> Self {
        Self::Integrity
    }
}

impl From<dolmen_stream::StreamError> for DaemonError {
    fn from(_: dolmen_stream::StreamError) -> Self {
        Self::Unavailable
    }
}

impl From<std::io::Error> for DaemonError {
    fn from(_: std::io::Error) -> Self {
        Self::Protocol
    }
}

impl From<postcard::Error> for DaemonError {
    fn from(_: postcard::Error) -> Self {
        Self::Protocol
    }
}

impl From<getrandom::Error> for DaemonError {
    fn from(_: getrandom::Error) -> Self {
        Self::Protocol
    }
}

impl From<dolmen_memlock::LockError> for DaemonError {
    fn from(_: dolmen_memlock::LockError) -> Self {
        Self::MemoryLock
    }
}

pub type Result<T> = std::result::Result<T, DaemonError>;
