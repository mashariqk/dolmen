// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("stream capability is invalid, expired, or revoked")]
    Forbidden,
    #[error("requested media range is not satisfiable")]
    Range,
    #[error("invalid media request")]
    InvalidRequest,
    #[error("media storage failed")]
    Storage,
    #[error("loopback media server failed")]
    Transport,
    #[error("virtual mounts are unavailable on this host")]
    Unsupported,
}

impl From<dolmen_storage::StorageError> for StreamError {
    fn from(_: dolmen_storage::StorageError) -> Self {
        Self::Storage
    }
}

impl From<std::io::Error> for StreamError {
    fn from(_: std::io::Error) -> Self {
        Self::Transport
    }
}

pub type Result<T> = std::result::Result<T, StreamError>;
