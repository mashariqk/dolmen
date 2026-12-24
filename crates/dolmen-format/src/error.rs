// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("invalid pack or extent encoding")]
    InvalidEncoding,
    #[error("pack does not have enough free space")]
    PackFull,
    #[error("chunking failed")]
    Chunking,
    #[error("compression failed")]
    Compression,
    #[error("integrity verification failed")]
    Integrity,
    #[error("requested range is outside the object")]
    Range,
    #[error("operating system randomness unavailable")]
    Random,
    #[error("I/O while reading source")]
    Io(#[from] std::io::Error),
}

impl From<dolmen_crypto::CryptoError> for FormatError {
    fn from(_: dolmen_crypto::CryptoError) -> Self {
        Self::Integrity
    }
}

impl From<getrandom::Error> for FormatError {
    fn from(_: getrandom::Error) -> Self {
        Self::Random
    }
}

impl From<postcard::Error> for FormatError {
    fn from(_: postcard::Error) -> Self {
        Self::InvalidEncoding
    }
}

pub type Result<T> = std::result::Result<T, FormatError>;
