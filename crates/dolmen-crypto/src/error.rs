// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("invalid encoded data")]
    Format,
    #[error("resource limit exceeded")]
    Limit,
    #[error("unsupported credential or cipher")]
    Unsupported,
    #[error("last human unlock slot cannot be revoked")]
    LastHumanSlot,
    #[error("credential slot was not found")]
    SlotNotFound,
    #[error("active epoch cannot be removed")]
    ActiveEpoch,
    #[error("operating system randomness unavailable")]
    Random,
    #[error("local memory protection unavailable")]
    MemoryLock,
}

impl From<getrandom::Error> for CryptoError {
    fn from(_: getrandom::Error) -> Self {
        Self::Random
    }
}

pub type Result<T> = std::result::Result<T, CryptoError>;
