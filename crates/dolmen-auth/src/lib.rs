// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

use dolmen_crypto::{CryptoError, Header, SlotInput, SlotKind, UnlockedHeader};
#[cfg(feature = "yubikey-chalresp")]
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
#[cfg(feature = "yubikey-chalresp")]
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("human re-verification is required")]
    HumanVerificationRequired,
    #[error("credential provider is unavailable on this host")]
    ProviderUnavailable,
    #[error("credential provider returned invalid data")]
    InvalidProviderData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockOrigin {
    ColdCredentialUnlock,
    DeviceBiometricUnlock,
    SoftLockResume,
}

pub struct Fido2Enrollment {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub user_verified: bool,
}

pub trait Fido2Provider: Send + Sync {
    fn enroll(&self, label: &str, require_pin: bool) -> Result<Fido2Enrollment, AuthError>;
    fn unlock(
        &self,
        credential_id: &[u8],
        salt: &[u8; 32],
        require_pin: bool,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError>;
}

pub trait DeviceProvider: Send + Sync {
    fn seal(&self, repository: &[u8; 16], slot_id: u8, secret: &[u8; 32]) -> Result<(), AuthError>;
    fn unseal(&self, repository: &[u8; 16], slot_id: u8) -> Result<Zeroizing<[u8; 32]>, AuthError>;
    fn is_enrolled(&self, repository: &[u8; 16], slot_id: u8) -> bool;
}

pub fn verify_human(
    header: &Header,
    slot_id: u8,
    input: &SlotInput<'_>,
) -> Result<UnlockedHeader, AuthError> {
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == slot_id)
        .ok_or(AuthError::AuthenticationFailed)?;
    if !matches!(
        slot.kind,
        SlotKind::MasterPassword | SlotKind::Fido2HmacSecret
    ) {
        return Err(AuthError::HumanVerificationRequired);
    }
    header
        .unlock(slot_id, input)
        .map_err(|_| AuthError::AuthenticationFailed)
}

#[cfg(feature = "yubikey-chalresp")]
pub fn combine_challenge_response(
    password: &[u8],
    slot_salt: &[u8],
    hmac_sha1_response: &[u8; 20],
) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    let mut input = Zeroizing::new(Vec::with_capacity(password.len() + 20));
    input.extend_from_slice(password);
    input.extend_from_slice(hmac_sha1_response);
    let mut output = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(slot_salt), &input)
        .expand(b"dolmen.v1.yubikey-chalresp", output.as_mut_slice())
        .map_err(|_| AuthError::InvalidProviderData)?;
    Ok(output)
}

impl From<CryptoError> for AuthError {
    fn from(_: CryptoError) -> Self {
        Self::AuthenticationFailed
    }
}
