// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::HashMap;
use std::sync::Mutex;

use dolmen_auth::{AuthError, DeviceProvider, Fido2Enrollment, Fido2Provider};
use zeroize::Zeroizing;

pub struct UnavailableFido2;
impl Fido2Provider for UnavailableFido2 {
    fn enroll(&self, _: &str, _: bool) -> Result<Fido2Enrollment, AuthError> {
        Err(AuthError::ProviderUnavailable)
    }

    fn unlock(&self, _: &[u8], _: &[u8; 32], _: bool) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        Err(AuthError::ProviderUnavailable)
    }
}

pub struct UnavailableDevice;
impl DeviceProvider for UnavailableDevice {
    fn seal(&self, _: &[u8; 16], _: u8, _: &[u8; 32]) -> Result<(), AuthError> {
        Err(AuthError::ProviderUnavailable)
    }

    fn unseal(&self, _: &[u8; 16], _: u8) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        Err(AuthError::ProviderUnavailable)
    }

    fn is_enrolled(&self, _: &[u8; 16], _: u8) -> bool {
        false
    }
}

pub struct MemoryFido2 {
    credential_id: Mutex<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
}

impl MemoryFido2 {
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            credential_id: Mutex::new(b"memory-non-discoverable-credential".to_vec()),
            secret: Zeroizing::new(secret.to_vec()),
        }
    }
}

impl Fido2Provider for MemoryFido2 {
    fn enroll(&self, _: &str, _: bool) -> Result<Fido2Enrollment, AuthError> {
        let credential_id = self
            .credential_id
            .lock()
            .map_err(|_| AuthError::InvalidProviderData)?
            .clone();
        Ok(Fido2Enrollment {
            credential_id,
            rp_id: "dolmen.local".to_owned(),
            hmac_secret: Zeroizing::new(self.secret.to_vec()),
            user_verified: true,
        })
    }

    fn unlock(
        &self,
        credential_id: &[u8],
        _: &[u8; 32],
        _: bool,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let expected = self
            .credential_id
            .lock()
            .map_err(|_| AuthError::InvalidProviderData)?;
        if credential_id != expected.as_slice() {
            return Err(AuthError::AuthenticationFailed);
        }
        Ok(Zeroizing::new(self.secret.to_vec()))
    }
}

type DeviceSlots = Mutex<HashMap<([u8; 16], u8), Zeroizing<Vec<u8>>>>;

pub struct MemoryDevice {
    slots: DeviceSlots,
}

impl MemoryDevice {
    pub fn new() -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceProvider for MemoryDevice {
    fn seal(&self, repository: &[u8; 16], slot_id: u8, secret: &[u8; 32]) -> Result<(), AuthError> {
        self.slots
            .lock()
            .map_err(|_| AuthError::InvalidProviderData)?
            .insert((*repository, slot_id), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn unseal(&self, repository: &[u8; 16], slot_id: u8) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        let slots = self
            .slots
            .lock()
            .map_err(|_| AuthError::InvalidProviderData)?;
        let secret = slots
            .get(&(*repository, slot_id))
            .ok_or(AuthError::AuthenticationFailed)?;
        let bytes: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| AuthError::InvalidProviderData)?;
        Ok(Zeroizing::new(bytes))
    }

    fn is_enrolled(&self, repository: &[u8; 16], slot_id: u8) -> bool {
        self.slots
            .lock()
            .is_ok_and(|slots| slots.contains_key(&(*repository, slot_id)))
    }
}
