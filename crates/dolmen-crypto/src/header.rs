// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::FrameCipher;
use crate::aead::{HEADER_AAD_DOMAIN, open_header_payload, seal_header_payload};
use crate::error::{CryptoError, Result};

pub const HEADER_SIZE: usize = 65_536;
pub const MAX_SLOTS: usize = 16;
pub const MAGIC: &[u8; 8] = b"DLMNv001";
const VERSION: u8 = 1;
const SLOT_SIZE: usize = 512;
const TABLE_OFFSET: usize = 44;
const PAYLOAD_LEN_OFFSET: usize = TABLE_OFFSET + MAX_SLOTS * SLOT_SIZE;
const PAYLOAD_NONCE_OFFSET: usize = PAYLOAD_LEN_OFFSET + 4;
const PAYLOAD_OFFSET: usize = PAYLOAD_NONCE_OFFSET + 12;
const MAX_PAYLOAD_SIZE: usize = HEADER_SIZE - PAYLOAD_OFFSET;
const MAX_EPOCHS: usize = 1024;
const PAYLOAD_AAD_DOMAIN: &[u8] = b"dlmn.hdr.payload.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SlotKind {
    MasterPassword = 1,
    Fido2HmacSecret = 2,
    DeviceBiometric = 3,
    RecoveryCode = 4,
}

impl SlotKind {
    pub fn is_human(self) -> bool {
        matches!(self, Self::MasterPassword | Self::Fido2HmacSecret)
    }
}

impl TryFrom<u8> for SlotKind {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::MasterPassword),
            2 => Ok(Self::Fido2HmacSecret),
            3 => Ok(Self::DeviceBiometric),
            4 => Ok(Self::RecoveryCode),
            _ => Err(CryptoError::Unsupported),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfCosts {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfCosts {
    pub const DEFAULT: Self = Self {
        m_cost: 65_536,
        t_cost: 3,
        p_cost: 1,
    };

    pub fn validate(self) -> Result<()> {
        if self.m_cost > 2 * 1024 * 1024 || self.t_cost > 16 || self.p_cost > 16 {
            return Err(CryptoError::Limit);
        }
        Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| CryptoError::Limit)?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct SlotDescriptor {
    pub id: u8,
    pub kind: SlotKind,
    pub label: String,
    pub created_unix: u64,
    pub wrap_epoch: u64,
    pub costs: KdfCosts,
    pub salt: [u8; 32],
    pub credential_id: Vec<u8>,
    pub hmac_salt: [u8; 32],
    pub rp_id: String,
    pub require_pin: bool,
    nonce: [u8; 12],
    wrapped_key: [u8; 48],
}

impl std::fmt::Debug for SlotDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotDescriptor")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("label", &self.label)
            .field("created_unix", &self.created_unix)
            .field("wrap_epoch", &self.wrap_epoch)
            .finish_non_exhaustive()
    }
}

pub enum SlotInput<'a> {
    Password(&'a [u8]),
    PasswordWithFido {
        password: &'a [u8],
        fido2_secret: &'a [u8],
    },
    Fido2 {
        secret: &'a [u8],
        credential_id: &'a [u8],
        rp_id: &'a str,
        require_pin: bool,
    },
    Device(&'a [u8]),
    Recovery(&'a [u8]),
}

impl SlotInput<'_> {
    fn kind(&self) -> SlotKind {
        match self {
            Self::Password(_) | Self::PasswordWithFido { .. } => SlotKind::MasterPassword,
            Self::Fido2 { .. } => SlotKind::Fido2HmacSecret,
            Self::Device(_) => SlotKind::DeviceBiometric,
            Self::Recovery(_) => SlotKind::RecoveryCode,
        }
    }
}

pub struct NewSlot<'a> {
    pub label: &'a str,
    pub input: SlotInput<'a>,
    pub costs: KdfCosts,
}

#[derive(Clone)]
pub struct EpochKeyring {
    epochs: BTreeMap<u32, [u8; 32]>,
    active_epoch: u32,
}

impl Zeroize for EpochKeyring {
    fn zeroize(&mut self) {
        for key in self.epochs.values_mut() {
            key.zeroize();
        }
        self.epochs.clear();
        self.active_epoch.zeroize();
    }
}

impl ZeroizeOnDrop for EpochKeyring {}

impl Drop for EpochKeyring {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl EpochKeyring {
    pub fn active_epoch(&self) -> u32 {
        self.active_epoch
    }

    pub fn key(&self, epoch: u32) -> Result<&[u8; 32]> {
        self.epochs
            .get(&epoch)
            .ok_or(CryptoError::AuthenticationFailed)
    }

    pub fn active_key(&self) -> Result<&[u8; 32]> {
        self.key(self.active_epoch)
    }

    pub fn derive_subkey(&self, epoch: u32, context: &'static str) -> Result<Zeroizing<[u8; 32]>> {
        let key = self.key(epoch)?;
        Ok(Zeroizing::new(blake3::derive_key(context, key)))
    }

    pub fn advance(&mut self) -> Result<u32> {
        if self.epochs.len() >= MAX_EPOCHS {
            return Err(CryptoError::Limit);
        }
        let next = self.active_epoch.checked_add(1).ok_or(CryptoError::Limit)?;
        let mut key = Zeroizing::new([0_u8; 32]);
        getrandom::fill(key.as_mut_slice())?;
        self.epochs.insert(next, *key);
        self.active_epoch = next;
        Ok(next)
    }
}

#[derive(Clone)]
pub struct Header {
    pub cipher: FrameCipher,
    pub repo_uuid: [u8; 16],
    pub header_epoch: u64,
    pub active_epoch: u32,
    pub slots: Vec<SlotDescriptor>,
    payload_nonce: [u8; 12],
    payload_ciphertext: Vec<u8>,
}

pub struct UnlockedHeader {
    pub header: Header,
    payload_key: Zeroizing<[u8; 32]>,
    keyring: EpochKeyring,
}

impl Header {
    pub fn initialize(
        cipher: FrameCipher,
        password: &[u8],
        label: &str,
        costs: KdfCosts,
    ) -> Result<UnlockedHeader> {
        if password.is_empty() {
            return Err(CryptoError::Format);
        }
        let mut repo_uuid = [0_u8; 16];
        getrandom::fill(&mut repo_uuid)?;
        let mut master = Zeroizing::new([0_u8; 32]);
        getrandom::fill(master.as_mut_slice())?;
        let mut epochs = BTreeMap::new();
        epochs.insert(0, *master);
        let keyring = EpochKeyring {
            epochs,
            active_epoch: 0,
        };
        let payload_key = Zeroizing::new(random_array::<32>()?);
        let mut header = Self {
            cipher,
            repo_uuid,
            header_epoch: 1,
            active_epoch: 0,
            slots: Vec::new(),
            payload_nonce: [0_u8; 12],
            payload_ciphertext: Vec::new(),
        };
        let descriptor = create_descriptor(
            1,
            1,
            label,
            costs,
            &SlotInput::Password(password),
            &header,
            &payload_key,
        )?;
        header.slots.push(descriptor);
        let mut unlocked = UnlockedHeader {
            header,
            payload_key,
            keyring,
        };
        unlocked.reseal_at(1)?;
        Ok(unlocked)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HEADER_SIZE || bytes.get(..8) != Some(MAGIC.as_slice()) {
            return Err(CryptoError::Format);
        }
        if bytes.get(8) != Some(&VERSION) || bytes.get(11) != Some(&0) {
            return Err(CryptoError::Format);
        }
        let cipher = FrameCipher::try_from(*bytes.get(9).ok_or(CryptoError::Format)?)?;
        let slot_count = usize::from(*bytes.get(10).ok_or(CryptoError::Format)?);
        if slot_count == 0 || slot_count > MAX_SLOTS {
            return Err(CryptoError::Format);
        }
        let mut reader = Reader::at(bytes, 12);
        let repo_uuid = reader.array::<16>()?;
        let header_epoch = reader.u64()?;
        let active_epoch = reader.u32()?;
        let expected_crc = reader.u32()?;
        if header_epoch == 0 {
            return Err(CryptoError::Format);
        }
        let mut slots = Vec::with_capacity(slot_count);
        for index in 0..slot_count {
            let offset = TABLE_OFFSET
                .checked_add(index.checked_mul(SLOT_SIZE).ok_or(CryptoError::Format)?)
                .ok_or(CryptoError::Format)?;
            let raw = bytes
                .get(offset..offset + SLOT_SIZE)
                .ok_or(CryptoError::Format)?;
            let descriptor = decode_descriptor(raw)?;
            if slots
                .iter()
                .any(|slot: &SlotDescriptor| slot.id == descriptor.id)
            {
                return Err(CryptoError::Format);
            }
            slots.push(descriptor);
        }
        let mut tail = Reader::at(bytes, PAYLOAD_LEN_OFFSET);
        let payload_len = usize::try_from(tail.u32()?).map_err(|_| CryptoError::Format)?;
        let payload_nonce = tail.array::<12>()?;
        if !(16..=MAX_PAYLOAD_SIZE).contains(&payload_len) {
            return Err(CryptoError::Format);
        }
        let payload_end = PAYLOAD_OFFSET
            .checked_add(payload_len)
            .ok_or(CryptoError::Format)?;
        let payload_ciphertext = bytes
            .get(PAYLOAD_OFFSET..payload_end)
            .ok_or(CryptoError::Format)?
            .to_vec();
        let actual_crc = public_crc(bytes)?;
        if actual_crc != expected_crc {
            return Err(CryptoError::Format);
        }
        Ok(Self {
            cipher,
            repo_uuid,
            header_epoch,
            active_epoch,
            slots,
            payload_nonce,
            payload_ciphertext,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.slots.is_empty()
            || self.slots.len() > MAX_SLOTS
            || !(16..=MAX_PAYLOAD_SIZE).contains(&self.payload_ciphertext.len())
        {
            return Err(CryptoError::Format);
        }
        let mut ids = std::collections::BTreeSet::new();
        if self.slots.iter().any(|slot| !ids.insert(slot.id)) {
            return Err(CryptoError::Format);
        }
        let mut bytes = vec![0_u8; HEADER_SIZE];
        put(&mut bytes, 0, MAGIC)?;
        put(&mut bytes, 8, &[VERSION])?;
        put(&mut bytes, 9, &[self.cipher as u8])?;
        let count = u8::try_from(self.slots.len()).map_err(|_| CryptoError::Limit)?;
        put(&mut bytes, 10, &[count])?;
        put(&mut bytes, 12, &self.repo_uuid)?;
        put(&mut bytes, 28, &self.header_epoch.to_le_bytes())?;
        put(&mut bytes, 36, &self.active_epoch.to_le_bytes())?;
        for (index, slot) in self.slots.iter().enumerate() {
            let encoded = encode_descriptor(slot)?;
            put(&mut bytes, TABLE_OFFSET + index * SLOT_SIZE, &encoded)?;
        }
        let payload_len =
            u32::try_from(self.payload_ciphertext.len()).map_err(|_| CryptoError::Limit)?;
        put(&mut bytes, PAYLOAD_LEN_OFFSET, &payload_len.to_le_bytes())?;
        put(&mut bytes, PAYLOAD_NONCE_OFFSET, &self.payload_nonce)?;
        put(&mut bytes, PAYLOAD_OFFSET, &self.payload_ciphertext)?;
        let crc = public_crc(&bytes)?;
        put(&mut bytes, 40, &crc.to_le_bytes())?;
        Ok(bytes)
    }

    pub fn unlock(&self, slot_id: u8, input: &SlotInput<'_>) -> Result<UnlockedHeader> {
        self.unlock_inner(slot_id, input)
            .map_err(|_| CryptoError::AuthenticationFailed)
    }

    pub fn unlock_with_password(&self, password: &[u8]) -> Result<UnlockedHeader> {
        for slot in &self.slots {
            if slot.kind == SlotKind::MasterPassword
                && let Ok(unlocked) = self.unlock(slot.id, &SlotInput::Password(password))
            {
                return Ok(unlocked);
            }
        }
        Err(CryptoError::AuthenticationFailed)
    }

    fn unlock_inner(&self, slot_id: u8, input: &SlotInput<'_>) -> Result<UnlockedHeader> {
        let slot = self
            .slots
            .iter()
            .find(|slot| slot.id == slot_id)
            .ok_or(CryptoError::SlotNotFound)?;
        if slot.kind != input.kind() {
            return Err(CryptoError::AuthenticationFailed);
        }
        let kek = derive_kek(slot, input)?;
        let aad = slot_aad(self, slot);
        let plaintext = open_header_payload(&kek, &slot.nonce, &aad, &slot.wrapped_key)?;
        if plaintext.len() != 32 {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mut payload_key = Zeroizing::new([0_u8; 32]);
        payload_key.as_mut_slice().copy_from_slice(&plaintext);
        let payload_aad = payload_aad(self)?;
        let (payload, legacy) = match open_header_payload(
            &payload_key,
            &self.payload_nonce,
            &payload_aad,
            &self.payload_ciphertext,
        ) {
            Ok(payload) => (payload, false),
            Err(_) => {
                let legacy_aad = legacy_payload_aad(self);
                let payload = open_header_payload(
                    &payload_key,
                    &self.payload_nonce,
                    &legacy_aad,
                    &self.payload_ciphertext,
                )?;
                (payload, true)
            }
        };
        let keyring = if legacy {
            decode_legacy_keyring(&payload)?
        } else {
            decode_keyring(&payload)?
        };
        if keyring.active_epoch != self.active_epoch {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(UnlockedHeader {
            header: self.clone(),
            payload_key,
            keyring,
        })
    }
}

impl UnlockedHeader {
    pub fn keyring(&self) -> &EpochKeyring {
        &self.keyring
    }

    pub fn add_slot(&mut self, new: NewSlot<'_>) -> Result<u8> {
        if self.header.slots.len() >= MAX_SLOTS {
            return Err(CryptoError::Limit);
        }
        let id = (1_u16..=u16::from(u8::MAX))
            .find(|candidate| {
                self.header
                    .slots
                    .iter()
                    .all(|slot| u16::from(slot.id) != *candidate)
            })
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(CryptoError::Limit)?;
        let next = self.next_epoch()?;
        let descriptor = create_descriptor(
            id,
            next,
            new.label,
            new.costs,
            &new.input,
            &self.header,
            &self.payload_key,
        )?;
        self.header.slots.push(descriptor);
        self.reseal_at(next)?;
        Ok(id)
    }

    pub fn rotate_password(
        &mut self,
        slot_id: u8,
        new_password: &[u8],
        costs: KdfCosts,
    ) -> Result<()> {
        self.rotate_password_with_epoch(slot_id, new_password, costs, false)
    }

    pub fn rotate_password_with_epoch(
        &mut self,
        slot_id: u8,
        new_password: &[u8],
        costs: KdfCosts,
        advance_epoch: bool,
    ) -> Result<()> {
        if new_password.is_empty() {
            return Err(CryptoError::Format);
        }
        let existing = self
            .header
            .slots
            .iter()
            .find(|slot| slot.id == slot_id)
            .ok_or(CryptoError::SlotNotFound)?;
        if existing.kind != SlotKind::MasterPassword {
            return Err(CryptoError::Unsupported);
        }
        let label = existing.label.clone();
        let next = self.next_epoch()?;
        if advance_epoch && self.header.slots.len() == 1 {
            self.payload_key = Zeroizing::new(random_array::<32>()?);
        }
        let replacement = create_descriptor(
            slot_id,
            next,
            &label,
            costs,
            &SlotInput::Password(new_password),
            &self.header,
            &self.payload_key,
        )?;
        let slot = self
            .header
            .slots
            .iter_mut()
            .find(|slot| slot.id == slot_id)
            .ok_or(CryptoError::SlotNotFound)?;
        *slot = replacement;
        if advance_epoch {
            self.keyring.advance()?;
        }
        self.reseal_at(next)
    }

    pub fn revoke_slot(&mut self, slot_id: u8) -> Result<()> {
        let slot = self
            .header
            .slots
            .iter()
            .find(|slot| slot.id == slot_id)
            .ok_or(CryptoError::SlotNotFound)?;
        if slot.kind.is_human()
            && self
                .header
                .slots
                .iter()
                .filter(|other| other.kind.is_human())
                .count()
                <= 1
        {
            return Err(CryptoError::LastHumanSlot);
        }
        let next = self.next_epoch()?;
        self.header.slots.retain(|slot| slot.id != slot_id);
        self.reseal_at(next)
    }

    pub fn advance_epoch(&mut self) -> Result<u32> {
        let epoch = self.keyring.advance()?;
        let next = self.next_epoch()?;
        self.reseal_at(next)?;
        Ok(epoch)
    }

    pub fn remove_epoch(&mut self, purged_epoch: u32) -> Result<()> {
        if purged_epoch == self.keyring.active_epoch {
            return Err(CryptoError::ActiveEpoch);
        }
        let next = self.next_epoch()?;
        if self.keyring.epochs.remove(&purged_epoch).is_none() {
            return Err(CryptoError::SlotNotFound);
        }
        self.reseal_at(next)
    }

    pub fn to_locked_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let encoded = encode_keyring(&self.keyring)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(32 + encoded.len()));
        bytes.extend_from_slice(self.payload_key.as_slice());
        bytes.extend_from_slice(&encoded);
        Ok(bytes)
    }

    pub fn from_locked_bytes(header: Header, bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= 32 {
            return Err(CryptoError::Format);
        }
        let key_bytes = bytes.get(..32).ok_or(CryptoError::Format)?;
        let mut payload_key = Zeroizing::new([0_u8; 32]);
        payload_key.as_mut_slice().copy_from_slice(key_bytes);
        let encoded = bytes.get(32..).ok_or(CryptoError::Format)?;
        let keyring = decode_keyring(encoded)?;
        if keyring.active_epoch != header.active_epoch {
            return Err(CryptoError::AuthenticationFailed);
        }
        Ok(Self {
            header,
            payload_key,
            keyring,
        })
    }

    fn next_epoch(&self) -> Result<u64> {
        self.header
            .header_epoch
            .checked_add(1)
            .ok_or(CryptoError::Limit)
    }

    fn reseal_at(&mut self, epoch: u64) -> Result<()> {
        self.header.header_epoch = epoch;
        self.header.active_epoch = self.keyring.active_epoch;
        self.header.payload_nonce = random_array::<12>()?;
        let plaintext = encode_keyring(&self.keyring)?;
        let aad = payload_aad(&self.header)?;
        let ciphertext = seal_header_payload(
            &self.payload_key,
            &self.header.payload_nonce,
            &aad,
            &plaintext,
        )?;
        self.header.payload_ciphertext = ciphertext.to_vec();
        Ok(())
    }
}

fn create_descriptor(
    id: u8,
    wrap_epoch: u64,
    label: &str,
    costs: KdfCosts,
    input: &SlotInput<'_>,
    header: &Header,
    payload_key: &[u8; 32],
) -> Result<SlotDescriptor> {
    if id == 0 || label.is_empty() || label.len() > 48 {
        return Err(CryptoError::Limit);
    }
    let kind = input.kind();
    if kind == SlotKind::MasterPassword {
        costs.validate()?;
    }
    let mut descriptor = SlotDescriptor {
        id,
        kind,
        label: label.to_owned(),
        created_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| CryptoError::Format)?
            .as_secs(),
        wrap_epoch,
        costs,
        salt: random_array::<32>()?,
        credential_id: Vec::new(),
        hmac_salt: random_array::<32>()?,
        rp_id: String::new(),
        require_pin: false,
        nonce: random_array::<12>()?,
        wrapped_key: [0_u8; 48],
    };
    if let SlotInput::Fido2 {
        credential_id,
        rp_id,
        require_pin,
        ..
    } = input
    {
        if credential_id.is_empty()
            || credential_id.len() > 192
            || rp_id.is_empty()
            || rp_id.len() > 32
        {
            return Err(CryptoError::Limit);
        }
        descriptor.credential_id.extend_from_slice(credential_id);
        descriptor.rp_id = (*rp_id).to_owned();
        descriptor.require_pin = *require_pin;
    }
    let kek = derive_kek(&descriptor, input)?;
    let aad = slot_aad(header, &descriptor);
    let wrapped = seal_header_payload(&kek, &descriptor.nonce, &aad, payload_key)?;
    if wrapped.len() != 48 {
        return Err(CryptoError::Format);
    }
    descriptor.wrapped_key.copy_from_slice(&wrapped);
    Ok(descriptor)
}

fn derive_kek(slot: &SlotDescriptor, input: &SlotInput<'_>) -> Result<Zeroizing<[u8; 32]>> {
    let mut output = Zeroizing::new([0_u8; 32]);
    match (slot.kind, input) {
        (SlotKind::MasterPassword, SlotInput::Password(password)) => {
            slot.costs.validate()?;
            let params = Params::new(
                slot.costs.m_cost,
                slot.costs.t_cost,
                slot.costs.p_cost,
                Some(32),
            )
            .map_err(|_| CryptoError::Limit)?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password, &slot.salt, output.as_mut_slice())
                .map_err(|_| CryptoError::AuthenticationFailed)?;
        }
        (
            SlotKind::MasterPassword,
            SlotInput::PasswordWithFido {
                password,
                fido2_secret,
            },
        ) => {
            slot.costs.validate()?;
            let params = Params::new(
                slot.costs.m_cost,
                slot.costs.t_cost,
                slot.costs.p_cost,
                Some(32),
            )
            .map_err(|_| CryptoError::Limit)?;
            let mut argon_output = Zeroizing::new([0_u8; 32]);
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password, &slot.salt, argon_output.as_mut_slice())
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            let mut combined = Zeroizing::new(Vec::with_capacity(64));
            combined.extend_from_slice(argon_output.as_slice());
            combined.extend_from_slice(fido2_secret);
            expand(
                &slot.salt,
                &combined,
                b"dolmen.v1.composite-kek",
                &mut output,
            )?;
        }
        (SlotKind::Fido2HmacSecret, SlotInput::Fido2 { secret, .. }) => {
            if secret.len() != 32 {
                return Err(CryptoError::AuthenticationFailed);
            }
            expand(&slot.hmac_salt, secret, b"dolmen.v1.fido2-kek", &mut output)?;
        }
        (SlotKind::DeviceBiometric, SlotInput::Device(secret)) => {
            if secret.len() != 32 {
                return Err(CryptoError::AuthenticationFailed);
            }
            expand(&slot.salt, secret, b"dolmen.v1.device-kek", &mut output)?;
        }
        (SlotKind::RecoveryCode, SlotInput::Recovery(secret)) => {
            if secret.len() != 32 {
                return Err(CryptoError::AuthenticationFailed);
            }
            expand(&slot.salt, secret, b"dolmen.v1.recovery-kek", &mut output)?;
        }
        _ => return Err(CryptoError::AuthenticationFailed),
    }
    Ok(output)
}

fn expand(salt: &[u8], input: &[u8], info: &[u8], output: &mut [u8; 32]) -> Result<()> {
    Hkdf::<Sha256>::new(Some(salt), input)
        .expand(info, output)
        .map_err(|_| CryptoError::Format)
}

fn slot_aad(header: &Header, slot: &SlotDescriptor) -> Vec<u8> {
    let mut aad = Vec::with_capacity(11 + 16 + 1 + 1 + 8);
    aad.extend_from_slice(HEADER_AAD_DOMAIN);
    aad.extend_from_slice(&header.repo_uuid);
    aad.push(slot.id);
    aad.push(slot.kind as u8);
    aad.extend_from_slice(&slot.wrap_epoch.to_le_bytes());
    aad
}

fn payload_aad(header: &Header) -> Result<Vec<u8>> {
    let mut slots = blake3::Hasher::new();
    for slot in &header.slots {
        slots.update(&encode_descriptor(slot)?);
    }
    let mut aad = Vec::with_capacity(PAYLOAD_AAD_DOMAIN.len() + 16 + 8 + 64);
    aad.extend_from_slice(PAYLOAD_AAD_DOMAIN);
    aad.push(VERSION);
    aad.push(header.cipher as u8);
    aad.extend_from_slice(&header.repo_uuid);
    aad.extend_from_slice(&header.header_epoch.to_le_bytes());
    aad.extend_from_slice(&header.active_epoch.to_le_bytes());
    aad.extend_from_slice(slots.finalize().as_bytes());
    Ok(aad)
}

fn legacy_payload_aad(header: &Header) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAYLOAD_AAD_DOMAIN.len() + 16 + 8);
    aad.extend_from_slice(PAYLOAD_AAD_DOMAIN);
    aad.extend_from_slice(&header.repo_uuid);
    aad.extend_from_slice(&header.header_epoch.to_le_bytes());
    aad
}

fn encode_keyring(keyring: &EpochKeyring) -> Result<Zeroizing<Vec<u8>>> {
    if keyring.epochs.is_empty() || keyring.epochs.len() > MAX_EPOCHS {
        return Err(CryptoError::Limit);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.extend_from_slice(b"DLMNKEY2");
    bytes.extend_from_slice(&keyring.active_epoch.to_le_bytes());
    let count = u16::try_from(keyring.epochs.len()).map_err(|_| CryptoError::Limit)?;
    bytes.extend_from_slice(&count.to_le_bytes());
    for (epoch, key) in &keyring.epochs {
        bytes.extend_from_slice(&epoch.to_le_bytes());
        bytes.extend_from_slice(key);
    }
    Ok(bytes)
}

fn decode_keyring(bytes: &[u8]) -> Result<EpochKeyring> {
    decode_keyring_with_magic(bytes, b"DLMNKEY2")
}

fn decode_legacy_keyring(bytes: &[u8]) -> Result<EpochKeyring> {
    decode_keyring_with_magic(bytes, b"DLMNKEY1")
}

fn decode_keyring_with_magic(bytes: &[u8], magic: &[u8; 8]) -> Result<EpochKeyring> {
    if bytes.get(..8) != Some(magic.as_slice()) {
        return Err(CryptoError::Format);
    }
    let mut reader = Reader::at(bytes, 8);
    let active_epoch = reader.u32()?;
    let count = usize::from(reader.u16()?);
    if count == 0 || count > MAX_EPOCHS {
        return Err(CryptoError::Format);
    }
    let mut epochs = BTreeMap::new();
    for _ in 0..count {
        let epoch = reader.u32()?;
        let key = reader.array::<32>()?;
        if epochs.insert(epoch, key).is_some() {
            return Err(CryptoError::Format);
        }
    }
    if reader.cursor != bytes.len() || !epochs.contains_key(&active_epoch) {
        return Err(CryptoError::Format);
    }
    Ok(EpochKeyring {
        epochs,
        active_epoch,
    })
}

fn encode_descriptor(slot: &SlotDescriptor) -> Result<[u8; SLOT_SIZE]> {
    let mut bytes = [0_u8; SLOT_SIZE];
    let label = slot.label.as_bytes();
    let rp_id = slot.rp_id.as_bytes();
    if label.len() > 48 || slot.credential_id.len() > 192 || rp_id.len() > 32 {
        return Err(CryptoError::Limit);
    }
    put(&mut bytes, 0, &[slot.id, slot.kind as u8])?;
    put(&mut bytes, 2, &u16::from(slot.require_pin).to_le_bytes())?;
    put(&mut bytes, 4, &slot.created_unix.to_le_bytes())?;
    put(&mut bytes, 12, &slot.wrap_epoch.to_le_bytes())?;
    put(&mut bytes, 20, &slot.costs.m_cost.to_le_bytes())?;
    put(&mut bytes, 24, &slot.costs.t_cost.to_le_bytes())?;
    put(&mut bytes, 28, &slot.costs.p_cost.to_le_bytes())?;
    put(&mut bytes, 32, &slot.salt)?;
    put(&mut bytes, 64, &slot.nonce)?;
    put(&mut bytes, 76, &slot.wrapped_key)?;
    let label_len = u16::try_from(label.len()).map_err(|_| CryptoError::Limit)?;
    let credential_len = u16::try_from(slot.credential_id.len()).map_err(|_| CryptoError::Limit)?;
    let rp_len = u16::try_from(rp_id.len()).map_err(|_| CryptoError::Limit)?;
    put(&mut bytes, 124, &label_len.to_le_bytes())?;
    put(&mut bytes, 126, &credential_len.to_le_bytes())?;
    put(&mut bytes, 128, label)?;
    put(&mut bytes, 176, &slot.credential_id)?;
    put(&mut bytes, 368, &slot.hmac_salt)?;
    put(&mut bytes, 400, &rp_len.to_le_bytes())?;
    put(&mut bytes, 402, rp_id)?;
    Ok(bytes)
}

fn decode_descriptor(bytes: &[u8]) -> Result<SlotDescriptor> {
    if bytes.len() != SLOT_SIZE {
        return Err(CryptoError::Format);
    }
    let mut reader = Reader::new(bytes);
    let id = reader.u8()?;
    let kind = SlotKind::try_from(reader.u8()?)?;
    let flags = reader.u16()?;
    let created_unix = reader.u64()?;
    let wrap_epoch = reader.u64()?;
    let costs = KdfCosts {
        m_cost: reader.u32()?,
        t_cost: reader.u32()?,
        p_cost: reader.u32()?,
    };
    if kind == SlotKind::MasterPassword {
        costs.validate()?;
    }
    if id == 0 || wrap_epoch == 0 || flags & !1 != 0 {
        return Err(CryptoError::Format);
    }
    let salt = reader.array::<32>()?;
    let nonce = reader.array::<12>()?;
    let wrapped_key = reader.array::<48>()?;
    let label_len = usize::from(reader.u16()?);
    let credential_len = usize::from(reader.u16()?);
    if label_len == 0 || label_len > 48 || credential_len > 192 {
        return Err(CryptoError::Format);
    }
    let label = std::str::from_utf8(
        reader
            .take(48)?
            .get(..label_len)
            .ok_or(CryptoError::Format)?,
    )
    .map_err(|_| CryptoError::Format)?
    .to_owned();
    let credential_id = reader
        .take(192)?
        .get(..credential_len)
        .ok_or(CryptoError::Format)?
        .to_vec();
    let hmac_salt = reader.array::<32>()?;
    let rp_len = usize::from(reader.u16()?);
    if rp_len > 32 {
        return Err(CryptoError::Format);
    }
    let rp_id = std::str::from_utf8(reader.take(32)?.get(..rp_len).ok_or(CryptoError::Format)?)
        .map_err(|_| CryptoError::Format)?
        .to_owned();
    if kind == SlotKind::Fido2HmacSecret && (credential_id.is_empty() || rp_id.is_empty()) {
        return Err(CryptoError::Format);
    }
    Ok(SlotDescriptor {
        id,
        kind,
        label,
        created_unix,
        wrap_epoch,
        costs,
        salt,
        credential_id,
        hmac_salt,
        rp_id,
        require_pin: flags & 1 != 0,
        nonce,
        wrapped_key,
    })
}

fn public_crc(bytes: &[u8]) -> Result<u32> {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(bytes.get(..40).ok_or(CryptoError::Format)?);
    hasher.update(
        bytes
            .get(TABLE_OFFSET..PAYLOAD_OFFSET)
            .ok_or(CryptoError::Format)?,
    );
    Ok(hasher.finalize())
}

fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn put(output: &mut [u8], offset: usize, input: &[u8]) -> Result<()> {
    let end = offset.checked_add(input.len()).ok_or(CryptoError::Format)?;
    output
        .get_mut(offset..end)
        .ok_or(CryptoError::Format)?
        .copy_from_slice(input);
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn at(bytes: &'a [u8], cursor: usize) -> Self {
        Self { bytes, cursor }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.cursor.checked_add(length).ok_or(CryptoError::Format)?;
        let value = self
            .bytes
            .get(self.cursor..end)
            .ok_or(CryptoError::Format)?;
        self.cursor = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| CryptoError::Format)
    }

    fn u8(&mut self) -> Result<u8> {
        self.take(1)?.first().copied().ok_or(CryptoError::Format)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }
}
