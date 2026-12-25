// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use dolmen_crypto::{EpochKeyring, FRAME_PLAINTEXT_SIZE, FrameCipher, open_frame, seal_frame};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::chunk::CHUNK_ID_CONTEXT;
use crate::error::{FormatError, Result};
use crate::pack::encode_hex;

pub const CATALOG_AEAD_CONTEXT: &str = "dolmen.v1.catalog-aead";
pub const MAX_THUMBNAIL_BYTES: usize = 16_384;
pub const MAX_INLINE_THUMBNAIL_BYTES: usize = 384 * 1024;
const CONTAINER_HEADER: usize = 16;
const CONTAINER_TRAILER: usize = 12;
const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;
const TIERS: [usize; 4] = [64 * 1024, 256 * 1024, 1024 * 1024, 4 * 1024 * 1024];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThumbnailFormat {
    Bmp,
    Png,
    Jpeg,
}

impl Zeroize for ThumbnailFormat {
    fn zeroize(&mut self) {
        *self = Self::Bmp;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ThumbnailBlob {
    pub format: ThumbnailFormat,
    pub width: u16,
    pub height: u16,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FileEnvelopeEntry {
    pub path: String,
    pub size: u64,
    pub modified_unix: u64,
    pub created_unix: Option<u64>,
    pub unix_mode: Option<u32>,
    pub windows_attributes: Option<u32>,
    pub mime_type: String,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub duration_ms: Option<u64>,
    pub preview_snippet: Option<String>,
    pub thumbnail: Option<ThumbnailBlob>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SnapshotEnvelope {
    pub version: u16,
    pub generation: u64,
    pub id: [u8; 16],
    pub created_unix: u64,
    pub epoch: u32,
    pub tags: Vec<String>,
    pub logical_bytes: u64,
    pub manifest_path: String,
    pub entries: Vec<FileEnvelopeEntry>,
}

impl SnapshotEnvelope {
    pub fn id_hex(&self) -> String {
        encode_hex(&self.id)
    }

    pub fn entry(&self, path: &str) -> Option<&FileEnvelopeEntry> {
        self.entries
            .binary_search_by(|entry| entry.path.as_str().cmp(path))
            .ok()
            .and_then(|index| self.entries.get(index))
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 || self.manifest_path.is_empty() {
            return Err(FormatError::InvalidEncoding);
        }
        let mut previous = "";
        let mut thumbnail_bytes = 0_usize;
        let mut logical_bytes = 0_u64;
        for entry in &self.entries {
            if entry.path.is_empty()
                || entry.path.as_str() <= previous
                || entry.mime_type.len() > 128
                || entry
                    .preview_snippet
                    .as_ref()
                    .is_some_and(|text| text.len() > 256)
            {
                return Err(FormatError::InvalidEncoding);
            }
            if let Some(thumbnail) = &entry.thumbnail {
                if thumbnail.bytes.len() > MAX_THUMBNAIL_BYTES
                    || thumbnail.width == 0
                    || thumbnail.height == 0
                    || thumbnail.width > 160
                    || thumbnail.height > 160
                {
                    return Err(FormatError::InvalidEncoding);
                }
                thumbnail_bytes = thumbnail_bytes
                    .checked_add(thumbnail.bytes.len())
                    .ok_or(FormatError::InvalidEncoding)?;
            }
            logical_bytes = logical_bytes.saturating_add(entry.size);
            previous = &entry.path;
        }
        if thumbnail_bytes > MAX_INLINE_THUMBNAIL_BYTES || logical_bytes != self.logical_bytes {
            return Err(FormatError::InvalidEncoding);
        }
        Ok(())
    }
}

pub struct SealedEnvelope {
    pub path: String,
    pub bytes: Vec<u8>,
}

pub fn catalog_path(id: &[u8; 16]) -> Result<String> {
    let hex = encode_hex(id);
    let shard = hex.get(..2).ok_or(FormatError::InvalidEncoding)?;
    Ok(format!("catalog/{shard}/{hex}.env"))
}

pub fn seal_envelope(
    envelope: &SnapshotEnvelope,
    keyring: &EpochKeyring,
    cipher: FrameCipher,
) -> Result<SealedEnvelope> {
    envelope.validate()?;
    let epoch = envelope.epoch;
    let plaintext = Zeroizing::new(postcard::to_stdvec(envelope)?);
    let chunk_key = keyring.derive_subkey(epoch, CHUNK_ID_CONTEXT)?;
    let chunk_id = *blake3::keyed_hash(&chunk_key, &envelope.id).as_bytes();
    let key = keyring.derive_subkey(epoch, CATALOG_AEAD_CONTEXT)?;
    let compressed = Zeroizing::new(
        zstd::bulk::compress(plaintext.as_slice(), 3).map_err(|_| FormatError::Compression)?,
    );
    let mut encrypted = Vec::new();
    let frame_count = compressed.len().div_ceil(FRAME_PLAINTEXT_SIZE);
    for (index, chunk) in compressed.chunks(FRAME_PLAINTEXT_SIZE).enumerate() {
        let is_final = index + 1 == frame_count;
        let index = u32::try_from(index).map_err(|_| FormatError::InvalidEncoding)?;
        encrypted.extend_from_slice(&seal_frame(
            cipher, &key, epoch, &chunk_id, index, is_final, chunk,
        )?);
    }
    let required = CONTAINER_HEADER
        .checked_add(encrypted.len())
        .and_then(|size| size.checked_add(CONTAINER_TRAILER))
        .ok_or(FormatError::InvalidEncoding)?;
    let tier = TIERS
        .iter()
        .copied()
        .find(|tier| required <= *tier)
        .ok_or(FormatError::InvalidEncoding)?;
    let mut bytes = Vec::with_capacity(tier);
    bytes.extend_from_slice(b"DLMNEV01");
    bytes.push(1);
    bytes.extend_from_slice(&[0, 0, 0]);
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.extend_from_slice(&encrypted);
    bytes.resize(tier - CONTAINER_TRAILER, 0);
    let payload_len = u32::try_from(encrypted.len()).map_err(|_| FormatError::InvalidEncoding)?;
    let frame_count = u32::try_from(frame_count).map_err(|_| FormatError::InvalidEncoding)?;
    bytes.extend_from_slice(&payload_len.to_le_bytes());
    bytes.extend_from_slice(&frame_count.to_le_bytes());
    bytes.extend_from_slice(b"DLME");
    Ok(SealedEnvelope {
        path: catalog_path(&envelope.id)?,
        bytes,
    })
}

pub fn open_envelope(
    bytes: &[u8],
    id: &[u8; 16],
    keyring: &EpochKeyring,
    cipher: FrameCipher,
) -> Result<SnapshotEnvelope> {
    if !TIERS.contains(&bytes.len())
        || bytes.get(..8) != Some(b"DLMNEV01".as_slice())
        || bytes.get(8) != Some(&1)
        || bytes.get(9..12) != Some([0, 0, 0].as_slice())
    {
        return Err(FormatError::InvalidEncoding);
    }
    let epoch = u32::from_le_bytes(
        bytes
            .get(12..16)
            .ok_or(FormatError::InvalidEncoding)?
            .try_into()
            .map_err(|_| FormatError::InvalidEncoding)?,
    );
    let trailer_start = bytes
        .len()
        .checked_sub(CONTAINER_TRAILER)
        .ok_or(FormatError::InvalidEncoding)?;
    let payload_len = usize::try_from(u32::from_le_bytes(
        bytes
            .get(trailer_start..trailer_start + 4)
            .ok_or(FormatError::InvalidEncoding)?
            .try_into()
            .map_err(|_| FormatError::InvalidEncoding)?,
    ))
    .map_err(|_| FormatError::InvalidEncoding)?;
    let frame_count = usize::try_from(u32::from_le_bytes(
        bytes
            .get(trailer_start + 4..trailer_start + 8)
            .ok_or(FormatError::InvalidEncoding)?
            .try_into()
            .map_err(|_| FormatError::InvalidEncoding)?,
    ))
    .map_err(|_| FormatError::InvalidEncoding)?;
    if frame_count == 0 || bytes.get(trailer_start + 8..) != Some(b"DLME".as_slice()) {
        return Err(FormatError::InvalidEncoding);
    }
    let payload_end = CONTAINER_HEADER
        .checked_add(payload_len)
        .ok_or(FormatError::InvalidEncoding)?;
    let encrypted = bytes
        .get(CONTAINER_HEADER..payload_end)
        .ok_or(FormatError::InvalidEncoding)?;
    if payload_end > trailer_start
        || !bytes
            .get(payload_end..trailer_start)
            .ok_or(FormatError::InvalidEncoding)?
            .iter()
            .all(|byte| *byte == 0)
    {
        return Err(FormatError::InvalidEncoding);
    }
    let chunk_key = keyring.derive_subkey(epoch, CHUNK_ID_CONTEXT)?;
    let chunk_id = *blake3::keyed_hash(&chunk_key, id).as_bytes();
    let key = keyring.derive_subkey(epoch, CATALOG_AEAD_CONTEXT)?;
    let mut compressed = Zeroizing::new(Vec::new());
    let mut cursor = 0_usize;
    for index in 0..frame_count {
        let is_final = index + 1 == frame_count;
        let remaining = encrypted
            .len()
            .checked_sub(cursor)
            .ok_or(FormatError::Integrity)?;
        let cipher_len = if is_final {
            remaining
        } else {
            FRAME_PLAINTEXT_SIZE + 16
        };
        if cipher_len <= 16 || (!is_final && cipher_len != FRAME_PLAINTEXT_SIZE + 16) {
            return Err(FormatError::Integrity);
        }
        let end = cursor
            .checked_add(cipher_len)
            .ok_or(FormatError::Integrity)?;
        let ciphertext = encrypted.get(cursor..end).ok_or(FormatError::Integrity)?;
        let index = u32::try_from(index).map_err(|_| FormatError::Integrity)?;
        let plaintext = open_frame(cipher, &key, epoch, &chunk_id, index, is_final, ciphertext)?;
        compressed.extend_from_slice(&plaintext);
        cursor = end;
    }
    if cursor != encrypted.len() {
        return Err(FormatError::Integrity);
    }
    let serialized = Zeroizing::new(
        zstd::bulk::decompress(&compressed, MAX_ENVELOPE_BYTES * 4)
            .map_err(|_| FormatError::Integrity)?,
    );
    let envelope: SnapshotEnvelope = postcard::from_bytes(&serialized)?;
    if envelope.epoch != epoch || &envelope.id != id {
        return Err(FormatError::Integrity);
    }
    envelope.validate()?;
    Ok(envelope)
}
