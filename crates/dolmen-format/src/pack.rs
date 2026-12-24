// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use dolmen_crypto::{FRAME_PLAINTEXT_SIZE, FRAME_TAG_SIZE, FrameCipher, open_frame, seal_frame};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::chunk::{ChunkCodec, PreparedChunk};
use crate::error::{FormatError, Result};

pub const PACK_MAGIC: &[u8; 8] = b"DLMNPK01";
pub const FOOTER_MAGIC: &[u8; 8] = b"DLMNFT01";
pub const PACK_HEADER_SIZE: usize = 16;
pub const PACK_TRAILER_SIZE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageProfile {
    SyncFolder,
    ObjectStore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PackKind {
    Data = 1,
    Metadata = 2,
    Nursery = 3,
}

impl PackKind {
    pub fn size(self, profile: StorageProfile) -> usize {
        match self {
            Self::Data => match profile {
                StorageProfile::SyncFolder => 16 * 1024 * 1024,
                StorageProfile::ObjectStore => 32 * 1024 * 1024,
            },
            Self::Metadata => 4 * 1024 * 1024,
            Self::Nursery => 1024 * 1024,
        }
    }

    fn validate_size(self, size: usize) -> Result<()> {
        let valid = match self {
            Self::Data => {
                size == self.size(StorageProfile::SyncFolder)
                    || size == self.size(StorageProfile::ObjectStore)
            }
            Self::Metadata | Self::Nursery => size == self.size(StorageProfile::SyncFolder),
        };
        if valid {
            Ok(())
        } else {
            Err(FormatError::InvalidEncoding)
        }
    }
}

impl TryFrom<u8> for PackKind {
    type Error = FormatError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Data),
            2 => Ok(Self::Metadata),
            3 => Ok(Self::Nursery),
            _ => Err(FormatError::InvalidEncoding),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackEntry {
    pub chunk_id: [u8; 32],
    pub codec: ChunkCodec,
    pub logical_length: u64,
    pub encoded_length: u64,
    pub data_offset: u64,
    pub data_length: u64,
    pub frame_plain_lengths: Vec<u32>,
    pub frame_cipher_lengths: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackFooter {
    pub version: u16,
    pub entries: Vec<PackEntry>,
}

#[derive(Debug, Clone)]
pub struct PackMetadata {
    pub kind: PackKind,
    pub epoch: u32,
    pub footer_start: usize,
    pub footer: PackFooter,
}

impl PackMetadata {
    pub fn parse(header: &[u8], footer_bytes: &[u8], pack_size: usize) -> Result<Self> {
        if header.len() != PACK_HEADER_SIZE
            || header.get(..8) != Some(PACK_MAGIC.as_slice())
            || header.get(9) != Some(&1)
            || header.get(10..12) != Some([0, 0].as_slice())
        {
            return Err(FormatError::InvalidEncoding);
        }
        let kind = PackKind::try_from(*header.get(8).ok_or(FormatError::InvalidEncoding)?)?;
        kind.validate_size(pack_size)?;
        let epoch = u32::from_le_bytes(
            header
                .get(12..16)
                .ok_or(FormatError::InvalidEncoding)?
                .try_into()
                .map_err(|_| FormatError::InvalidEncoding)?,
        );
        let footer: PackFooter = postcard::from_bytes(footer_bytes)?;
        let footer_start = pack_size
            .checked_sub(PACK_TRAILER_SIZE)
            .and_then(|value| value.checked_sub(footer_bytes.len()))
            .ok_or(FormatError::InvalidEncoding)?;
        validate_footer(kind, &footer, footer_start)?;
        Ok(Self {
            kind,
            epoch,
            footer_start,
            footer,
        })
    }

    pub fn entry(&self, chunk_id: &[u8; 32]) -> Result<&PackEntry> {
        self.footer
            .entries
            .iter()
            .find(|entry| &entry.chunk_id == chunk_id)
            .ok_or(FormatError::InvalidEncoding)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRange {
    pub pack_read_start: u64,
    pub pack_read_end: u64,
    pub first_frame: u32,
    pub frame_count: u32,
    pub plaintext_start: u64,
}

impl PackEntry {
    pub fn frame_window(&self, offset: u64, length: u64) -> Result<FrameRange> {
        let end = offset.checked_add(length).ok_or(FormatError::Range)?;
        if end > self.logical_length || (length > 0 && self.frame_plain_lengths.is_empty()) {
            return Err(FormatError::Range);
        }
        if length == 0 {
            return Ok(FrameRange {
                pack_read_start: self.data_offset,
                pack_read_end: self.data_offset,
                first_frame: 0,
                frame_count: 0,
                plaintext_start: 0,
            });
        }
        let (target_start, target_end) = if self.codec == ChunkCodec::RawFramed64K {
            (offset, end)
        } else {
            (0, self.encoded_length)
        };
        let mut plaintext_cursor = 0_u64;
        let mut pack_cursor = self.data_offset;
        let mut selected: Option<FrameRange> = None;
        for (index, plain_length) in self.frame_plain_lengths.iter().enumerate() {
            let plain_length = u64::from(*plain_length);
            let cipher_length = u64::from(
                *self
                    .frame_cipher_lengths
                    .get(index)
                    .ok_or(FormatError::InvalidEncoding)?,
            );
            let plain_end = plaintext_cursor
                .checked_add(plain_length)
                .ok_or(FormatError::Range)?;
            let pack_end = pack_cursor
                .checked_add(cipher_length)
                .ok_or(FormatError::Range)?;
            if plain_end > target_start && plaintext_cursor < target_end {
                let frame_index = u32::try_from(index).map_err(|_| FormatError::Range)?;
                if let Some(window) = &mut selected {
                    window.pack_read_end = pack_end;
                    window.frame_count = window
                        .frame_count
                        .checked_add(1)
                        .ok_or(FormatError::Range)?;
                } else {
                    selected = Some(FrameRange {
                        pack_read_start: pack_cursor,
                        pack_read_end: pack_end,
                        first_frame: frame_index,
                        frame_count: 1,
                        plaintext_start: plaintext_cursor,
                    });
                }
            }
            plaintext_cursor = plain_end;
            pack_cursor = pack_end;
        }
        selected.ok_or(FormatError::Range)
    }
}

pub struct PackBuilder {
    kind: PackKind,
    profile: StorageProfile,
    epoch: u32,
    cipher: FrameCipher,
    key: Zeroizing<[u8; 32]>,
    bytes: Vec<u8>,
    entries: Vec<PackEntry>,
}

impl PackBuilder {
    pub fn new(
        kind: PackKind,
        profile: StorageProfile,
        epoch: u32,
        cipher: FrameCipher,
        key: [u8; 32],
    ) -> Result<Self> {
        let mut bytes = vec![0_u8; PACK_HEADER_SIZE];
        bytes
            .get_mut(..8)
            .ok_or(FormatError::InvalidEncoding)?
            .copy_from_slice(PACK_MAGIC);
        let kind_byte = bytes.get_mut(8).ok_or(FormatError::InvalidEncoding)?;
        *kind_byte = kind as u8;
        let version = bytes.get_mut(9).ok_or(FormatError::InvalidEncoding)?;
        *version = 1;
        bytes
            .get_mut(12..16)
            .ok_or(FormatError::InvalidEncoding)?
            .copy_from_slice(&epoch.to_le_bytes());
        Ok(Self {
            kind,
            profile,
            epoch,
            cipher,
            key: Zeroizing::new(key),
            bytes,
            entries: Vec::new(),
        })
    }

    pub fn estimated_usage(&self) -> usize {
        self.bytes.len()
    }

    pub fn add_chunk(&mut self, chunk: &PreparedChunk) -> Result<u64> {
        if chunk.encoded.is_empty() {
            return Err(FormatError::InvalidEncoding);
        }
        let data_offset = u64::try_from(self.bytes.len()).map_err(|_| FormatError::PackFull)?;
        let mut frames = Vec::new();
        let mut frame_plain_lengths = Vec::new();
        let mut frame_cipher_lengths = Vec::new();
        let mut remaining = chunk.encoded.as_slice();
        let mut frame_index = 0_u32;
        let mut data_length = 0_u64;
        while !remaining.is_empty() {
            let take = FRAME_PLAINTEXT_SIZE.min(remaining.len());
            let (plaintext, tail) = remaining
                .split_at_checked(take)
                .ok_or(FormatError::InvalidEncoding)?;
            remaining = tail;
            let is_final = remaining.is_empty();
            let sealed = seal_frame(
                self.cipher,
                &self.key,
                self.epoch,
                &chunk.id,
                frame_index,
                is_final,
                plaintext,
            )?;
            data_length = data_length
                .checked_add(u64::try_from(sealed.len()).map_err(|_| FormatError::PackFull)?)
                .ok_or(FormatError::PackFull)?;
            frame_plain_lengths
                .push(u32::try_from(plaintext.len()).map_err(|_| FormatError::PackFull)?);
            frame_cipher_lengths
                .push(u32::try_from(sealed.len()).map_err(|_| FormatError::PackFull)?);
            frames.push(sealed);
            frame_index = frame_index.checked_add(1).ok_or(FormatError::PackFull)?;
        }
        let entry = PackEntry {
            chunk_id: chunk.id,
            codec: chunk.codec,
            logical_length: chunk.logical_length,
            encoded_length: u64::try_from(chunk.encoded.len())
                .map_err(|_| FormatError::PackFull)?,
            data_offset,
            data_length,
            frame_plain_lengths,
            frame_cipher_lengths,
        };
        let mut candidate_entries = self.entries.clone();
        candidate_entries.push(entry.clone());
        let footer = postcard::to_stdvec(&PackFooter {
            version: 1,
            entries: candidate_entries,
        })?;
        let required = self
            .bytes
            .len()
            .checked_add(usize::try_from(data_length).map_err(|_| FormatError::PackFull)?)
            .and_then(|value| value.checked_add(footer.len()))
            .and_then(|value| value.checked_add(PACK_TRAILER_SIZE))
            .ok_or(FormatError::PackFull)?;
        if required > self.kind.size(self.profile) {
            return Err(FormatError::PackFull);
        }
        for frame in frames {
            self.bytes.extend_from_slice(&frame);
        }
        self.entries.push(entry);
        Ok(data_length)
    }

    pub fn finish(self) -> Result<SealedPack> {
        let id = random_id()?;
        let path = pack_path(self.kind, &id)?;
        self.finish_with_path(path)
    }

    pub fn finish_with_path(mut self, path: String) -> Result<SealedPack> {
        if self.entries.is_empty() {
            return Err(FormatError::InvalidEncoding);
        }
        let footer = postcard::to_stdvec(&PackFooter {
            version: 1,
            entries: self.entries.clone(),
        })?;
        let footer_start = self
            .kind
            .size(self.profile)
            .checked_sub(PACK_TRAILER_SIZE)
            .and_then(|value| value.checked_sub(footer.len()))
            .ok_or(FormatError::PackFull)?;
        if self.bytes.len() > footer_start {
            return Err(FormatError::PackFull);
        }
        self.bytes.resize(footer_start, 0);
        self.bytes.extend_from_slice(&footer);
        let footer_length = u32::try_from(footer.len()).map_err(|_| FormatError::PackFull)?;
        self.bytes.extend_from_slice(&footer_length.to_le_bytes());
        self.bytes.extend_from_slice(FOOTER_MAGIC);
        if self.bytes.len() != self.kind.size(self.profile) {
            return Err(FormatError::InvalidEncoding);
        }
        Ok(SealedPack {
            path,
            kind: self.kind,
            epoch: self.epoch,
            entries: self.entries,
            bytes: self.bytes,
        })
    }
}

pub struct SealedPack {
    pub path: String,
    pub kind: PackKind,
    pub epoch: u32,
    pub entries: Vec<PackEntry>,
    pub bytes: Vec<u8>,
}

pub struct Pack {
    pub metadata: PackMetadata,
    bytes: Vec<u8>,
}

impl Pack {
    pub fn parse(bytes: Vec<u8>) -> Result<Self> {
        let header = bytes
            .get(..PACK_HEADER_SIZE)
            .ok_or(FormatError::InvalidEncoding)?;
        let trailer = bytes
            .get(
                bytes
                    .len()
                    .checked_sub(PACK_TRAILER_SIZE)
                    .ok_or(FormatError::InvalidEncoding)?..,
            )
            .ok_or(FormatError::InvalidEncoding)?;
        let footer_length = parse_trailer(trailer)?;
        let footer_start = bytes
            .len()
            .checked_sub(PACK_TRAILER_SIZE)
            .and_then(|value| value.checked_sub(footer_length))
            .ok_or(FormatError::InvalidEncoding)?;
        let footer_bytes = bytes
            .get(footer_start..bytes.len() - PACK_TRAILER_SIZE)
            .ok_or(FormatError::InvalidEncoding)?;
        let metadata = PackMetadata::parse(header, footer_bytes, bytes.len())?;
        Ok(Self { metadata, bytes })
    }

    pub fn read_chunk_range(
        &self,
        entry: &PackEntry,
        offset: u64,
        length: u64,
        key: &[u8; 32],
        cipher: FrameCipher,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let window = entry.frame_window(offset, length)?;
        let start = usize::try_from(window.pack_read_start).map_err(|_| FormatError::Range)?;
        let end = usize::try_from(window.pack_read_end).map_err(|_| FormatError::Range)?;
        let encrypted = self.bytes.get(start..end).ok_or(FormatError::Range)?;
        decrypt_window(
            self.metadata.epoch,
            entry,
            offset,
            length,
            key,
            cipher,
            encrypted,
        )
    }
}

pub fn decrypt_window(
    epoch: u32,
    entry: &PackEntry,
    offset: u64,
    length: u64,
    key: &[u8; 32],
    cipher: FrameCipher,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if length == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let window = entry.frame_window(offset, length)?;
    let expected = usize::try_from(
        window
            .pack_read_end
            .checked_sub(window.pack_read_start)
            .ok_or(FormatError::Range)?,
    )
    .map_err(|_| FormatError::Range)?;
    if encrypted.len() != expected {
        return Err(FormatError::Integrity);
    }
    let mut encoded = Zeroizing::new(Vec::new());
    let mut encrypted_cursor = 0_usize;
    let mut plaintext_cursor = window.plaintext_start;
    let target_end = offset.checked_add(length).ok_or(FormatError::Range)?;
    for relative in 0..window.frame_count {
        let index = window
            .first_frame
            .checked_add(relative)
            .ok_or(FormatError::Range)?;
        let plain_length = u64::from(
            *entry
                .frame_plain_lengths
                .get(usize::try_from(index).map_err(|_| FormatError::Range)?)
                .ok_or(FormatError::Range)?,
        );
        let cipher_length = usize::try_from(
            *entry
                .frame_cipher_lengths
                .get(usize::try_from(index).map_err(|_| FormatError::Range)?)
                .ok_or(FormatError::Range)?,
        )
        .map_err(|_| FormatError::Range)?;
        let encrypted_end = encrypted_cursor
            .checked_add(cipher_length)
            .ok_or(FormatError::Range)?;
        let ciphertext = encrypted
            .get(encrypted_cursor..encrypted_end)
            .ok_or(FormatError::Integrity)?;
        let is_final = usize::try_from(index + 1).ok() == Some(entry.frame_plain_lengths.len());
        let plaintext = open_frame(
            cipher,
            key,
            epoch,
            &entry.chunk_id,
            index,
            is_final,
            ciphertext,
        )?;
        if u64::try_from(plaintext.len()).ok() != Some(plain_length) {
            return Err(FormatError::Integrity);
        }
        if entry.codec == ChunkCodec::ZstdFramed64K {
            encoded.extend_from_slice(&plaintext);
        } else {
            let plain_end = plaintext_cursor
                .checked_add(plain_length)
                .ok_or(FormatError::Range)?;
            let intersection_start = offset.max(plaintext_cursor);
            let intersection_end = target_end.min(plain_end);
            if intersection_start < intersection_end {
                let from = usize::try_from(intersection_start - plaintext_cursor)
                    .map_err(|_| FormatError::Range)?;
                let to = usize::try_from(intersection_end - plaintext_cursor)
                    .map_err(|_| FormatError::Range)?;
                encoded.extend_from_slice(plaintext.get(from..to).ok_or(FormatError::Range)?);
            }
        }
        plaintext_cursor = plaintext_cursor
            .checked_add(plain_length)
            .ok_or(FormatError::Range)?;
        encrypted_cursor = encrypted_end;
    }
    if entry.codec == ChunkCodec::ZstdFramed64K {
        let capacity = usize::try_from(entry.logical_length).map_err(|_| FormatError::Range)?;
        let decoded = Zeroizing::new(
            zstd::bulk::decompress(&encoded, capacity).map_err(|_| FormatError::Integrity)?,
        );
        if u64::try_from(decoded.len()).ok() != Some(entry.logical_length) {
            return Err(FormatError::Integrity);
        }
        let start = usize::try_from(offset).map_err(|_| FormatError::Range)?;
        let end = usize::try_from(target_end).map_err(|_| FormatError::Range)?;
        return Ok(Zeroizing::new(
            decoded.get(start..end).ok_or(FormatError::Range)?.to_vec(),
        ));
    }
    if u64::try_from(encoded.len()).ok() != Some(length) {
        return Err(FormatError::Integrity);
    }
    Ok(encoded)
}

pub fn parse_trailer(trailer: &[u8]) -> Result<usize> {
    if trailer.len() != PACK_TRAILER_SIZE || trailer.get(4..12) != Some(FOOTER_MAGIC.as_slice()) {
        return Err(FormatError::InvalidEncoding);
    }
    let length = u32::from_le_bytes(
        trailer
            .get(..4)
            .ok_or(FormatError::InvalidEncoding)?
            .try_into()
            .map_err(|_| FormatError::InvalidEncoding)?,
    );
    usize::try_from(length).map_err(|_| FormatError::InvalidEncoding)
}

fn validate_footer(kind: PackKind, footer: &PackFooter, footer_start: usize) -> Result<()> {
    if footer.version != 1 || footer.entries.is_empty() {
        return Err(FormatError::InvalidEncoding);
    }
    let mut previous_end = PACK_HEADER_SIZE as u64;
    for entry in &footer.entries {
        if entry.chunk_id == [0_u8; 32]
            || entry.logical_length == 0
            || entry.encoded_length == 0
            || entry.data_offset != previous_end
            || entry.frame_plain_lengths.is_empty()
            || entry.frame_plain_lengths.len() != entry.frame_cipher_lengths.len()
            || (entry.codec == ChunkCodec::RawFramed64K
                && entry.logical_length != entry.encoded_length)
        {
            return Err(FormatError::InvalidEncoding);
        }
        let mut plain_sum = 0_u64;
        let mut cipher_sum = 0_u64;
        let count = entry.frame_plain_lengths.len();
        for (index, plain) in entry.frame_plain_lengths.iter().enumerate() {
            let plain = usize::try_from(*plain).map_err(|_| FormatError::InvalidEncoding)?;
            let cipher = usize::try_from(
                *entry
                    .frame_cipher_lengths
                    .get(index)
                    .ok_or(FormatError::InvalidEncoding)?,
            )
            .map_err(|_| FormatError::InvalidEncoding)?;
            if plain == 0
                || plain > FRAME_PLAINTEXT_SIZE
                || (index + 1 < count && plain != FRAME_PLAINTEXT_SIZE)
                || cipher != plain + FRAME_TAG_SIZE
            {
                return Err(FormatError::InvalidEncoding);
            }
            plain_sum = plain_sum
                .checked_add(u64::try_from(plain).map_err(|_| FormatError::InvalidEncoding)?)
                .ok_or(FormatError::InvalidEncoding)?;
            cipher_sum = cipher_sum
                .checked_add(u64::try_from(cipher).map_err(|_| FormatError::InvalidEncoding)?)
                .ok_or(FormatError::InvalidEncoding)?;
        }
        if plain_sum != entry.encoded_length || cipher_sum != entry.data_length {
            return Err(FormatError::InvalidEncoding);
        }
        previous_end = entry
            .data_offset
            .checked_add(entry.data_length)
            .ok_or(FormatError::InvalidEncoding)?;
        if previous_end > u64::try_from(footer_start).map_err(|_| FormatError::InvalidEncoding)? {
            return Err(FormatError::InvalidEncoding);
        }
        if kind == PackKind::Metadata
            && entry.codec == ChunkCodec::RawFramed64K
            && entry.logical_length
                > u64::try_from(footer_start).map_err(|_| FormatError::InvalidEncoding)?
        {
            return Err(FormatError::InvalidEncoding);
        }
    }
    Ok(())
}

pub fn pack_path(kind: PackKind, id: &[u8; 16]) -> Result<String> {
    let hex = encode_hex(id);
    let name = format!("{hex}.pack");
    match kind {
        PackKind::Data => {
            let shard = hex.get(..2).ok_or(FormatError::InvalidEncoding)?;
            Ok(format!("data/{shard}/{name}"))
        }
        PackKind::Metadata => {
            let shard = hex.get(..2).ok_or(FormatError::InvalidEncoding)?;
            Ok(format!("meta/{shard}/{name}"))
        }
        PackKind::Nursery => Ok(format!("nursery/{name}")),
    }
}

pub fn random_id() -> Result<[u8; 16]> {
    let mut id = [0_u8; 16];
    getrandom::fill(&mut id)?;
    Ok(id)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 15);
        if let Some(character) = HEX.get(high) {
            output.push(char::from(*character));
        }
        if let Some(character) = HEX.get(low) {
            output.push(char::from(*character));
        }
    }
    output
}
