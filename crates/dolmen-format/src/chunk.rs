// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::io::Read;
use std::path::Path;

use fastcdc::v2020::{Normalization, StreamCDC};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{FormatError, Result};

pub const MIN_CHUNK_SIZE: usize = 512 * 1024;
pub const AVG_CHUNK_SIZE: usize = 2 * 1024 * 1024;
pub const MAX_CHUNK_SIZE: usize = 8 * 1024 * 1024;
pub const CHUNK_ID_CONTEXT: &str = "dolmen.v1.chunk-id-mac";
pub const FASTCDC_SEED_CONTEXT: &str = "dolmen.v1.fastcdc-seed";
pub const DATA_AEAD_CONTEXT: &str = "dolmen.v1.data-aead";
pub const META_AEAD_CONTEXT: &str = "dolmen.v1.meta-aead";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ChunkCodec {
    RawFramed64K = 1,
    ZstdFramed64K = 2,
}

pub struct PlainChunk {
    pub id: [u8; 32],
    pub plaintext: Zeroizing<Vec<u8>>,
}

pub struct PreparedChunk {
    pub id: [u8; 32],
    pub codec: ChunkCodec,
    pub logical_length: u64,
    pub encoded: Zeroizing<Vec<u8>>,
}

impl PreparedChunk {
    pub fn prepare(chunk: PlainChunk, media: bool) -> Result<Self> {
        let logical_length =
            u64::try_from(chunk.plaintext.len()).map_err(|_| FormatError::InvalidEncoding)?;
        if chunk.plaintext.is_empty() {
            return Err(FormatError::InvalidEncoding);
        }
        if media || should_bypass_compression(&chunk.plaintext)? {
            return Ok(Self {
                id: chunk.id,
                codec: ChunkCodec::RawFramed64K,
                logical_length,
                encoded: chunk.plaintext,
            });
        }
        let compressed = Zeroizing::new(
            zstd::bulk::compress(&chunk.plaintext, 3).map_err(|_| FormatError::Compression)?,
        );
        if compressed.len() >= chunk.plaintext.len() {
            return Ok(Self {
                id: chunk.id,
                codec: ChunkCodec::RawFramed64K,
                logical_length,
                encoded: chunk.plaintext,
            });
        }
        Ok(Self {
            id: chunk.id,
            codec: ChunkCodec::ZstdFramed64K,
            logical_length,
            encoded: compressed,
        })
    }

    pub fn from_encoded(
        id: [u8; 32],
        codec: ChunkCodec,
        logical_length: u64,
        encoded: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        if encoded.is_empty()
            || (codec == ChunkCodec::RawFramed64K
                && u64::try_from(encoded.len()).ok() != Some(logical_length))
        {
            return Err(FormatError::InvalidEncoding);
        }
        Ok(Self {
            id,
            codec,
            logical_length,
            encoded,
        })
    }
}

pub struct Chunker<R: Read> {
    inner: StreamCDC<R>,
    chunk_key: Zeroizing<[u8; 32]>,
}

impl<R: Read> Chunker<R> {
    pub fn new(reader: R, chunk_key: [u8; 32], fastcdc_seed: [u8; 32]) -> Result<Self> {
        let seed_bytes = fastcdc_seed.get(..8).ok_or(FormatError::InvalidEncoding)?;
        let seed = u64::from_le_bytes(
            seed_bytes
                .try_into()
                .map_err(|_| FormatError::InvalidEncoding)?,
        );
        let inner = StreamCDC::with_level_and_seed(
            reader,
            MIN_CHUNK_SIZE,
            AVG_CHUNK_SIZE,
            MAX_CHUNK_SIZE,
            Normalization::Level1,
            seed,
        );
        Ok(Self {
            inner,
            chunk_key: Zeroizing::new(chunk_key),
        })
    }
}

impl<R: Read> Iterator for Chunker<R> {
    type Item = Result<PlainChunk>;

    fn next(&mut self) -> Option<Self::Item> {
        let result = self.inner.next()?;
        Some(result.map_err(|_| FormatError::Chunking).map(|chunk| {
            let plaintext = Zeroizing::new(chunk.data);
            let id = *blake3::keyed_hash(&self.chunk_key, &plaintext).as_bytes();
            PlainChunk { id, plaintext }
        }))
    }
}

pub fn is_media_path(path: &Path) -> bool {
    const MEDIA: &[&str] = &[
        "mp4", "mkv", "mov", "webm", "avi", "m4v", "mp3", "flac", "jpg", "heic", "zip", "7z", "gz",
        "zst",
    ];
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|extension| MEDIA.contains(&extension.as_str()))
}

fn should_bypass_compression(plaintext: &[u8]) -> Result<bool> {
    let sample = plaintext
        .get(..4096.min(plaintext.len()))
        .ok_or(FormatError::InvalidEncoding)?;
    if sample.len() < 64 {
        return Ok(false);
    }
    let compressed = zstd::bulk::compress(sample, 3).map_err(|_| FormatError::Compression)?;
    Ok(compressed.len().saturating_mul(100) >= sample.len().saturating_mul(95))
}
