// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use dolmen_crypto::UnlockedHeader;
use dolmen_format::{
    CHUNK_ID_CONTEXT, Extent, FileEnvelopeEntry, META_AEAD_CONTEXT, PackBuilder, PackKind,
    PlainChunk, PreparedChunk, SealedPack, SeekTable, SnapshotEnvelope, StorageProfile, encode_hex,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, StorageError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub version: u16,
    pub generation: u64,
    pub id: [u8; 16],
    pub created_unix: u64,
    pub epoch: u32,
    pub tags: Vec<String>,
    #[serde(default)]
    pub metadata_parts: Vec<String>,
    pub files: Vec<FileEntry>,
}

impl SnapshotManifest {
    pub fn id_hex(&self) -> String {
        encode_hex(&self.id)
    }

    pub fn file(&self, virtual_path: &str) -> Result<&FileEntry> {
        self.files
            .iter()
            .find(|file| file.path == virtual_path)
            .ok_or(StorageError::NotFound)
    }

    pub fn seek_table(&self, virtual_path: &str) -> Result<SeekTable> {
        let file = self.file(virtual_path)?;
        Ok(SeekTable::new(file.size, file.extents.clone())?)
    }

    pub fn summary(&self, manifest_path: String) -> SnapshotSummary {
        SnapshotSummary {
            id: self.id_hex(),
            generation: self.generation,
            created_unix: self.created_unix,
            epoch: self.epoch,
            tags: self.tags.clone(),
            file_count: self.files.len(),
            logical_bytes: self
                .files
                .iter()
                .fold(0_u64, |total, file| total.saturating_add(file.size)),
            manifest_path,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub modified_unix: u64,
    pub unix_mode: Option<u32>,
    pub windows_attributes: Option<u32>,
    pub extents: Vec<Extent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub id: String,
    pub generation: u64,
    pub created_unix: u64,
    pub epoch: u32,
    pub tags: Vec<String>,
    pub file_count: usize,
    pub logical_bytes: u64,
    pub manifest_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotReport {
    pub summary: SnapshotSummary,
    pub files_stat_skipped: u64,
    pub deduplicated_bytes: u64,
    pub sealed_packs: u64,
}

pub(crate) fn seal_manifest_packs(
    manifest: &SnapshotManifest,
    unlocked: &UnlockedHeader,
    profile: StorageProfile,
) -> Result<Vec<SealedPack>> {
    let serialized = Zeroizing::new(postcard::to_stdvec(manifest)?);
    let chunk_key = unlocked
        .keyring()
        .derive_subkey(manifest.epoch, CHUNK_ID_CONTEXT)?;
    let meta_key = unlocked
        .keyring()
        .derive_subkey(manifest.epoch, META_AEAD_CONTEXT)?;
    let mut packs = Vec::new();
    let mut builder = PackBuilder::new(
        PackKind::Metadata,
        profile,
        manifest.epoch,
        unlocked.header.cipher,
        *meta_key,
    )?;
    for chunk in serialized.chunks(1024 * 1024) {
        let plaintext = Zeroizing::new(chunk.to_vec());
        let id = *blake3::keyed_hash(&chunk_key, &plaintext).as_bytes();
        let prepared = PreparedChunk::prepare(PlainChunk { id, plaintext }, false)?;
        match builder.add_chunk(&prepared) {
            Ok(_) => {}
            Err(dolmen_format::FormatError::PackFull) => {
                packs.push(builder.finish()?);
                builder = PackBuilder::new(
                    PackKind::Metadata,
                    profile,
                    manifest.epoch,
                    unlocked.header.cipher,
                    *meta_key,
                )?;
                builder.add_chunk(&prepared)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    packs.push(builder.finish()?);
    Ok(packs)
}

pub(crate) fn envelope_from_manifest(
    manifest: &SnapshotManifest,
    manifest_path: String,
) -> SnapshotEnvelope {
    let mut entries: Vec<FileEnvelopeEntry> = manifest
        .files
        .iter()
        .map(|file| FileEnvelopeEntry {
            path: file.path.clone(),
            size: file.size,
            modified_unix: file.modified_unix,
            created_unix: None,
            unix_mode: file.unix_mode,
            windows_attributes: file.windows_attributes,
            mime_type: legacy_mime(&file.path).to_owned(),
            width: None,
            height: None,
            duration_ms: None,
            preview_snippet: None,
            thumbnail: None,
        })
        .collect();
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    SnapshotEnvelope {
        version: manifest.version,
        generation: manifest.generation,
        id: manifest.id,
        created_unix: manifest.created_unix,
        epoch: manifest.epoch,
        tags: manifest.tags.clone(),
        logical_bytes: entries
            .iter()
            .fold(0_u64, |total, entry| total.saturating_add(entry.size)),
        manifest_path,
        entries,
    }
}

fn legacy_mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "md" => "text/markdown",
        "txt" | "rs" | "js" | "css" | "html" | "json" | "toml" => "text/plain",
        _ => "application/octet-stream",
    }
}
