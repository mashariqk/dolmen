// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::sync::Arc;

use dolmen_crypto::{EpochKeyring, FrameCipher, open_frame};
use dolmen_format::{
    ChunkCodec, DATA_AEAD_CONTEXT, ExtentSlice, META_AEAD_CONTEXT, Pack, PackEntry, PackMetadata,
    SnapshotEnvelope, encode_hex, parse_trailer,
};
use moka::future::Cache;
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

use crate::cache_index::EncryptedIndex;
use crate::error::{Result, StorageError};
use crate::manifest::{SnapshotManifest, SnapshotSummary, envelope_from_manifest};
use crate::transport::Repository;

const FRAME_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const PREFETCH_WINDOW: u64 = 4 * 1024 * 1024;

struct DecryptWindow<'a> {
    epoch: u32,
    entry: &'a PackEntry,
    offset: u64,
    length: u64,
    key: &'a [u8; 32],
    encrypted: &'a [u8],
    pack_path: &'a str,
}

#[derive(Default)]
struct SequentialState {
    path: Option<String>,
    last_end: Option<u64>,
    streak: u8,
    next_prefetch: u64,
}

#[derive(Clone)]
pub struct RepositoryReader {
    repository: Arc<Repository>,
    keyring: Arc<RwLock<Option<EpochKeyring>>>,
    cipher: FrameCipher,
    frames: Cache<String, Arc<Zeroizing<Vec<u8>>>>,
    footers: Cache<String, Arc<PackMetadata>>,
    sequential: Arc<Mutex<SequentialState>>,
    prefetch: Arc<Mutex<JoinSet<()>>>,
    index: Arc<std::sync::RwLock<Option<Arc<EncryptedIndex>>>>,
}

impl RepositoryReader {
    pub fn new(repository: Arc<Repository>, keyring: EpochKeyring, cipher: FrameCipher) -> Self {
        let frames = Cache::builder()
            .max_capacity(FRAME_CACHE_BYTES)
            .weigher(|_, value: &Arc<Zeroizing<Vec<u8>>>| {
                u32::try_from(value.len()).unwrap_or(u32::MAX)
            })
            .build();
        let footers = Cache::builder()
            .max_capacity(16 * 1024 * 1024)
            .weigher(|_, value: &Arc<PackMetadata>| {
                value
                    .footer
                    .entries
                    .len()
                    .saturating_mul(512)
                    .saturating_add(1024)
                    .try_into()
                    .unwrap_or(u32::MAX)
            })
            .build();
        Self {
            repository,
            keyring: Arc::new(RwLock::new(Some(keyring))),
            cipher,
            frames,
            footers,
            sequential: Arc::new(Mutex::new(SequentialState::default())),
            prefetch: Arc::new(Mutex::new(JoinSet::new())),
            index: Arc::new(std::sync::RwLock::new(None)),
        }
    }

    pub fn with_index(self, index: Arc<EncryptedIndex>) -> Self {
        if let Ok(mut slot) = self.index.write() {
            *slot = Some(index);
        }
        self
    }

    fn index(&self) -> Option<Arc<EncryptedIndex>> {
        self.index.read().ok().and_then(|index| index.clone())
    }

    pub fn repository(&self) -> &Arc<Repository> {
        &self.repository
    }

    pub fn fork(&self) -> Self {
        let mut fork = self.clone();
        fork.sequential = Arc::new(Mutex::new(SequentialState::default()));
        fork
    }

    pub async fn invalidate(&self) {
        self.prefetch.lock().await.abort_all();
        drop(self.keyring.write().await.take());
        if let Ok(mut slot) = self.index.write() {
            drop(slot.take());
        }
        self.frames.invalidate_all();
        self.footers.invalidate_all();
        self.frames.run_pending_tasks().await;
        self.footers.run_pending_tasks().await;
        let mut sequential = self.sequential.lock().await;
        *sequential = SequentialState::default();
    }

    async fn derive_key(&self, epoch: u32, context: &'static str) -> Result<Zeroizing<[u8; 32]>> {
        self.keyring
            .read()
            .await
            .as_ref()
            .ok_or(StorageError::Integrity)?
            .derive_subkey(epoch, context)
            .map_err(Into::into)
    }

    pub async fn load_manifest(&self, path: &str) -> Result<SnapshotManifest> {
        let bytes = self.repository.read_whole(path, 4 * 1024 * 1024).await?;
        let pack = Pack::parse(bytes)?;
        if pack.metadata.footer.entries.is_empty() {
            return Err(StorageError::Integrity);
        }
        let key = self
            .derive_key(pack.metadata.epoch, META_AEAD_CONTEXT)
            .await?;
        let mut plaintext = Zeroizing::new(Vec::new());
        for entry in &pack.metadata.footer.entries {
            let chunk = pack.read_chunk_range(entry, 0, entry.logical_length, &key, self.cipher)?;
            plaintext.extend_from_slice(&chunk);
        }
        let mut manifest: SnapshotManifest = postcard::from_bytes(&plaintext)?;
        if manifest.version != 1 || manifest.epoch != pack.metadata.epoch {
            return Err(StorageError::Integrity);
        }
        if manifest.metadata_parts.is_empty() {
            manifest.metadata_parts = vec![path.to_owned()];
        }
        for file in &manifest.files {
            dolmen_format::SeekTable::new(file.size, file.extents.clone())?;
        }
        Ok(manifest)
    }

    pub async fn list_snapshots(&self, tag: Option<&str>) -> Result<Vec<SnapshotSummary>> {
        let mut catalog_paths = self.repository.list("catalog/").await?;
        catalog_paths.sort();
        let mut latest: std::collections::BTreeMap<String, (u64, SnapshotSummary)> =
            std::collections::BTreeMap::new();
        if catalog_paths.is_empty() {
            let mut paths = self.repository.list("meta/").await?;
            paths.sort();
            for path in paths {
                let manifest = self.load_manifest(&path).await?;
                if tag.is_some_and(|tag| !manifest.tags.iter().any(|candidate| candidate == tag)) {
                    continue;
                }
                let summary = manifest.summary(path.clone());
                let id = manifest.id_hex();
                if latest.get(&id).is_none_or(|(generation, existing)| {
                    manifest.generation > *generation
                        || (manifest.generation == *generation && path > existing.manifest_path)
                }) {
                    latest.insert(id, (manifest.generation, summary));
                }
            }
        } else {
            for path in catalog_paths {
                let envelope = self.load_envelope(&path).await?;
                if tag.is_some_and(|tag| !envelope.tags.iter().any(|candidate| candidate == tag)) {
                    continue;
                }
                let summary = Self::envelope_summary(&envelope);
                let id = envelope.id_hex();
                if latest.get(&id).is_none_or(|(generation, existing)| {
                    envelope.generation > *generation
                        || (envelope.generation == *generation
                            && envelope.manifest_path > existing.manifest_path)
                }) {
                    latest.insert(id, (envelope.generation, summary));
                }
            }
        }
        let mut summaries: Vec<_> = latest.into_values().map(|(_, summary)| summary).collect();
        summaries.sort_by(|left, right| {
            right
                .created_unix
                .cmp(&left.created_unix)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(summaries)
    }

    pub async fn list_envelopes(&self, tag: Option<&str>) -> Result<Vec<SnapshotEnvelope>> {
        let mut paths = self.repository.list("catalog/").await?;
        paths.sort();
        let mut envelopes = Vec::new();
        if paths.is_empty() {
            let mut manifests = self.repository.list("meta/").await?;
            manifests.sort();
            for path in manifests {
                let manifest = self.load_manifest(&path).await?;
                envelopes.push(envelope_from_manifest(&manifest, path));
            }
        } else {
            for path in paths {
                envelopes.push(self.load_envelope(&path).await?);
            }
        }
        envelopes.retain(|envelope| {
            tag.is_none_or(|tag| envelope.tags.iter().any(|candidate| candidate == tag))
        });
        envelopes.sort_by(|left, right| {
            right
                .created_unix
                .cmp(&left.created_unix)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(envelopes)
    }

    pub async fn load_envelope(&self, path: &str) -> Result<SnapshotEnvelope> {
        let id = Self::envelope_id(path)?;
        if let Some(index) = self.index()
            && let Some(envelope) = index.lookup_envelope(&id, path)?
        {
            return Ok(envelope);
        }
        let bytes = self.repository.read_whole(path, 4 * 1024 * 1024).await?;
        let keyring_guard = self.keyring.read().await;
        let envelope = dolmen_format::open_envelope(
            &bytes,
            &id,
            keyring_guard.as_ref().ok_or(StorageError::Integrity)?,
            self.cipher,
        )?;
        drop(keyring_guard);
        if let Some(index) = self.index() {
            index.store_envelope(&envelope)?;
        }
        Ok(envelope)
    }

    pub async fn find_envelope(&self, id: &str) -> Result<SnapshotEnvelope> {
        let id = Self::decode_snapshot_id(id)?;
        let path = dolmen_format::catalog_path(&id)?;
        if self.repository.exists(&path).await? {
            return self.load_envelope(&path).await;
        }
        let (manifest, manifest_path) = self.find_snapshot(&encode_hex(&id)).await?;
        Ok(envelope_from_manifest(&manifest, manifest_path))
    }

    fn envelope_summary(envelope: &SnapshotEnvelope) -> SnapshotSummary {
        SnapshotSummary {
            id: envelope.id_hex(),
            generation: envelope.generation,
            created_unix: envelope.created_unix,
            epoch: envelope.epoch,
            tags: envelope.tags.clone(),
            file_count: envelope.entries.len(),
            logical_bytes: envelope.logical_bytes,
            manifest_path: envelope.manifest_path.clone(),
        }
    }

    fn envelope_id(path: &str) -> Result<[u8; 16]> {
        let name = path
            .rsplit('/')
            .next()
            .and_then(|name| name.strip_suffix(".env"))
            .ok_or(StorageError::InvalidRequest)?;
        Self::decode_snapshot_id(name)
    }

    fn decode_snapshot_id(value: &str) -> Result<[u8; 16]> {
        if value.len() != 32 {
            return Err(StorageError::NotFound);
        }
        let mut id = [0_u8; 16];
        for (index, byte) in id.iter_mut().enumerate() {
            let start = index.checked_mul(2).ok_or(StorageError::InvalidRequest)?;
            let end = start.checked_add(2).ok_or(StorageError::InvalidRequest)?;
            let pair = value.get(start..end).ok_or(StorageError::NotFound)?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| StorageError::NotFound)?;
        }
        Ok(id)
    }

    pub async fn find_snapshot(&self, id: &str) -> Result<(SnapshotManifest, String)> {
        if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(StorageError::NotFound);
        }
        let mut paths = self.repository.list("meta/").await?;
        paths.sort();
        let mut latest = None;
        for path in paths {
            let manifest = self.load_manifest(&path).await?;
            if manifest.id_hex().eq_ignore_ascii_case(id)
                && latest.as_ref().is_none_or(
                    |(generation, existing_path, _): &(u64, String, SnapshotManifest)| {
                        manifest.generation > *generation
                            || (manifest.generation == *generation && path > *existing_path)
                    },
                )
            {
                latest = Some((manifest.generation, path, manifest));
            }
        }
        latest
            .map(|(_, path, manifest)| (manifest, path))
            .ok_or(StorageError::NotFound)
    }

    pub async fn read_file_range(
        &self,
        manifest: &SnapshotManifest,
        virtual_path: &str,
        offset: u64,
        length: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let result = self
            .read_file_range_inner(manifest, virtual_path, offset, length)
            .await?;
        self.track_sequential(manifest.clone(), virtual_path.to_owned(), offset, length)
            .await;
        Ok(result)
    }

    async fn read_file_range_inner(
        &self,
        manifest: &SnapshotManifest,
        virtual_path: &str,
        offset: u64,
        length: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let table = manifest.seek_table(virtual_path)?;
        let slices = table.locate(offset, length)?;
        let mut output = Zeroizing::new(Vec::with_capacity(
            usize::try_from(length).map_err(|_| StorageError::InvalidRequest)?,
        ));
        for slice in slices {
            let decoded = self.read_extent(&slice).await?;
            output.extend_from_slice(&decoded);
        }
        if u64::try_from(output.len()).ok() != Some(length) {
            return Err(StorageError::Integrity);
        }
        Ok(output)
    }

    async fn read_extent(&self, slice: &ExtentSlice) -> Result<Zeroizing<Vec<u8>>> {
        let metadata = self.pack_metadata(&slice.pack_path).await?;
        let entry = metadata.entry(&slice.chunk_id)?;
        if entry.codec != slice.codec {
            return Err(StorageError::Integrity);
        }
        let window = entry.frame_window(slice.chunk_offset, slice.length)?;
        let encrypted = self
            .repository
            .read_exact(
                &slice.pack_path,
                window.pack_read_start,
                window.pack_read_end,
            )
            .await?;
        if metadata.kind != dolmen_format::PackKind::Metadata {
            let size = u64::try_from(metadata.kind.size(self.repository.descriptor().profile))
                .map_err(|_| StorageError::InvalidRequest)?;
            self.repository
                .mark_hydrated(&slice.pack_path, size)
                .await?;
        }
        let context = if metadata.kind == dolmen_format::PackKind::Metadata {
            META_AEAD_CONTEXT
        } else {
            DATA_AEAD_CONTEXT
        };
        let key = self.derive_key(metadata.epoch, context).await?;
        self.decrypt_window(DecryptWindow {
            epoch: metadata.epoch,
            entry,
            offset: slice.chunk_offset,
            length: slice.length,
            key: &key,
            encrypted: &encrypted,
            pack_path: &slice.pack_path,
        })
        .await
    }

    async fn decrypt_window(&self, request: DecryptWindow<'_>) -> Result<Zeroizing<Vec<u8>>> {
        let DecryptWindow {
            epoch,
            entry,
            offset,
            length,
            key,
            encrypted,
            pack_path,
        } = request;
        if length == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let window = entry.frame_window(offset, length)?;
        let mut encoded = Zeroizing::new(Vec::new());
        let mut encrypted_cursor = 0_usize;
        let mut plaintext_cursor = window.plaintext_start;
        let target_end = offset
            .checked_add(length)
            .ok_or(StorageError::InvalidRequest)?;
        for relative in 0..window.frame_count {
            let index = window
                .first_frame
                .checked_add(relative)
                .ok_or(StorageError::Integrity)?;
            let entry_index = usize::try_from(index).map_err(|_| StorageError::Integrity)?;
            let plain_length = u64::from(
                *entry
                    .frame_plain_lengths
                    .get(entry_index)
                    .ok_or(StorageError::Integrity)?,
            );
            let cipher_length = usize::try_from(
                *entry
                    .frame_cipher_lengths
                    .get(entry_index)
                    .ok_or(StorageError::Integrity)?,
            )
            .map_err(|_| StorageError::Integrity)?;
            let encrypted_end = encrypted_cursor
                .checked_add(cipher_length)
                .ok_or(StorageError::Integrity)?;
            let ciphertext = encrypted
                .get(encrypted_cursor..encrypted_end)
                .ok_or(StorageError::Integrity)?;
            let cache_key = format!(
                "{}:{pack_path}:{}:{epoch}:{index}",
                self.repository.descriptor().canonical,
                encode_hex(&entry.chunk_id)
            );
            let plaintext = if let Some(frame) = self.frames.get(&cache_key).await {
                frame
            } else {
                let is_final = entry_index + 1 == entry.frame_plain_lengths.len();
                let frame = Arc::new(open_frame(
                    self.cipher,
                    key,
                    epoch,
                    &entry.chunk_id,
                    index,
                    is_final,
                    ciphertext,
                )?);
                self.frames.insert(cache_key, frame.clone()).await;
                frame
            };
            if u64::try_from(plaintext.len()).ok() != Some(plain_length) {
                return Err(StorageError::Integrity);
            }
            if entry.codec == ChunkCodec::ZstdFramed64K {
                encoded.extend_from_slice(plaintext.as_slice());
            } else {
                let plain_end = plaintext_cursor
                    .checked_add(plain_length)
                    .ok_or(StorageError::Integrity)?;
                let intersection_start = offset.max(plaintext_cursor);
                let intersection_end = target_end.min(plain_end);
                if intersection_start < intersection_end {
                    let from = usize::try_from(intersection_start - plaintext_cursor)
                        .map_err(|_| StorageError::InvalidRequest)?;
                    let to = usize::try_from(intersection_end - plaintext_cursor)
                        .map_err(|_| StorageError::InvalidRequest)?;
                    encoded
                        .extend_from_slice(plaintext.get(from..to).ok_or(StorageError::Integrity)?);
                }
            }
            plaintext_cursor = plaintext_cursor
                .checked_add(plain_length)
                .ok_or(StorageError::Integrity)?;
            encrypted_cursor = encrypted_end;
        }
        if entry.codec == ChunkCodec::ZstdFramed64K {
            let capacity =
                usize::try_from(entry.logical_length).map_err(|_| StorageError::InvalidRequest)?;
            let decoded = Zeroizing::new(
                zstd::bulk::decompress(&encoded, capacity).map_err(|_| StorageError::Integrity)?,
            );
            if u64::try_from(decoded.len()).ok() != Some(entry.logical_length) {
                return Err(StorageError::Integrity);
            }
            let start = usize::try_from(offset).map_err(|_| StorageError::InvalidRequest)?;
            let end = usize::try_from(target_end).map_err(|_| StorageError::InvalidRequest)?;
            return Ok(Zeroizing::new(
                decoded
                    .get(start..end)
                    .ok_or(StorageError::Integrity)?
                    .to_vec(),
            ));
        }
        if u64::try_from(encoded.len()).ok() != Some(length) {
            return Err(StorageError::Integrity);
        }
        Ok(encoded)
    }

    pub async fn pack_metadata(&self, path: &str) -> Result<Arc<PackMetadata>> {
        if let Some(metadata) = self.footers.get(path).await {
            return Ok(metadata);
        }
        let size = self.repository.size(path).await?;
        let size_usize = usize::try_from(size).map_err(|_| StorageError::Integrity)?;
        let header = self.repository.read_exact(path, 0, 16).await?;
        let trailer = self
            .repository
            .read_exact(
                path,
                size.checked_sub(12).ok_or(StorageError::Integrity)?,
                size,
            )
            .await?;
        let footer_length = parse_trailer(&trailer)?;
        let footer_start = size
            .checked_sub(12)
            .and_then(|value| value.checked_sub(u64::try_from(footer_length).ok()?))
            .ok_or(StorageError::Integrity)?;
        let footer = self
            .repository
            .read_exact(path, footer_start, size - 12)
            .await?;
        let metadata = Arc::new(PackMetadata::parse(&header, &footer, size_usize)?);
        self.footers.insert(path.to_owned(), metadata.clone()).await;
        Ok(metadata)
    }

    async fn track_sequential(
        &self,
        manifest: SnapshotManifest,
        path: String,
        offset: u64,
        length: u64,
    ) {
        if length == 0 {
            return;
        }
        let Some(end) = offset.checked_add(length) else {
            return;
        };
        let file_size = match manifest.file(&path) {
            Ok(file) => file.size,
            Err(_) => return,
        };
        let mut state = self.sequential.lock().await;
        if state.path.as_deref() == Some(path.as_str()) && state.last_end == Some(offset) {
            state.streak = state.streak.saturating_add(1);
        } else {
            state.streak = 1;
            state.next_prefetch = end;
        }
        state.path = Some(path.clone());
        state.last_end = Some(end);
        if state.streak < 2 || end < state.next_prefetch || end >= file_size {
            return;
        }
        state.next_prefetch = end.saturating_add(PREFETCH_WINDOW * 3).min(file_size);
        drop(state);
        for ahead in 0..3_u64 {
            let start = end.saturating_add(ahead * PREFETCH_WINDOW);
            if start >= file_size {
                break;
            }
            let length = PREFETCH_WINDOW.min(file_size.saturating_sub(start));
            let reader = self.fork();
            let manifest = manifest.clone();
            let path = path.clone();
            self.prefetch.lock().await.spawn(async move {
                let _ = reader
                    .read_file_range_inner(&manifest, &path, start, length)
                    .await;
            });
        }
    }
}
