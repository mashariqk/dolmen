// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dolmen_crypto::UnlockedHeader;
use dolmen_format::{
    CHUNK_ID_CONTEXT, Chunker, DATA_AEAD_CONTEXT, Extent, FASTCDC_SEED_CONTEXT, FormatError,
    PackBuilder, PackKind, PreparedChunk, SealedEnvelope, SealedPack, SeekTable, SnapshotEnvelope,
    encode_hex, is_media_path, pack_path, random_id,
};
use globset::{Glob, GlobSet, GlobSetBuilder};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use walkdir::WalkDir;

use crate::cache_index::EncryptedIndex;
use crate::error::{Result, StorageError};
use crate::maintenance::{CompactOptions, compact_packs};
use crate::manifest::{FileEntry, SnapshotManifest, SnapshotReport, seal_manifest_packs};
use crate::path::{
    canonical_restore_root, canonical_source, create_private_dir_all, safe_virtual_path,
};
use crate::reader::RepositoryReader;
use crate::transport::Repository;

pub struct SnapshotRequest {
    pub sources: Vec<PathBuf>,
    pub tags: Vec<String>,
    pub excludes: Vec<String>,
}

pub(crate) struct SourceFile {
    pub(crate) canonical: PathBuf,
    pub(crate) virtual_path: String,
    pub(crate) size: u64,
    pub(crate) modified_unix: u64,
    pub(crate) created_unix: Option<u64>,
    pub(crate) unix_mode: Option<u32>,
    pub(crate) windows_attributes: Option<u32>,
}

struct PendingSnapshot {
    manifest: SnapshotManifest,
    metadata_packs: Vec<SealedPack>,
    catalog: SealedEnvelope,
    envelope: SnapshotEnvelope,
    files_stat_skipped: u64,
    deduplicated_bytes: u64,
    sealed_packs: u64,
}

struct UploadPool {
    repository: Arc<Repository>,
    semaphore: Arc<Semaphore>,
    pending: JoinSet<Result<()>>,
}

impl UploadPool {
    fn new(repository: Arc<Repository>) -> Self {
        Self {
            repository,
            semaphore: Arc::new(Semaphore::new(4)),
            pending: JoinSet::new(),
        }
    }

    async fn submit(&mut self, pack: SealedPack) -> Result<()> {
        while self.pending.len() >= 4 {
            self.wait_one().await?;
        }
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| StorageError::Task)?;
        let repository = self.repository.clone();
        self.pending.spawn(async move {
            let _permit: OwnedSemaphorePermit = permit;
            repository.write_pack(&pack).await
        });
        Ok(())
    }

    async fn wait_one(&mut self) -> Result<()> {
        let result = self.pending.join_next().await.ok_or(StorageError::Task)?;
        result.map_err(|_| StorageError::Task)??;
        Ok(())
    }

    async fn finish(mut self) -> Result<()> {
        let mut failed = false;
        while let Some(result) = self.pending.join_next().await {
            if result
                .map_err(|_| StorageError::Task)
                .and_then(|inner| inner)
                .is_err()
            {
                failed = true;
            }
        }
        if failed {
            Err(StorageError::Transport)
        } else {
            Ok(())
        }
    }
}

pub async fn create_snapshot(
    repository: Arc<Repository>,
    unlocked: &UnlockedHeader,
    request: SnapshotRequest,
    index: Option<Arc<EncryptedIndex>>,
) -> Result<SnapshotReport> {
    let mut live_packs = repository.list("data/").await?;
    live_packs.extend(repository.list("nursery/").await?);
    let live_packs: HashSet<String> = live_packs.into_iter().collect();
    let mut pool = UploadPool::new(repository.clone());
    let pending = match create_data_packs(
        &repository,
        unlocked,
        &request,
        index.clone(),
        &live_packs,
        &mut pool,
    )
    .await
    {
        Ok(pending) => pending,
        Err(error) => {
            let _ = pool.finish().await;
            return Err(error);
        }
    };
    pool.finish().await?;
    for pack in &pending.metadata_packs {
        repository.write_pack(pack).await?;
    }
    repository
        .write_object(&pending.catalog.path, &pending.catalog.bytes)
        .await?;
    if let Some(index) = &index {
        index.store_envelope(&pending.envelope)?;
    }
    let manifest_path = pending
        .metadata_packs
        .last()
        .map(|pack| pack.path.clone())
        .ok_or(StorageError::Integrity)?;
    let summary = pending.manifest.summary(manifest_path);
    let metadata_count =
        u64::try_from(pending.metadata_packs.len()).map_err(|_| StorageError::InvalidRequest)?;
    let mut report = SnapshotReport {
        summary,
        files_stat_skipped: pending.files_stat_skipped,
        deduplicated_bytes: pending.deduplicated_bytes,
        sealed_packs: pending.sealed_packs.saturating_add(metadata_count),
    };
    let threshold = match repository.descriptor().profile {
        dolmen_format::StorageProfile::SyncFolder => 16,
        dolmen_format::StorageProfile::ObjectStore => 32,
    };
    if repository.list("nursery/").await?.len() >= threshold {
        compact_packs(
            repository.clone(),
            unlocked,
            CompactOptions {
                max_dead_ratio_milli: 250,
                nursery_only: true,
                purge_epoch: None,
                dry_run: false,
            },
        )
        .await?;
        if let Some(index) = index {
            index.clear()?;
        }
        let reader = RepositoryReader::new(
            repository.clone(),
            unlocked.keyring().clone(),
            unlocked.header.cipher,
        );
        report.summary.manifest_path = reader.find_snapshot(&report.summary.id).await?.1;
    }
    Ok(report)
}

async fn create_data_packs(
    repository: &Arc<Repository>,
    unlocked: &UnlockedHeader,
    request: &SnapshotRequest,
    index: Option<Arc<EncryptedIndex>>,
    live_packs: &HashSet<String>,
    pool: &mut UploadPool,
) -> Result<PendingSnapshot> {
    let sources = collect_sources(request)?;
    let total_bytes = sources
        .iter()
        .fold(0_u64, |total, source| total.saturating_add(source.size));
    let pack_kind = if total_bytes <= 768 * 1024 {
        PackKind::Nursery
    } else {
        PackKind::Data
    };
    let epoch = unlocked.keyring().active_epoch();
    let cipher = unlocked.header.cipher;
    let data_key = unlocked.keyring().derive_subkey(epoch, DATA_AEAD_CONTEXT)?;
    let chunk_key = unlocked.keyring().derive_subkey(epoch, CHUNK_ID_CONTEXT)?;
    let seed = unlocked
        .keyring()
        .derive_subkey(epoch, FASTCDC_SEED_CONTEXT)?;
    let (mut builder, mut current_path) =
        new_builder(pack_kind, repository, epoch, cipher, &data_key)?;
    let mut deduplicated: HashMap<[u8; 32], Extent> = HashMap::new();
    let mut files = Vec::new();
    let mut envelope_entries = Vec::new();
    let mut files_stat_skipped = 0_u64;
    let mut deduplicated_bytes = 0_u64;
    let mut sealed_packs = 0_u64;

    for source in sources {
        envelope_entries.push(crate::metadata::extract(&source));
        let source_key = source.canonical.to_string_lossy().into_owned();
        if let Some(index) = &index
            && let Some(entry) = index.lookup(
                &source_key,
                &source.virtual_path,
                source.size,
                source.modified_unix,
            )?
            && entry
                .extents
                .iter()
                .all(|extent| live_packs.contains(&extent.pack_path))
        {
            for extent in &entry.extents {
                let mut template = extent.clone();
                template.logical_end = 0;
                deduplicated.insert(extent.chunk_id, template);
            }
            files_stat_skipped = files_stat_skipped.saturating_add(1);
            files.push(entry);
            continue;
        }
        let file = std::fs::File::open(&source.canonical)?;
        let mut extents = Vec::new();
        let mut logical_cursor = 0_u64;
        for chunk in Chunker::new(file, *chunk_key, *seed)? {
            let chunk = chunk?;
            let logical_length =
                u64::try_from(chunk.plaintext.len()).map_err(|_| StorageError::InvalidRequest)?;
            let chunk_id = chunk.id;
            if let Some(template) = deduplicated.get(&chunk_id) {
                let mut extent = template.clone();
                logical_cursor = logical_cursor
                    .checked_add(logical_length)
                    .ok_or(StorageError::InvalidRequest)?;
                extent.logical_end = logical_cursor;
                extents.push(extent);
                deduplicated_bytes = deduplicated_bytes.saturating_add(logical_length);
                continue;
            }
            let prepared = PreparedChunk::prepare(chunk, is_media_path(&source.canonical))?;
            match builder.add_chunk(&prepared) {
                Ok(_) => {}
                Err(FormatError::PackFull) => {
                    let sealed = builder.finish_with_path(current_path)?;
                    pool.submit(sealed).await?;
                    sealed_packs = sealed_packs.saturating_add(1);
                    let replacement = new_builder(pack_kind, repository, epoch, cipher, &data_key)?;
                    builder = replacement.0;
                    current_path = replacement.1;
                    builder.add_chunk(&prepared)?;
                }
                Err(error) => return Err(error.into()),
            }
            logical_cursor = logical_cursor
                .checked_add(logical_length)
                .ok_or(StorageError::InvalidRequest)?;
            let extent = Extent {
                logical_end: logical_cursor,
                chunk_id,
                pack_path: current_path.clone(),
                codec: prepared.codec,
                chunk_length: logical_length,
            };
            let mut template = extent.clone();
            template.logical_end = 0;
            deduplicated.insert(chunk_id, template);
            extents.push(extent);
        }
        if logical_cursor != source.size {
            return Err(StorageError::Transport);
        }
        SeekTable::new(source.size, extents.clone())?;
        let entry = FileEntry {
            path: source.virtual_path,
            size: source.size,
            modified_unix: source.modified_unix,
            unix_mode: source.unix_mode,
            windows_attributes: source.windows_attributes,
            extents,
        };
        if let Some(index) = &index {
            index.store(&source_key, &entry)?;
        }
        files.push(entry);
    }
    if builder.estimated_usage() > 16 {
        let sealed = builder.finish_with_path(current_path)?;
        pool.submit(sealed).await?;
        sealed_packs = sealed_packs.saturating_add(1);
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let mut manifest = SnapshotManifest {
        version: 1,
        generation: 0,
        id: random_id()?,
        created_unix: unix_time()?,
        epoch,
        tags: request.tags.clone(),
        metadata_parts: Vec::new(),
        files,
    };
    let metadata_packs = seal_manifest_packs(&manifest, unlocked, repository.descriptor().profile)?;
    manifest.metadata_parts = metadata_packs
        .iter()
        .map(|pack| pack.path.clone())
        .collect();
    let manifest_path = metadata_packs
        .last()
        .map(|pack| pack.path.clone())
        .ok_or(StorageError::Integrity)?;
    envelope_entries.sort_by(|left, right| left.path.cmp(&right.path));
    crate::metadata::apply_thumbnail_budget(&mut envelope_entries);
    let envelope = SnapshotEnvelope {
        version: 1,
        generation: 0,
        id: manifest.id,
        created_unix: manifest.created_unix,
        epoch,
        tags: manifest.tags.clone(),
        logical_bytes: total_bytes,
        manifest_path,
        entries: envelope_entries,
    };
    let catalog = dolmen_format::seal_envelope(&envelope, unlocked.keyring(), cipher)?;
    Ok(PendingSnapshot {
        manifest,
        metadata_packs,
        catalog,
        envelope,
        files_stat_skipped,
        deduplicated_bytes,
        sealed_packs,
    })
}

fn new_builder(
    kind: PackKind,
    repository: &Repository,
    epoch: u32,
    cipher: dolmen_crypto::FrameCipher,
    key: &[u8; 32],
) -> Result<(PackBuilder, String)> {
    let path = pack_path(kind, &random_id()?)?;
    Ok((
        PackBuilder::new(kind, repository.descriptor().profile, epoch, cipher, *key)?,
        path,
    ))
}

fn collect_sources(request: &SnapshotRequest) -> Result<Vec<SourceFile>> {
    if request.sources.is_empty() {
        return Err(StorageError::InvalidRequest);
    }
    let mut glob_builder = GlobSetBuilder::new();
    for exclude in &request.excludes {
        glob_builder.add(Glob::new(exclude).map_err(|_| StorageError::InvalidRequest)?);
    }
    let excludes = glob_builder
        .build()
        .map_err(|_| StorageError::InvalidRequest)?;
    let mut files = Vec::new();
    for source in &request.sources {
        if excludes.is_match(source) {
            continue;
        }
        let canonical = canonical_source(source)?;
        let metadata = std::fs::metadata(&canonical)?;
        if metadata.is_file() {
            collect_file(&canonical, &canonical, &excludes, &mut files)?;
        } else if metadata.is_dir() {
            let walker = WalkDir::new(&canonical)
                .follow_links(false)
                .sort_by_file_name()
                .into_iter()
                .filter_entry(|entry| {
                    if entry.file_type().is_dir() && entry.file_name() == ".dolmen-staging" {
                        return false;
                    }
                    let path = entry.path();
                    let relative = path.strip_prefix(&canonical).unwrap_or(path);
                    !excludes.is_match(relative) && !excludes.is_match(path)
                });
            for entry in walker {
                let entry = entry.map_err(|_| StorageError::Transport)?;
                if entry.file_type().is_dir() {
                    continue;
                }
                collect_file(&canonical, entry.path(), &excludes, &mut files)?;
            }
        } else {
            return Err(StorageError::PathIsolation);
        }
    }
    let mut virtual_paths = std::collections::BTreeSet::new();
    if files
        .iter()
        .any(|file| !virtual_paths.insert(file.virtual_path.clone()))
    {
        return Err(StorageError::InvalidRequest);
    }
    files.sort_by(|left, right| {
        left.virtual_path
            .cmp(&right.virtual_path)
            .then_with(|| left.canonical.cmp(&right.canonical))
    });
    files.dedup_by(|left, right| left.canonical == right.canonical);
    Ok(files)
}

fn collect_file(
    root: &Path,
    path: &Path,
    excludes: &GlobSet,
    files: &mut Vec<SourceFile>,
) -> Result<()> {
    let canonical = canonical_source(path)?;
    let metadata = std::fs::metadata(&canonical)?;
    if !metadata.is_file() {
        return Err(StorageError::PathIsolation);
    }
    let virtual_path = virtual_path(root, &canonical)?;
    if excludes.is_match(&virtual_path) || excludes.is_match(&canonical) {
        return Ok(());
    }
    let modified_unix = metadata
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| StorageError::InvalidRequest)?
        .as_secs();
    let created_unix = metadata
        .created()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs());
    let (unix_mode, windows_attributes) = platform_attributes(&metadata);
    files.push(SourceFile {
        canonical,
        virtual_path,
        size: metadata.len(),
        modified_unix,
        created_unix,
        unix_mode,
        windows_attributes,
    });
    Ok(())
}

fn virtual_path(root: &Path, path: &Path) -> Result<String> {
    let base = root.parent().ok_or(StorageError::PathIsolation)?;
    let relative = path
        .strip_prefix(base)
        .map_err(|_| StorageError::PathIsolation)?;
    let mut components = Vec::new();
    for component in relative.components() {
        if let std::path::Component::Normal(value) = component {
            components.push(
                value
                    .to_str()
                    .ok_or(StorageError::InvalidRequest)?
                    .to_owned(),
            );
        } else {
            return Err(StorageError::PathIsolation);
        }
    }
    if components.is_empty() {
        return Err(StorageError::PathIsolation);
    }
    safe_virtual_path(&components.join("/"))?;
    Ok(components.join("/"))
}

#[cfg(unix)]
fn platform_attributes(metadata: &std::fs::Metadata) -> (Option<u32>, Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    (Some(metadata.permissions().mode()), None)
}

#[cfg(windows)]
fn platform_attributes(metadata: &std::fs::Metadata) -> (Option<u32>, Option<u32>) {
    use std::os::windows::fs::MetadataExt;
    (None, Some(metadata.file_attributes()))
}

pub async fn restore_snapshot(
    reader: &RepositoryReader,
    manifest: &SnapshotManifest,
    target: &Path,
    includes: &[String],
) -> Result<u64> {
    let target = canonical_restore_root(target)?;
    let mut restored = 0_u64;
    for file in &manifest.files {
        if !includes.is_empty()
            && !includes.iter().any(|include| {
                file.path == *include || file.path.starts_with(&format!("{include}/"))
            })
        {
            continue;
        }
        let destination = target.join(safe_virtual_path(&file.path)?);
        if let Some(parent) = destination.parent() {
            if !parent.exists() {
                create_private_dir_all(parent)?;
            }
            let canonical_parent = std::fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&target) {
                return Err(StorageError::PathIsolation);
            }
        }
        if destination.exists() || std::fs::symlink_metadata(&destination).is_ok() {
            return Err(StorageError::PathIsolation);
        }
        let temporary =
            destination.with_extension(format!("dolmen-tmp-{}", encode_hex(&random_id()?)));
        let result = restore_file(reader, manifest, file, &destination, &temporary).await;
        if let Err(error) = result {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
        restored = restored
            .checked_add(1)
            .ok_or(StorageError::InvalidRequest)?;
    }
    Ok(restored)
}

async fn restore_file(
    reader: &RepositoryReader,
    manifest: &SnapshotManifest,
    file: &FileEntry,
    destination: &Path,
    temporary: &Path,
) -> Result<()> {
    let mut output = create_private_file(temporary)?;
    let mut offset = 0_u64;
    while offset < file.size {
        let length = (1024 * 1024).min(file.size - offset);
        let plaintext = reader
            .read_file_range(manifest, &file.path, offset, length)
            .await?;
        use std::io::Write;
        output.write_all(&plaintext)?;
        offset = offset
            .checked_add(length)
            .ok_or(StorageError::InvalidRequest)?;
    }
    #[cfg(unix)]
    if let Some(mode) = file.unix_mode {
        use std::os::unix::fs::PermissionsExt;
        output.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
    }
    let modified = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(file.modified_unix))
        .ok_or(StorageError::InvalidRequest)?;
    output.set_times(std::fs::FileTimes::new().set_modified(modified))?;
    output.sync_all()?;
    drop(output);
    std::fs::rename(temporary, destination)?;
    Ok(())
}

fn create_private_file(path: &Path) -> Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn unix_time() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| StorageError::InvalidRequest)?
        .as_secs())
}
