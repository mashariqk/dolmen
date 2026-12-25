// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use dolmen_crypto::UnlockedHeader;
use dolmen_format::{
    ChunkCodec, DATA_AEAD_CONTEXT, FormatError, Pack, PackBuilder, PackKind, PlainChunk,
    PreparedChunk, StorageProfile, pack_path, random_id,
};
use zeroize::Zeroizing;

use crate::error::{Result, StorageError};
use crate::manifest::{envelope_from_manifest, seal_manifest_packs};
use crate::reader::RepositoryReader;
use crate::transport::Repository;

#[derive(Debug, Clone, Copy)]
pub struct CompactOptions {
    pub max_dead_ratio_milli: u16,
    pub nursery_only: bool,
    pub purge_epoch: Option<u32>,
    pub dry_run: bool,
}

#[derive(Debug, Clone)]
pub struct CompactReport {
    pub candidate_packs: u64,
    pub rewritten_packs: u64,
    pub reclaimed_packs: u64,
    pub dry_run: bool,
}

pub async fn compact_packs(
    repository: Arc<Repository>,
    unlocked: &UnlockedHeader,
    options: CompactOptions,
) -> Result<CompactReport> {
    if options.max_dead_ratio_milli > 1000
        || options.purge_epoch == Some(unlocked.keyring().active_epoch())
    {
        return Err(StorageError::InvalidRequest);
    }
    let reader = RepositoryReader::new(
        repository.clone(),
        unlocked.keyring().clone(),
        unlocked.header.cipher,
    );
    let summaries = reader.list_snapshots(None).await?;
    let mut manifests = Vec::new();
    for summary in summaries {
        manifests.push((
            summary.manifest_path.clone(),
            reader.load_manifest(&summary.manifest_path).await?,
        ));
    }
    let mut references: HashMap<String, BTreeSet<[u8; 32]>> = HashMap::new();
    for (_, manifest) in &manifests {
        for file in &manifest.files {
            for extent in &file.extents {
                references
                    .entry(extent.pack_path.clone())
                    .or_default()
                    .insert(extent.chunk_id);
            }
        }
    }
    let nursery = repository.list("nursery/").await?;
    let threshold = match repository.descriptor().profile {
        StorageProfile::SyncFolder => 16,
        StorageProfile::ObjectStore => 32,
    };
    let mut candidates = BTreeSet::new();
    for path in &nursery {
        let metadata = reader.pack_metadata(path).await?;
        if (options.nursery_only || nursery.len() >= threshold || options.purge_epoch.is_some())
            && options
                .purge_epoch
                .is_none_or(|epoch| epoch == metadata.epoch)
        {
            candidates.insert(path.clone());
        }
    }
    if !options.nursery_only {
        for path in repository.list("data/").await? {
            let metadata = reader.pack_metadata(&path).await?;
            if options.purge_epoch == Some(metadata.epoch) {
                candidates.insert(path.clone());
                continue;
            }
            if options.purge_epoch.is_some() {
                continue;
            }
            let used = metadata.footer_start.saturating_sub(16);
            let live_ids = references.get(&path);
            let live = metadata
                .footer
                .entries
                .iter()
                .filter(|entry| live_ids.is_some_and(|ids| ids.contains(&entry.chunk_id)))
                .fold(0_u64, |total, entry| {
                    total.saturating_add(entry.data_length)
                });
            let dead = used.saturating_sub(usize::try_from(live).unwrap_or(usize::MAX));
            if used > 0
                && dead.saturating_mul(1000)
                    >= used.saturating_mul(usize::from(options.max_dead_ratio_milli))
            {
                candidates.insert(path);
            }
        }
    }
    if options.dry_run || (candidates.is_empty() && options.purge_epoch.is_none()) {
        return Ok(CompactReport {
            candidate_packs: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
            rewritten_packs: 0,
            reclaimed_packs: 0,
            dry_run: options.dry_run,
        });
    }

    let cipher = unlocked.header.cipher;
    let mut builders: HashMap<u32, (PackBuilder, String)> = HashMap::new();
    let mut sealed = Vec::new();
    let mut rewritten: HashMap<(String, [u8; 32]), String> = HashMap::new();
    let mut touched = BTreeSet::new();
    for old_path in &candidates {
        let bytes = repository.read_whole(old_path, 32 * 1024 * 1024).await?;
        let pack = Pack::parse(bytes)?;
        let Some(live_ids) = references.get(old_path) else {
            continue;
        };
        let old_key = unlocked
            .keyring()
            .derive_subkey(pack.metadata.epoch, DATA_AEAD_CONTEXT)?;
        let target_epoch = options
            .purge_epoch
            .map_or(pack.metadata.epoch, |_| unlocked.keyring().active_epoch());
        for entry in &pack.metadata.footer.entries {
            if !live_ids.contains(&entry.chunk_id) {
                continue;
            }
            if rewritten.contains_key(&(old_path.clone(), entry.chunk_id)) {
                continue;
            }
            let plaintext =
                pack.read_chunk_range(entry, 0, entry.logical_length, &old_key, cipher)?;
            let prepared = match entry.codec {
                ChunkCodec::RawFramed64K => PreparedChunk::prepare(
                    PlainChunk {
                        id: entry.chunk_id,
                        plaintext,
                    },
                    true,
                )?,
                ChunkCodec::ZstdFramed64K => {
                    let compressed = Zeroizing::new(
                        zstd::bulk::compress(&plaintext, 3).map_err(|_| StorageError::Integrity)?,
                    );
                    PreparedChunk::from_encoded(
                        entry.chunk_id,
                        entry.codec,
                        entry.logical_length,
                        compressed,
                    )?
                }
            };
            let target_key = unlocked
                .keyring()
                .derive_subkey(target_epoch, DATA_AEAD_CONTEXT)?;
            if let std::collections::hash_map::Entry::Vacant(entry) = builders.entry(target_epoch) {
                let path = pack_path(PackKind::Data, &random_id()?)?;
                let builder = PackBuilder::new(
                    PackKind::Data,
                    repository.descriptor().profile,
                    target_epoch,
                    cipher,
                    *target_key,
                )?;
                entry.insert((builder, path));
            }
            let builder = &mut builders.get_mut(&target_epoch).ok_or(StorageError::Task)?.0;
            match builder.add_chunk(&prepared) {
                Ok(_) => {}
                Err(FormatError::PackFull) => {
                    let (builder, path) =
                        builders.remove(&target_epoch).ok_or(StorageError::Task)?;
                    sealed.push(builder.finish_with_path(path)?);
                    let path = pack_path(PackKind::Data, &random_id()?)?;
                    let builder = PackBuilder::new(
                        PackKind::Data,
                        repository.descriptor().profile,
                        target_epoch,
                        cipher,
                        *target_key,
                    )?;
                    builders.insert(target_epoch, (builder, path));
                    let (builder, path) =
                        builders.get_mut(&target_epoch).ok_or(StorageError::Task)?;
                    builder.add_chunk(&prepared)?;
                    rewritten.insert((old_path.clone(), entry.chunk_id), path.clone());
                }
                Err(error) => return Err(error.into()),
            }
            if let Some((_, path)) = builders.get(&target_epoch) {
                rewritten.insert((old_path.clone(), entry.chunk_id), path.clone());
            }
        }
    }
    for (index, (_, manifest)) in manifests.iter().enumerate() {
        let extents_touched = manifest
            .files
            .iter()
            .flat_map(|file| &file.extents)
            .any(|extent| rewritten.contains_key(&(extent.pack_path.clone(), extent.chunk_id)));
        if extents_touched || options.purge_epoch == Some(manifest.epoch) {
            touched.insert(index);
        }
    }
    for (_, (builder, path)) in builders {
        sealed.push(builder.finish_with_path(path)?);
    }

    for pack in &sealed {
        repository.write_pack(pack).await?;
    }
    let mut rewritten_packs = sealed.len();
    let mut superseded_manifests = Vec::new();
    for (manifest_index, (old_manifest_path, manifest)) in manifests.iter_mut().enumerate() {
        if !touched.contains(&manifest_index) {
            continue;
        }
        for extent in manifest.files.iter_mut().flat_map(|file| &mut file.extents) {
            let old_path = extent.pack_path.clone();
            if let Some(new_path) = rewritten.get(&(old_path, extent.chunk_id)) {
                extent.pack_path = new_path.clone();
            }
        }
        manifest.generation = manifest
            .generation
            .checked_add(1)
            .ok_or(StorageError::InvalidRequest)?;
        if options.purge_epoch.is_some() {
            manifest.epoch = unlocked.keyring().active_epoch();
        }
        let metadata = seal_manifest_packs(manifest, unlocked, repository.descriptor().profile)?;
        let new_manifest_path = metadata
            .last()
            .map(|pack| pack.path.clone())
            .ok_or(StorageError::Integrity)?;
        for pack in &metadata {
            repository.write_pack(pack).await?;
            rewritten_packs += 1;
        }
        let superseded_parts = manifest.metadata_parts.clone();
        manifest.metadata_parts = metadata.iter().map(|pack| pack.path.clone()).collect();
        superseded_manifests.extend(superseded_parts);
        *old_manifest_path = new_manifest_path.clone();
        let catalog_path = dolmen_format::catalog_path(&manifest.id)?;
        let mut envelope = if repository.exists(&catalog_path).await? {
            reader.load_envelope(&catalog_path).await?
        } else {
            envelope_from_manifest(manifest, new_manifest_path.clone())
        };
        envelope.generation = manifest.generation;
        envelope.epoch = manifest.epoch;
        envelope.manifest_path = new_manifest_path;
        let sealed = dolmen_format::seal_envelope(&envelope, unlocked.keyring(), cipher)?;
        repository.write_object(&sealed.path, &sealed.bytes).await?;
    }
    for old_manifest_path in superseded_manifests {
        repository.delete(&old_manifest_path).await?;
    }
    for old_path in &candidates {
        repository.delete(old_path).await?;
    }
    Ok(CompactReport {
        candidate_packs: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
        rewritten_packs: u64::try_from(rewritten_packs).unwrap_or(u64::MAX),
        reclaimed_packs: u64::try_from(candidates.len()).unwrap_or(u64::MAX),
        dry_run: false,
    })
}
