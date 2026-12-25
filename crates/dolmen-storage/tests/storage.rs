// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dolmen_crypto::{FrameCipher, Header, KdfCosts, UnlockedHeader};
use dolmen_format::{DATA_AEAD_CONTEXT, Pack, StorageProfile, encode_hex, random_id};
use dolmen_storage::{
    EncryptedIndex, Repository, RepositoryDescriptor, RepositoryReader, SnapshotRequest,
    create_snapshot, restore_snapshot,
};

type TestResult = Result<(), Box<dyn Error>>;
const FAST: KdfCosts = KdfCosts {
    m_cost: 1024,
    t_cost: 1,
    p_cost: 1,
};

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let path = std::env::temp_dir().join(format!("dolmen-test-{}", encode_hex(&random_id()?)));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn initialized(root: &Path) -> Result<(UnlockedHeader, Arc<Repository>), Box<dyn Error>> {
    let descriptor =
        RepositoryDescriptor::parse(&root.to_string_lossy(), Some(StorageProfile::SyncFolder))?;
    let repository = Arc::new(Repository::create(descriptor, None)?);
    repository.initialize_layout().await?;
    let unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"correct horse", "Primary", FAST)?;
    repository.write_header(&unlocked.header.encode()?).await?;
    Ok((unlocked, repository))
}

#[tokio::test]
async fn snapshot_stream_cache_rotate_epoch_and_restore() -> TestResult {
    let temporary = TestDir::new()?;
    let repo_path = temporary.path().join("repository");
    let (mut unlocked, repository) = initialized(&repo_path).await?;
    let source = temporary.path().join("source");
    std::fs::create_dir(&source)?;
    let video: Vec<u8> = (0..200_123).map(|index| (index % 239) as u8).collect();
    std::fs::write(source.join("movie.mp4"), &video)?;
    std::fs::write(source.join("notes.txt"), b"dolmen metadata ".repeat(4_000))?;
    std::fs::write(source.join("empty.bin"), [])?;
    let index_path = temporary.path().join("cache.db");
    let cache_key = *unlocked.keyring().derive_subkey(0, DATA_AEAD_CONTEXT)?;
    let index = Arc::new(EncryptedIndex::open(&index_path, cache_key)?);
    let request = SnapshotRequest {
        sources: vec![source.clone()],
        tags: vec!["media".to_owned()],
        excludes: Vec::new(),
    };
    let first =
        create_snapshot(repository.clone(), &unlocked, request, Some(index.clone())).await?;
    assert_eq!(first.summary.file_count, 3);
    let reader = RepositoryReader::new(
        repository.clone(),
        unlocked.keyring().clone(),
        unlocked.header.cipher,
    );
    let manifest = reader.find_snapshot(&first.summary.id).await?.0;
    let decoded = reader
        .read_file_range(&manifest, "source/movie.mp4", 65_535, 70_000)
        .await?;
    assert_eq!(
        decoded.as_slice(),
        video.get(65_535..135_535).ok_or("range")?
    );

    let data_path = &manifest
        .files
        .iter()
        .find(|file| file.path == "source/movie.mp4")
        .ok_or("file")?
        .extents
        .first()
        .ok_or("extent")?
        .pack_path;
    let pack_before = std::fs::read(repo_path.join(data_path))?;
    let cached_request = SnapshotRequest {
        sources: vec![source.clone()],
        tags: vec!["cached".to_owned()],
        excludes: Vec::new(),
    };
    let cached = create_snapshot(
        repository.clone(),
        &unlocked,
        cached_request,
        Some(index.clone()),
    )
    .await?;
    assert!(cached.files_stat_skipped >= 1);
    unlocked.rotate_password(1, b"new password", FAST)?;
    repository.write_header(&unlocked.header.encode()?).await?;
    assert_eq!(std::fs::read(repo_path.join(data_path))?, pack_before);
    assert_eq!(unlocked.advance_epoch()?, 1);
    repository.write_header(&unlocked.header.encode()?).await?;

    let second_request = SnapshotRequest {
        sources: vec![source],
        tags: vec!["epoch-1".to_owned()],
        excludes: Vec::new(),
    };
    let second = create_snapshot(repository.clone(), &unlocked, second_request, None).await?;
    let new_reader = RepositoryReader::new(
        repository.clone(),
        unlocked.keyring().clone(),
        unlocked.header.cipher,
    );
    let second_manifest = new_reader.find_snapshot(&second.summary.id).await?.0;
    assert_eq!(second_manifest.epoch, 1);
    let second_decoded = new_reader
        .read_file_range(&second_manifest, "source/movie.mp4", 17, 90_000)
        .await?;
    assert_eq!(
        second_decoded.as_slice(),
        video.get(17..90_017).ok_or("range")?
    );
    let old_reader_decoded = new_reader
        .read_file_range(&manifest, "source/movie.mp4", 19, 32)
        .await?;
    assert_eq!(
        old_reader_decoded.as_slice(),
        video.get(19..51).ok_or("range")?
    );

    let second_pack_path = &second_manifest
        .files
        .iter()
        .find(|file| file.path == "source/movie.mp4")
        .ok_or("file")?
        .extents
        .first()
        .ok_or("extent")?
        .pack_path;
    let second_pack = Pack::parse(std::fs::read(repo_path.join(second_pack_path))?)?;
    let second_entry = second_pack.metadata.footer.entries.first().ok_or("entry")?;
    let old_data_key = unlocked.keyring().derive_subkey(0, DATA_AEAD_CONTEXT)?;
    assert!(
        second_pack
            .read_chunk_range(second_entry, 0, 1, &old_data_key, FrameCipher::Aes256Gcm)
            .is_err()
    );

    let restore = temporary.path().join("restore");
    assert_eq!(
        restore_snapshot(&new_reader, &manifest, &restore, &[]).await?,
        3
    );
    assert_eq!(std::fs::read(restore.join("source/movie.mp4"))?, video);
    assert_eq!(
        std::fs::metadata(restore.join("source/empty.bin"))?.len(),
        0
    );
    reader.invalidate().await;
    new_reader.invalidate().await;
    Ok(())
}

#[tokio::test]
async fn rejects_forbidden_source_paths() -> TestResult {
    let temporary = TestDir::new()?;
    let secret = temporary.path().join("private.key");
    std::fs::write(&secret, b"not a backup source")?;
    let (_unlocked, repository) = initialized(&temporary.path().join("repository")).await?;
    let unlocked =
        Header::decode(&repository.read_header().await?)?.unlock_with_password(b"correct horse")?;
    let result = create_snapshot(
        repository,
        &unlocked,
        SnapshotRequest {
            sources: vec![secret],
            tags: Vec::new(),
            excludes: Vec::new(),
        },
        None,
    )
    .await;
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn catalog_metadata_queries_avoid_extent_packs() -> TestResult {
    let temporary = TestDir::new()?;
    let repo_path = temporary.path().join("repository");
    let (unlocked, repository) = initialized(&repo_path).await?;
    let source = temporary.path().join("source");
    std::fs::create_dir(&source)?;
    image::DynamicImage::new_rgb8(16, 16).save(source.join("image.png"))?;
    std::fs::write(source.join("note.txt"), b"metadata preview")?;
    let cache_key = *unlocked
        .keyring()
        .derive_subkey(0, "dolmen.v1.local-cache-index")?;
    let index = Arc::new(EncryptedIndex::open(
        &temporary.path().join("index.db"),
        cache_key,
    )?);
    let report = create_snapshot(
        repository.clone(),
        &unlocked,
        SnapshotRequest {
            sources: vec![source],
            tags: vec!["metadata".to_owned()],
            excludes: Vec::new(),
        },
        Some(index.clone()),
    )
    .await?;
    let reader = RepositoryReader::new(
        repository.clone(),
        unlocked.keyring().clone(),
        unlocked.header.cipher,
    )
    .with_index(index);
    repository.clear_read_counts();
    let summaries = reader.list_snapshots(None).await?;
    assert_eq!(summaries.len(), 1);
    let envelope = reader.find_envelope(&report.summary.id).await?;
    let image = envelope.entry("source/image.png").ok_or("image")?;
    assert_eq!(image.width, Some(16));
    assert_eq!(image.height, Some(16));
    assert!(image.thumbnail.is_some());
    let note = envelope.entry("source/note.txt").ok_or("note")?;
    assert_eq!(note.preview_snippet.as_deref(), Some("metadata preview"));
    assert_eq!(note.mime_type, "text/plain");
    let counts = repository.read_counts();
    assert_eq!(counts.get("data"), None);
    assert_eq!(counts.get("nursery"), None);
    assert_eq!(counts.get("meta"), None);
    let (_, _) = reader.find_snapshot(&report.summary.id).await?;
    let counts = repository.read_counts();
    assert!(counts.contains_key("meta"));
    assert_eq!(counts.get("data"), None);
    assert_eq!(counts.get("nursery"), None);
    Ok(())
}
