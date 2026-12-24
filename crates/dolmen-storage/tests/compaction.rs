// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::sync::Arc;

use dolmen_crypto::{FrameCipher, Header, KdfCosts};
use dolmen_format::{StorageProfile, encode_hex, random_id};
use dolmen_storage::{
    CompactOptions, Repository, RepositoryDescriptor, RepositoryReader, SnapshotRequest,
    compact_packs, create_snapshot,
};

#[tokio::test]
async fn nursery_compaction_coalesces_and_selects_newest_manifest() -> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!("dolmen-compact-{}", encode_hex(&random_id()?)));
    std::fs::create_dir(&root)?;
    let result = async {
        let descriptor = RepositoryDescriptor::parse(
            &root.join("repo").to_string_lossy(),
            Some(StorageProfile::SyncFolder),
        )?;
        let repository = Arc::new(Repository::create(descriptor, None)?);
        let unlocked = Header::initialize(
            FrameCipher::Aes256Gcm,
            b"password",
            "Primary",
            KdfCosts {
                m_cost: 1024,
                t_cost: 1,
                p_cost: 1,
            },
        )?;
        let source = root.join("source");
        std::fs::create_dir(&source)?;
        let plaintext = vec![0x5a_u8; 200_000];
        std::fs::write(source.join("movie.mp4"), &plaintext)?;
        let first = create_snapshot(
            repository.clone(),
            &unlocked,
            SnapshotRequest {
                sources: vec![source],
                tags: Vec::new(),
                excludes: Vec::new(),
            },
            None,
        )
        .await?;
        assert_eq!(repository.list("nursery/").await?.len(), 1);
        let report = compact_packs(
            repository.clone(),
            &unlocked,
            CompactOptions {
                max_dead_ratio_milli: 250,
                nursery_only: true,
                purge_epoch: None,
                dry_run: false,
            },
        )
        .await?;
        assert_eq!(report.candidate_packs, 1);
        assert!(report.rewritten_packs >= 2);
        assert!(repository.list("nursery/").await?.is_empty());
        let reader = RepositoryReader::new(
            repository.clone(),
            unlocked.keyring().clone(),
            unlocked.header.cipher,
        );
        let latest = reader.find_snapshot(&first.summary.id).await?;
        assert_eq!(latest.0.generation, 1);
        assert_eq!(reader.list_snapshots(None).await?.len(), 1);
        let decoded = reader
            .read_file_range(&latest.0, "source/movie.mp4", 100, 50_000)
            .await?;
        assert_eq!(
            decoded.as_slice(),
            plaintext.get(100..50_100).ok_or("range")?
        );
        Ok::<(), Box<dyn Error>>(())
    }
    .await;
    let _ = std::fs::remove_dir_all(root);
    result
}
