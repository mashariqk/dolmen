// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::sync::Arc;

use dolmen_crypto::{FrameCipher, Header, KdfCosts};
use dolmen_format::{
    ChunkCodec, Extent, PackBuilder, PackKind, PlainChunk, PreparedChunk, StorageProfile,
    encode_hex, random_id,
};
use dolmen_storage::{
    FileEntry, Repository, RepositoryDescriptor, RepositoryReader, SnapshotManifest,
};
use dolmen_stream::{SnapshotVfs, serve_nfs3};
use nfs3_server::nfs3_types::nfs3::filename3;
use nfs3_server::vfs::{FileHandleU64, NfsReadFileSystem};
use zeroize::Zeroizing;

#[tokio::test]
async fn snapshot_vfs_reads_sparse_files_and_starts_loopback_nfs() -> Result<(), Box<dyn Error>> {
    let root = std::env::temp_dir().join(format!("dolmen-nfs-{}", encode_hex(&random_id()?)));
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
        let plaintext: Vec<u8> = (0..200_000).map(|index| (index % 241) as u8).collect();
        let chunk_id = [4_u8; 32];
        let prepared = PreparedChunk::prepare(
            PlainChunk {
                id: chunk_id,
                plaintext: Zeroizing::new(plaintext.clone()),
            },
            true,
        )?;
        let key = unlocked.keyring().derive_subkey(0, "dolmen.v1.data-aead")?;
        let mut builder = PackBuilder::new(
            PackKind::Nursery,
            StorageProfile::SyncFolder,
            0,
            FrameCipher::Aes256Gcm,
            *key,
        )?;
        builder.add_chunk(&prepared)?;
        let pack = builder.finish()?;
        repository.write_pack(&pack).await?;
        let manifest = SnapshotManifest {
            version: 1,
            generation: 0,
            id: random_id()?,
            created_unix: 1,
            epoch: 0,
            tags: Vec::new(),
            metadata_parts: Vec::new(),
            files: vec![FileEntry {
                path: "folder/movie.mp4".to_owned(),
                size: u64::try_from(plaintext.len())?,
                modified_unix: 1,
                unix_mode: None,
                windows_attributes: None,
                extents: vec![Extent {
                    logical_end: u64::try_from(plaintext.len())?,
                    chunk_id,
                    pack_path: pack.path.clone(),
                    codec: ChunkCodec::RawFramed64K,
                    chunk_length: u64::try_from(plaintext.len())?,
                }],
            }],
        };
        let reader = RepositoryReader::new(
            repository,
            unlocked.keyring().clone(),
            FrameCipher::Aes256Gcm,
        );
        let vfs = SnapshotVfs::new(reader.clone(), manifest.clone())?;
        let root_handle = FileHandleU64::from(1);
        assert!(
            vfs.paths().contains(&"/folder".to_owned()),
            "{:?}",
            vfs.paths()
        );
        let folder = vfs
            .lookup(&root_handle, &filename3::from(&b"folder"[..]))
            .await
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let file = vfs
            .lookup(&folder, &filename3::from(&b"movie.mp4"[..]))
            .await
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        let (decoded, eof) = vfs
            .read(&file, 65_535, 32)
            .await
            .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
        assert_eq!(
            decoded.as_ref(),
            plaintext.get(65_535..65_567).ok_or("range")?
        );
        assert!(!eof);
        let export = serve_nfs3(reader, manifest).await?;
        assert!(export.port() > 0);
        drop(export);
        Ok::<(), Box<dyn Error>>(())
    }
    .await;
    let _ = std::fs::remove_dir_all(root);
    result
}
