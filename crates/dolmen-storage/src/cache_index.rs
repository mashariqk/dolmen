// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::path::Path;
use std::sync::Mutex;

use dolmen_crypto::{open_blob, seal_blob};
use dolmen_format::SnapshotEnvelope;
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::error::{Result, StorageError};
use crate::manifest::FileEntry;
use crate::path::{canonical_source, create_private_dir_all, validate_raw};

pub struct EncryptedIndex {
    connection: Mutex<Connection>,
    key: Zeroizing<[u8; 32]>,
}

impl EncryptedIndex {
    pub fn open(path: &Path, key: [u8; 32]) -> Result<Self> {
        validate_raw(path)?;
        if let Some(parent) = path.parent() {
            create_private_dir_all(parent)?;
        }
        if path.exists() {
            canonical_source(path)?;
        } else {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            drop(options.open(path)?);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS stat_cache (
                 path_hash BLOB PRIMARY KEY,
                 size INTEGER NOT NULL,
                 modified INTEGER NOT NULL,
                 sealed_entry BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS envelope_cache (
                 snapshot_id BLOB PRIMARY KEY,
                 generation INTEGER NOT NULL,
                 sealed_envelope BLOB NOT NULL
             );",
        )?;
        Ok(Self {
            connection: Mutex::new(connection),
            key: Zeroizing::new(key),
        })
    }

    pub fn lookup(
        &self,
        source_path: &str,
        virtual_path: &str,
        size: u64,
        modified_unix: u64,
    ) -> Result<Option<FileEntry>> {
        let hash = path_hash(&self.key, source_path);
        let size_integer = i64::try_from(size).map_err(|_| StorageError::InvalidRequest)?;
        let modified_integer =
            i64::try_from(modified_unix).map_err(|_| StorageError::InvalidRequest)?;
        let connection = self.connection.lock().map_err(|_| StorageError::Index)?;
        let sealed = connection
            .query_row(
                "SELECT sealed_entry FROM stat_cache WHERE path_hash = ?1 AND size = ?2 AND modified = ?3",
                params![hash.as_slice(), size_integer, modified_integer],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let Ok(plaintext) = open_blob(&self.key, &cache_aad(&hash), &sealed) else {
            return Ok(None);
        };
        let entry: FileEntry = postcard::from_bytes(&plaintext)?;
        if entry.path != virtual_path || entry.size != size || entry.modified_unix != modified_unix
        {
            return Ok(None);
        }
        Ok(Some(entry))
    }

    pub fn lookup_envelope(
        &self,
        id: &[u8; 16],
        expected_path: &str,
    ) -> Result<Option<SnapshotEnvelope>> {
        let connection = self.connection.lock().map_err(|_| StorageError::Index)?;
        let cached = connection
            .query_row(
                "SELECT generation, sealed_envelope FROM envelope_cache WHERE snapshot_id = ?1",
                params![id.as_slice()],
                |row| {
                    let generation = row.get::<_, i64>(0)?;
                    let sealed = row.get::<_, Vec<u8>>(1)?;
                    Ok((generation, sealed))
                },
            )
            .optional()?;
        drop(connection);
        let Some((generation, sealed)) = cached else {
            return Ok(None);
        };
        let generation = u64::try_from(generation).map_err(|_| StorageError::Index)?;
        let Ok(plaintext) = open_blob(&self.key, &envelope_aad(id, generation), &sealed) else {
            return Ok(None);
        };
        let envelope: SnapshotEnvelope = postcard::from_bytes(&plaintext)?;
        if &envelope.id != id
            || envelope.generation != generation
            || envelope.manifest_path != expected_path
        {
            return Ok(None);
        }
        Ok(Some(envelope))
    }

    pub fn store_envelope(&self, envelope: &SnapshotEnvelope) -> Result<()> {
        let generation = i64::try_from(envelope.generation).map_err(|_| StorageError::Index)?;
        let plaintext = Zeroizing::new(postcard::to_stdvec(envelope)?);
        let sealed = seal_blob(
            &self.key,
            &envelope_aad(&envelope.id, envelope.generation),
            &plaintext,
        )?;
        let connection = self.connection.lock().map_err(|_| StorageError::Index)?;
        connection.execute(
            "INSERT INTO envelope_cache (snapshot_id, generation, sealed_envelope) VALUES (?1, ?2, ?3)
             ON CONFLICT(snapshot_id) DO UPDATE SET generation = excluded.generation, sealed_envelope = excluded.sealed_envelope",
            params![envelope.id.as_slice(), generation, sealed],
        )?;
        Ok(())
    }

    pub fn clear(&self) -> Result<()> {
        let connection = self.connection.lock().map_err(|_| StorageError::Index)?;
        connection.execute_batch("DELETE FROM stat_cache; DELETE FROM envelope_cache;")?;
        Ok(())
    }

    pub fn store(&self, source_path: &str, entry: &FileEntry) -> Result<()> {
        let hash = path_hash(&self.key, source_path);
        let plaintext = Zeroizing::new(postcard::to_stdvec(entry)?);
        let sealed = seal_blob(&self.key, &cache_aad(&hash), &plaintext)?;
        let size = i64::try_from(entry.size).map_err(|_| StorageError::InvalidRequest)?;
        let modified =
            i64::try_from(entry.modified_unix).map_err(|_| StorageError::InvalidRequest)?;
        let connection = self.connection.lock().map_err(|_| StorageError::Index)?;
        connection.execute(
            "INSERT INTO stat_cache (path_hash, size, modified, sealed_entry) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(path_hash) DO UPDATE SET size = excluded.size, modified = excluded.modified, sealed_entry = excluded.sealed_entry",
            params![hash.as_slice(), size, modified, sealed],
        )?;
        Ok(())
    }
}

fn path_hash(key: &[u8; 32], path: &str) -> [u8; 32] {
    *blake3::keyed_hash(key, path.as_bytes()).as_bytes()
}

fn envelope_aad(id: &[u8; 16], generation: u64) -> Vec<u8> {
    let mut aad = b"dlmn.cache.envelope.v1".to_vec();
    aad.extend_from_slice(id);
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

fn cache_aad(hash: &[u8; 32]) -> Vec<u8> {
    let mut aad = b"dlmn.cache.v1".to_vec();
    aad.extend_from_slice(hash);
    aad
}
