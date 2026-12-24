// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use dolmen_format::{Extent, SeekTable, encode_hex};
use serde::{Deserialize, Serialize};

use crate::error::{Result, StorageError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub version: u16,
    pub generation: u64,
    pub id: [u8; 16],
    pub created_unix: u64,
    pub epoch: u32,
    pub tags: Vec<String>,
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
