// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use bytes::Bytes;
use dolmen_format::{FileEnvelopeEntry, SnapshotEnvelope, ThumbnailFormat};
use dolmen_storage::{RepositoryReader, SnapshotManifest};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::error::{Result, StreamError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountHydrationMode {
    SmartOnDemand,
    MetadataOnly,
}

#[derive(Clone)]
pub struct VfsEntry {
    pub path: String,
    pub directory: bool,
    pub size: u64,
    pub modified_unix: u64,
    pub created_unix: Option<u64>,
    pub mime_type: String,
    pub snapshot_id: Option<String>,
    pub content_path: Option<String>,
    pub inline: Option<Bytes>,
}

#[derive(Clone)]
pub struct Vfs {
    reader: RepositoryReader,
    entries: BTreeMap<String, VfsEntry>,
    hydration: Arc<RwLock<MountHydrationMode>>,
    manifests: Arc<std::sync::Mutex<HashMap<String, Arc<SnapshotManifest>>>>,
    last_io: Arc<std::sync::Mutex<std::time::Instant>>,
}

impl Vfs {
    pub fn new(
        reader: RepositoryReader,
        snapshots: Vec<SnapshotEnvelope>,
        snapshot_id: Option<&str>,
        hydration: MountHydrationMode,
    ) -> Result<Self> {
        let single = snapshot_id.is_some();
        let snapshots = if let Some(id) = snapshot_id {
            snapshots
                .into_iter()
                .filter(|envelope| envelope.id_hex().eq_ignore_ascii_case(id))
                .collect()
        } else {
            snapshots
        };
        if snapshots.is_empty() {
            return Err(StreamError::InvalidRequest);
        }
        let mut tree = Self {
            reader,
            entries: BTreeMap::new(),
            hydration: Arc::new(RwLock::new(hydration)),
            manifests: Arc::new(std::sync::Mutex::new(HashMap::new())),
            last_io: Arc::new(std::sync::Mutex::new(std::time::Instant::now())),
        };
        tree.insert_directory("/", 0)?;
        let latest = snapshots
            .iter()
            .max_by_key(|envelope| envelope.created_unix);
        for envelope in &snapshots {
            let prefix = if single {
                String::new()
            } else {
                format!("/snapshots/{}", snapshot_label(envelope))
            };
            tree.insert_snapshot(envelope, &prefix)?;
        }
        if !single && let Some(latest) = latest {
            tree.insert_snapshot(latest, "/latest")?;
        }
        for sentinel in [".metadata_never_index", ".ql_disablethumbnails"] {
            tree.insert_file(VfsEntry {
                path: format!("/{sentinel}"),
                directory: false,
                size: 0,
                modified_unix: 0,
                created_unix: Some(0),
                mime_type: "application/octet-stream".to_owned(),
                snapshot_id: None,
                content_path: None,
                inline: Some(Bytes::new()),
            })?;
        }
        Ok(tree)
    }

    pub fn hydration(&self) -> Arc<RwLock<MountHydrationMode>> {
        self.hydration.clone()
    }

    pub fn last_io(&self) -> Arc<std::sync::Mutex<std::time::Instant>> {
        self.last_io.clone()
    }

    fn touch(&self) {
        if let Ok(mut last_io) = self.last_io.lock() {
            *last_io = std::time::Instant::now();
        }
    }

    pub fn seed_manifest(&self, manifest: SnapshotManifest) -> Result<()> {
        self.manifests
            .lock()
            .map_err(|_| StreamError::Storage)?
            .insert(manifest.id_hex(), Arc::new(manifest));
        Ok(())
    }

    pub fn entry(&self, path: &str) -> Result<VfsEntry> {
        self.touch();
        if is_junk_path(path) {
            return Err(StreamError::InvalidRequest);
        }
        let path = normalize_path(path)?;
        self.entries.get(&path).cloned().ok_or(StreamError::Range)
    }

    pub fn list(&self, path: &str) -> Result<Vec<VfsEntry>> {
        self.touch();
        let path = normalize_path(path)?;
        if !self.entries.get(&path).is_some_and(|entry| entry.directory) {
            return Err(StreamError::InvalidRequest);
        }
        Ok(self
            .entries
            .values()
            .filter(|entry| {
                entry.path != path && parent_path(&entry.path) == path && !is_junk_path(&entry.path)
            })
            .cloned()
            .collect())
    }

    pub fn paths(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    pub async fn read_entry(&self, entry: &VfsEntry, offset: u64, length: u64) -> Result<Bytes> {
        self.touch();
        if entry.directory {
            return Err(StreamError::InvalidRequest);
        }
        if offset >= entry.size || length == 0 {
            return Ok(Bytes::new());
        }
        let length = length.min(entry.size.saturating_sub(offset));
        if let Some(inline) = &entry.inline {
            let start = usize::try_from(offset).map_err(|_| StreamError::Range)?;
            let end = usize::try_from(offset + length).map_err(|_| StreamError::Range)?;
            return Ok(inline.slice(start..end));
        }
        if *self.hydration.read().await == MountHydrationMode::MetadataOnly {
            return Err(StreamError::Forbidden);
        }
        let snapshot_id = entry
            .snapshot_id
            .as_ref()
            .ok_or(StreamError::InvalidRequest)?;
        let content_path = entry
            .content_path
            .as_ref()
            .ok_or(StreamError::InvalidRequest)?;
        let manifest = self.manifest(snapshot_id).await?;
        let plaintext = self
            .reader
            .read_file_range(&manifest, content_path, offset, length)
            .await?;
        Ok(Bytes::from(plaintext.to_vec()))
    }

    async fn manifest(&self, snapshot_id: &str) -> Result<Arc<SnapshotManifest>> {
        if let Some(manifest) = self
            .manifests
            .lock()
            .map_err(|_| StreamError::Storage)?
            .get(snapshot_id)
            .cloned()
        {
            return Ok(manifest);
        }
        let manifest = Arc::new(self.reader.find_snapshot(snapshot_id).await?.0);
        self.manifests
            .lock()
            .map_err(|_| StreamError::Storage)?
            .insert(snapshot_id.to_owned(), manifest.clone());
        Ok(manifest)
    }

    fn insert_snapshot(&mut self, envelope: &SnapshotEnvelope, prefix: &str) -> Result<()> {
        let root = if prefix.is_empty() {
            "/".to_owned()
        } else {
            prefix.to_owned()
        };
        self.insert_directory(&root, envelope.created_unix)?;
        let metadata_root = under(&root, ".dolmen-meta");
        self.insert_directory(&metadata_root, envelope.created_unix)?;
        for entry in &envelope.entries {
            let path = under(&root, &entry.path);
            self.insert_file(VfsEntry {
                path,
                directory: false,
                size: entry.size,
                modified_unix: entry.modified_unix,
                created_unix: entry.created_unix,
                mime_type: entry.mime_type.clone(),
                snapshot_id: Some(envelope.id_hex()),
                content_path: Some(entry.path.clone()),
                inline: None,
            })?;
            let metadata = metadata_json(envelope, entry)?;
            let size = u64::try_from(metadata.len()).map_err(|_| StreamError::InvalidRequest)?;
            self.insert_file(VfsEntry {
                path: under(&metadata_root, &format!("{}.json", entry.path)),
                directory: false,
                size,
                modified_unix: entry.modified_unix,
                created_unix: entry.created_unix,
                mime_type: "application/json".to_owned(),
                snapshot_id: None,
                content_path: None,
                inline: Some(Bytes::from(metadata)),
            })?;
            if let Some(thumbnail) = &entry.thumbnail {
                let (extension, mime) = match thumbnail.format {
                    ThumbnailFormat::Bmp => ("bmp", "image/bmp"),
                    ThumbnailFormat::Png => ("png", "image/png"),
                    ThumbnailFormat::Jpeg => ("jpg", "image/jpeg"),
                };
                let size = u64::try_from(thumbnail.bytes.len())
                    .map_err(|_| StreamError::InvalidRequest)?;
                self.insert_file(VfsEntry {
                    path: under(&metadata_root, &format!("{}.thumb.{extension}", entry.path)),
                    directory: false,
                    size,
                    modified_unix: entry.modified_unix,
                    created_unix: entry.created_unix,
                    mime_type: mime.to_owned(),
                    snapshot_id: None,
                    content_path: None,
                    inline: Some(Bytes::from(thumbnail.bytes.clone())),
                })?;
            }
        }
        Ok(())
    }

    fn insert_directory(&mut self, path: &str, modified_unix: u64) -> Result<()> {
        let path = normalize_path(path)?;
        self.entries.entry("/".to_owned()).or_insert(VfsEntry {
            path: "/".to_owned(),
            directory: true,
            size: 0,
            modified_unix,
            created_unix: Some(modified_unix),
            mime_type: "inode/directory".to_owned(),
            snapshot_id: None,
            content_path: None,
            inline: None,
        });
        let mut current = String::from("/");
        for component in path.split('/').filter(|component| !component.is_empty()) {
            if current != "/" {
                current.push('/');
            }
            current.push_str(component);
            if self
                .entries
                .get(&current)
                .is_some_and(|entry| !entry.directory)
            {
                return Err(StreamError::InvalidRequest);
            }
            self.entries.entry(current.clone()).or_insert(VfsEntry {
                path: current.clone(),
                directory: true,
                size: 0,
                modified_unix,
                created_unix: Some(modified_unix),
                mime_type: "inode/directory".to_owned(),
                snapshot_id: None,
                content_path: None,
                inline: None,
            });
        }
        Ok(())
    }

    fn insert_file(&mut self, entry: VfsEntry) -> Result<()> {
        let parent = parent_path(&entry.path);
        self.insert_directory(&parent, entry.modified_unix)?;
        if self
            .entries
            .get(&entry.path)
            .is_some_and(|entry| entry.directory)
        {
            return Err(StreamError::InvalidRequest);
        }
        self.entries.insert(entry.path.clone(), entry);
        Ok(())
    }
}

pub fn normalize_path(path: &str) -> Result<String> {
    if path.contains('\0') || path.contains('\\') {
        return Err(StreamError::InvalidRequest);
    }
    let mut output = String::from("/");
    for component in path.split('/').filter(|component| !component.is_empty()) {
        if component == ".." {
            return Err(StreamError::InvalidRequest);
        }
        if component == "." {
            continue;
        }
        if output != "/" {
            output.push('/');
        }
        output.push_str(component);
    }
    Ok(output)
}

fn under(root: &str, relative: &str) -> String {
    if root == "/" {
        format!("/{relative}")
    } else {
        format!("{root}/{relative}")
    }
}

pub fn parent_path(path: &str) -> String {
    let path = path.trim_end_matches('/');
    path.rsplit_once('/')
        .map(|(parent, _)| {
            if parent.is_empty() {
                "/".to_owned()
            } else {
                parent.to_owned()
            }
        })
        .unwrap_or_else(|| "/".to_owned())
}

pub fn is_junk_path(path: &str) -> bool {
    path.split('/').any(|component| {
        let lower = component.to_ascii_lowercase();
        lower.starts_with("._")
            || lower.starts_with(".trash")
            || matches!(
                lower.as_str(),
                ".ds_store"
                    | "desktop.ini"
                    | "thumbs.db"
                    | "folder.jpg"
                    | "autorun.inf"
                    | ".spotlight-v100"
                    | "$recycle.bin"
            )
    })
}

fn metadata_json(envelope: &SnapshotEnvelope, entry: &FileEnvelopeEntry) -> Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "path": entry.path,
        "snapshot_id": envelope.id_hex(),
        "generation": envelope.generation,
        "size": entry.size,
        "size_formatted": format_bytes(entry.size),
        "modified_unix": entry.modified_unix,
        "modified": format_unix(entry.modified_unix),
        "created_unix": entry.created_unix,
        "created": entry.created_unix.map(format_unix),
        "mime_type": entry.mime_type,
        "width": entry.width,
        "height": entry.height,
        "duration_ms": entry.duration_ms,
        "preview_snippet": entry.preview_snippet,
    }))
    .map_err(|_| StreamError::InvalidRequest)
}

pub fn format_unix(seconds: u64) -> String {
    let seconds = seconds.min(253_402_300_799);
    let days = seconds / 86_400;
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(i64::try_from(days).unwrap_or(0));
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3600,
        day_seconds % 3600 / 60,
        day_seconds % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

fn snapshot_label(envelope: &SnapshotEnvelope) -> String {
    let timestamp = format_unix(envelope.created_unix)
        .replace(':', "")
        .replace('T', "_");
    let timestamp = timestamp.trim_end_matches('Z');
    let tag = envelope
        .tags
        .first()
        .map(|tag| {
            tag.chars()
                .filter(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
                })
                .take(24)
                .collect::<String>()
        })
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| "snapshot".to_owned());
    let id = envelope.id_hex();
    let short = id.get(..8).unwrap_or(&id);
    format!("{timestamp}_{tag}_{short}")
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0_usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS.get(unit).unwrap_or(&"B"))
}
