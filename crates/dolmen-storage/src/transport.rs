// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use dolmen_format::{SealedPack, StorageProfile, encode_hex, random_id};
use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, Operator, options::ReadOptions, services};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, StorageError};
use crate::path::{create_private_dir_all, safe_virtual_path, validate_canonical, validate_raw};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RepositoryLocation {
    Local(PathBuf),
    S3 {
        bucket: String,
        root: String,
        endpoint: Option<String>,
        region: Option<String>,
    },
    B2 {
        bucket: String,
        bucket_id: Option<String>,
        root: String,
    },
    WebDav {
        endpoint: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryDescriptor {
    pub canonical: String,
    pub profile: StorageProfile,
    pub location: RepositoryLocation,
}

impl RepositoryDescriptor {
    pub fn parse(raw: &str, profile: Option<StorageProfile>) -> Result<Self> {
        if !raw.contains("://") {
            let path = std::path::absolute(raw)?;
            let canonical = path.to_string_lossy().into_owned();
            return Ok(Self {
                canonical,
                profile: profile.unwrap_or(StorageProfile::SyncFolder),
                location: RepositoryLocation::Local(path),
            });
        }
        let url = Url::parse(raw).map_err(|_| StorageError::InvalidRequest)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(StorageError::InvalidRequest);
        }
        let scheme = url.scheme();
        let bucket = url
            .host_str()
            .ok_or(StorageError::InvalidRequest)?
            .to_owned();
        let root = url.path().trim_matches('/').to_owned();
        let query = url
            .query_pairs()
            .into_owned()
            .collect::<std::collections::BTreeMap<_, _>>();
        let location = match scheme {
            "s3" | "r2" => RepositoryLocation::S3 {
                bucket,
                root,
                endpoint: query.get("endpoint").cloned(),
                region: query.get("region").cloned(),
            },
            "b2" => RepositoryLocation::B2 {
                bucket,
                bucket_id: query.get("bucket_id").cloned(),
                root,
            },
            "webdav" => {
                let mut endpoint = url.clone();
                endpoint
                    .set_scheme("https")
                    .map_err(|_| StorageError::InvalidRequest)?;
                endpoint.set_query(None);
                RepositoryLocation::WebDav {
                    endpoint: endpoint.to_string(),
                }
            }
            _ => return Err(StorageError::Unsupported),
        };
        Ok(Self {
            canonical: raw.to_owned(),
            profile: profile.unwrap_or(StorageProfile::ObjectStore),
            location,
        })
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CloudCredentials {
    access_id: Zeroizing<String>,
    secret: Zeroizing<String>,
}

impl CloudCredentials {
    pub fn new(access_id: String, secret: String) -> Self {
        Self {
            access_id: Zeroizing::new(access_id),
            secret: Zeroizing::new(secret),
        }
    }
}

impl std::fmt::Debug for CloudCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CloudCredentials([redacted])")
    }
}

struct HydratedPack {
    path: PathBuf,
    bytes: u64,
}

pub struct Repository {
    descriptor: RepositoryDescriptor,
    operator: Operator,
    sync_root: Option<PathBuf>,
    staging_root: Option<PathBuf>,
    hydrated: Mutex<VecDeque<HydratedPack>>,
    hydrated_bytes: Mutex<u64>,
    read_counts: Mutex<BTreeMap<String, u64>>,
}

impl Repository {
    pub fn create(
        descriptor: RepositoryDescriptor,
        credentials: Option<&CloudCredentials>,
    ) -> Result<Self> {
        if let RepositoryLocation::Local(path) = &descriptor.location {
            validate_raw(path)?;
            if path.exists() {
                let metadata = std::fs::symlink_metadata(path)?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(StorageError::PathIsolation);
                }
            } else {
                create_private_dir_all(path)?;
            }
        }
        Self::open(descriptor, credentials)
    }

    pub fn open(
        mut descriptor: RepositoryDescriptor,
        credentials: Option<&CloudCredentials>,
    ) -> Result<Self> {
        let (operator, sync_root, staging_root) = match &descriptor.location {
            RepositoryLocation::Local(path) => {
                let canonical = std::fs::canonicalize(path)?;
                validate_canonical(&canonical)?;
                let root_text = canonical.to_str().ok_or(StorageError::InvalidRequest)?;
                let operator = Operator::new(services::Fs::default().root(root_text))?;
                let hash = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
                let shard = hash
                    .as_str()
                    .get(..16)
                    .ok_or(StorageError::InvalidRequest)?;
                let staging = canonical
                    .parent()
                    .map(|parent| parent.join(".dolmen-staging").join(shard))
                    .unwrap_or_else(|| canonical.join(".dolmen-staging").join(shard));
                create_private_dir_all(&staging)?;
                descriptor.canonical = canonical.to_string_lossy().into_owned();
                (operator, Some(canonical), Some(staging))
            }
            RepositoryLocation::S3 {
                bucket,
                root,
                endpoint,
                region,
            } => {
                let mut builder = services::S3::default()
                    .bucket(bucket)
                    .root(root)
                    .disable_config_load()
                    .disable_ec2_metadata();
                if let Some(endpoint) = endpoint {
                    validate_endpoint(endpoint)?;
                    builder = builder.endpoint(endpoint);
                }
                if let Some(region) = region {
                    builder = builder.region(region);
                }
                if let Some(credentials) = credentials {
                    builder = builder
                        .access_key_id(&credentials.access_id)
                        .secret_access_key(&credentials.secret);
                }
                (Operator::new(builder)?, None, None)
            }
            RepositoryLocation::B2 {
                bucket,
                bucket_id,
                root,
            } => {
                let mut builder = services::B2::default().bucket(bucket).root(root);
                if let Some(bucket_id) = bucket_id {
                    builder = builder.bucket_id(bucket_id);
                }
                if let Some(credentials) = credentials {
                    builder = builder
                        .application_key_id(&credentials.access_id)
                        .application_key(&credentials.secret);
                }
                (Operator::new(builder)?, None, None)
            }
            RepositoryLocation::WebDav { endpoint } => {
                validate_endpoint(endpoint)?;
                let mut builder = services::Webdav::default().endpoint(endpoint);
                if let Some(credentials) = credentials {
                    builder = builder
                        .username(&credentials.access_id)
                        .password(&credentials.secret);
                }
                (Operator::new(builder)?, None, None)
            }
        };
        let operator = operator
            .layer(
                TimeoutLayer::default()
                    .with_timeout(Duration::from_secs(30))
                    .with_io_timeout(Duration::from_secs(30)),
            )
            .layer(RetryLayer::default().with_max_times(3).with_jitter());
        Ok(Self {
            descriptor,
            operator,
            sync_root,
            staging_root,
            hydrated: Mutex::new(VecDeque::new()),
            hydrated_bytes: Mutex::new(0),
            read_counts: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn read_counts(&self) -> BTreeMap<String, u64> {
        self.read_counts
            .lock()
            .map(|counts| counts.clone())
            .unwrap_or_default()
    }

    pub fn clear_read_counts(&self) {
        if let Ok(mut counts) = self.read_counts.lock() {
            counts.clear();
        }
    }

    fn record_read(&self, path: &str) {
        if let Ok(mut counts) = self.read_counts.lock() {
            let prefix = path.split('/').next().unwrap_or(path).to_owned();
            counts
                .entry(prefix)
                .and_modify(|count| *count = count.saturating_add(1))
                .or_insert(1);
        }
    }

    pub fn descriptor(&self) -> &RepositoryDescriptor {
        &self.descriptor
    }

    pub async fn initialize_layout(&self) -> Result<()> {
        if self.sync_root.is_some() {
            self.operator.create_dir("nursery/").await?;
            for shard in 0..=255_u16 {
                let directory = format!("{shard:02x}");
                self.operator
                    .create_dir(&format!("data/{directory}/"))
                    .await?;
                self.operator
                    .create_dir(&format!("meta/{directory}/"))
                    .await?;
                self.operator
                    .create_dir(&format!("catalog/{directory}/"))
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn write_header(&self, bytes: &[u8]) -> Result<()> {
        let previous = self
            .read_header()
            .await
            .ok()
            .filter(|bytes| dolmen_crypto::Header::decode(bytes).is_ok());
        let previous = match previous {
            Some(previous) => previous,
            None => self
                .read_header_backup()
                .await
                .ok()
                .filter(|bytes| dolmen_crypto::Header::decode(bytes).is_ok())
                .unwrap_or_else(|| bytes.to_vec()),
        };
        self.write_header_object("repo.header.bak", &previous)
            .await?;
        self.write_header_object("repo.header", bytes).await
    }

    async fn write_header_object(&self, path: &str, bytes: &[u8]) -> Result<()> {
        for attempt in 0..4_u8 {
            match self.write_object(path, bytes).await {
                Ok(()) => return Ok(()),
                Err(_) if cfg!(windows) && attempt < 3 => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => return Err(error),
            }
        }
        Err(StorageError::Transport)
    }

    pub async fn read_header(&self) -> Result<Vec<u8>> {
        self.read_whole("repo.header", 65_536).await
    }

    pub async fn read_header_backup(&self) -> Result<Vec<u8>> {
        self.read_whole("repo.header.bak", 65_536).await
    }

    pub async fn write_pack(&self, pack: &SealedPack) -> Result<()> {
        self.write_object(&pack.path, &pack.bytes).await
    }

    pub async fn write_object(&self, path: &str, bytes: &[u8]) -> Result<()> {
        safe_virtual_path(path)?;
        if self.sync_root.is_some() {
            self.sync_write(path, bytes).await?;
        } else {
            self.operator.write(path, bytes.to_vec()).await?;
            let metadata = self.operator.stat(path).await?;
            if metadata.content_length()
                != u64::try_from(bytes.len()).map_err(|_| StorageError::InvalidRequest)?
            {
                return Err(StorageError::Integrity);
            }
        }
        Ok(())
    }

    pub async fn read_whole(&self, path: &str, maximum: usize) -> Result<Vec<u8>> {
        self.record_read(path);
        let metadata = self.operator.stat(path).await?;
        let length =
            usize::try_from(metadata.content_length()).map_err(|_| StorageError::InvalidRequest)?;
        if length > maximum {
            return Err(StorageError::Integrity);
        }
        let bytes = self.operator.read(path).await?.to_vec();
        if bytes.len() != length {
            return Err(StorageError::Integrity);
        }
        Ok(bytes)
    }

    pub async fn read_exact(&self, path: &str, start: u64, end: u64) -> Result<Vec<u8>> {
        self.record_read(path);
        if end < start || end - start > 64 * 1024 * 1024 {
            return Err(StorageError::InvalidRequest);
        }
        let expected = usize::try_from(end - start).map_err(|_| StorageError::InvalidRequest)?;
        let options = ReadOptions {
            range: (start..end).into(),
            ..Default::default()
        };
        let bytes = self.operator.read_options(path, options).await?.to_vec();
        if bytes.len() != expected {
            return Err(StorageError::Integrity);
        }
        Ok(bytes)
    }

    pub async fn size(&self, path: &str) -> Result<u64> {
        self.record_read(path);
        Ok(self.operator.stat(path).await?.content_length())
    }

    pub async fn exists(&self, path: &str) -> Result<bool> {
        self.record_read(path);
        match self.operator.stat(path).await {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(_) => Err(StorageError::Transport),
        }
    }

    pub async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.record_read(prefix);
        let entries = self.operator.list_with(prefix).recursive(true).await?;
        Ok(entries
            .into_iter()
            .filter(|entry| {
                entry.metadata().is_file()
                    && !entry.path().starts_with(".dolmen-staging/")
                    && entry.path() != ".dolmen-staging"
            })
            .map(|entry| entry.path().to_owned())
            .collect())
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        safe_virtual_path(path)?;
        self.operator.delete(path).await?;
        Ok(())
    }

    pub async fn mark_hydrated(&self, pack_path: &str, bytes: u64) -> Result<()> {
        let Some(root) = &self.sync_root else {
            return Ok(());
        };
        let local = root.join(safe_virtual_path(pack_path)?);
        let path = local.clone();
        tokio::task::spawn_blocking(move || hydrate_one(&path))
            .await
            .map_err(|_| StorageError::Task)??;
        let mut evicted = Vec::new();
        {
            let mut queue = self.hydrated.lock().map_err(|_| StorageError::Task)?;
            let mut total = self.hydrated_bytes.lock().map_err(|_| StorageError::Task)?;
            queue.push_back(HydratedPack { path: local, bytes });
            *total = total.saturating_add(bytes);
            while *total > 4 * 1024 * 1024 * 1024 {
                let Some(old) = queue.pop_front() else {
                    break;
                };
                *total = total.saturating_sub(old.bytes);
                evicted.push(old.path);
            }
        }
        for path in evicted {
            dehydrate_best_effort(&path);
        }
        Ok(())
    }

    async fn sync_write(&self, path: &str, bytes: &[u8]) -> Result<()> {
        let root = self
            .sync_root
            .as_ref()
            .ok_or(StorageError::InvalidRequest)?;
        let staging = self
            .staging_root
            .as_ref()
            .ok_or(StorageError::InvalidRequest)?;
        let relative = safe_virtual_path(path)?;
        let destination = root.join(&relative);
        if let Some(parent) = destination.parent() {
            if !parent.exists() {
                create_private_dir_all(parent)?;
            }
            let canonical = std::fs::canonicalize(parent)?;
            validate_canonical(&canonical)?;
        }
        let unique = encode_hex(&random_id()?);
        let mut temporary = staging.join(format!("{unique}.tmp"));
        let mut result = write_async(&temporary, &destination, bytes, &unique).await?;
        if result
            .as_ref()
            .is_err_and(|error| error.raw_os_error() == Some(17))
        {
            let _ = std::fs::remove_file(&temporary);
            let hash = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
            let shard = hash
                .as_str()
                .get(..16)
                .ok_or(StorageError::InvalidRequest)?;
            let fallback = root.join(".dolmen-staging").join(shard);
            create_private_dir_all(&fallback)?;
            let unique = encode_hex(&random_id()?);
            temporary = fallback.join(format!("{unique}.tmp"));
            result = write_async(&temporary, &destination, bytes, &unique).await?;
        }
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result.map_err(Into::into)
    }
}

async fn write_async(
    temporary: &Path,
    destination: &Path,
    bytes: &[u8],
    unique: &str,
) -> Result<std::io::Result<()>> {
    let temporary = temporary.to_owned();
    let destination = destination.to_owned();
    let bytes = bytes.to_vec();
    let unique = unique.to_owned();
    tokio::task::spawn_blocking(move || write_staged(&temporary, &destination, &bytes, &unique))
        .await
        .map_err(|_| StorageError::Task)
}

fn write_staged(
    temporary: &Path,
    destination: &Path,
    bytes: &[u8],
    unique: &str,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if destination.exists() {
        let backup = destination.with_extension(format!("dolmen-backup-{unique}"));
        std::fs::rename(destination, &backup)?;
        if let Err(error) = std::fs::rename(temporary, destination) {
            let _ = std::fs::rename(&backup, destination);
            return Err(error);
        }
        std::fs::remove_file(backup)?;
    } else {
        std::fs::rename(temporary, destination)?;
    }
    #[cfg(unix)]
    if let Some(parent) = destination.parent() {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn hydrate_one(path: &Path) -> Result<()> {
    let file = std::fs::File::open(path)?;
    let mut byte = [0_u8; 1];
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        let _ = file.read_at(&mut byte, 0)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let _ = file.seek_read(&mut byte, 0)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn dehydrate_best_effort(path: &Path) {
    let _ = std::process::Command::new("brctl")
        .arg("evict")
        .arg(path)
        .status();
}

#[cfg(not(target_os = "macos"))]
fn dehydrate_best_effort(path: &Path) {
    let _ = path;
}

fn validate_endpoint(endpoint: &str) -> Result<()> {
    let url = Url::parse(endpoint).map_err(|_| StorageError::InvalidRequest)?;
    if !matches!(url.scheme(), "https" | "http")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(StorageError::InvalidRequest);
    }
    Ok(())
}
