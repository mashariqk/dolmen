// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use dolmen_format::{FileEnvelopeEntry, SnapshotEnvelope};
use dolmen_storage::{RepositoryReader, SnapshotManifest, canonical_restore_root};
use nfs3_server::nfs3_types::nfs3::{
    fattr3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, specdata3,
};
use nfs3_server::tcp::{Builder, NFSTcp};
use nfs3_server::vfs::{
    DirEntryPlus, FileHandleU64, NextResult, NfsReadFileSystem, ReadDirPlusIterator,
};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use crate::error::StreamError;
use crate::vfs::{MountHydrationMode, Vfs, VfsEntry, parent_path};

pub struct SnapshotVfs {
    vfs: Vfs,
    nodes: BTreeMap<u64, VfsEntry>,
    ids: BTreeMap<String, u64>,
}

impl SnapshotVfs {
    pub fn new(reader: RepositoryReader, manifest: SnapshotManifest) -> crate::Result<Self> {
        let id = manifest.id_hex();
        let envelope = manifest_envelope(&manifest);
        let vfs = Vfs::new(
            reader,
            vec![envelope],
            Some(&id),
            MountHydrationMode::SmartOnDemand,
        )?;
        vfs.seed_manifest(manifest)?;
        Self::from_vfs(vfs)
    }

    pub fn with_envelopes(
        reader: RepositoryReader,
        envelopes: Vec<SnapshotEnvelope>,
        snapshot_id: Option<&str>,
        hydration: MountHydrationMode,
    ) -> crate::Result<Self> {
        Self::from_vfs(Vfs::new(reader, envelopes, snapshot_id, hydration)?)
    }

    fn from_vfs(vfs: Vfs) -> crate::Result<Self> {
        let mut nodes = BTreeMap::new();
        let mut ids = BTreeMap::new();
        for (index, path) in vfs.paths().into_iter().enumerate() {
            let id = if path == "/" {
                1
            } else {
                u64::try_from(index)
                    .ok()
                    .and_then(|index| index.checked_add(1))
                    .ok_or(StreamError::InvalidRequest)?
            };
            let entry = vfs.entry(&path)?;
            ids.insert(path, id);
            nodes.insert(id, entry);
        }
        Ok(Self { vfs, nodes, ids })
    }

    pub fn paths(&self) -> Vec<String> {
        self.ids.keys().cloned().collect()
    }

    fn node(&self, id: &FileHandleU64) -> Result<&VfsEntry, nfsstat3> {
        self.nodes.get(&id.as_u64()).ok_or(nfsstat3::NFS3ERR_NOENT)
    }

    fn children(&self, parent: &VfsEntry, cookie: u64) -> Vec<DirEntryPlus<FileHandleU64>> {
        self.vfs
            .list(&parent.path)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| {
                let id = *self.ids.get(&entry.path)?;
                if id <= cookie {
                    return None;
                }
                let name = entry.path.rsplit('/').next().unwrap_or(&entry.path);
                Some(DirEntryPlus {
                    fileid: id,
                    name: filename3::from(name.as_bytes().to_vec()),
                    cookie: id,
                    name_attributes: Some(attr(&entry, id)),
                    name_handle: Some(FileHandleU64::from(id)),
                })
            })
            .collect()
    }
}

impl NfsReadFileSystem for SnapshotVfs {
    type Handle = FileHandleU64;

    fn root_dir(&self) -> Self::Handle {
        FileHandleU64::from(1)
    }

    fn lookup(
        &self,
        dirid: &Self::Handle,
        filename: &filename3<'_>,
    ) -> impl Future<Output = Result<Self::Handle, nfsstat3>> + Send {
        let result = (|| {
            let directory = self.node(dirid)?;
            if !directory.directory {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            }
            if filename.as_ref() == b"." {
                return Ok(*dirid);
            }
            if filename.as_ref() == b".." {
                let parent = parent_path(&directory.path);
                let id = self.ids.get(&parent).copied().unwrap_or(1);
                return Ok(FileHandleU64::from(id));
            }
            let path = if directory.path == "/" {
                format!("/{}", String::from_utf8_lossy(filename.as_ref()))
            } else {
                format!(
                    "{}/{}",
                    directory.path,
                    String::from_utf8_lossy(filename.as_ref())
                )
            };
            self.ids
                .get(&path)
                .copied()
                .map(FileHandleU64::from)
                .ok_or(nfsstat3::NFS3ERR_NOENT)
        })();
        std::future::ready(result)
    }

    fn getattr(&self, id: &Self::Handle) -> impl Future<Output = Result<fattr3, nfsstat3>> + Send {
        std::future::ready(self.node(id).map(|node| attr(node, id.as_u64())))
    }

    fn read(
        &self,
        id: &Self::Handle,
        offset: u64,
        count: u32,
    ) -> impl Future<Output = Result<(Bytes, bool), nfsstat3>> + Send {
        let entry = self.node(id).cloned();
        let vfs = self.vfs.clone();
        async move {
            let entry = entry?;
            if entry.directory {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            }
            let plaintext = vfs
                .read_entry(&entry, offset, u64::from(count))
                .await
                .map_err(|error| match error {
                    StreamError::Forbidden => nfsstat3::NFS3ERR_ACCES,
                    StreamError::InvalidRequest | StreamError::Range => nfsstat3::NFS3ERR_NOENT,
                    _ => nfsstat3::NFS3ERR_IO,
                })?;
            let eof =
                offset.saturating_add(u64::try_from(plaintext.len()).unwrap_or(0)) >= entry.size;
            Ok((plaintext, eof))
        }
    }

    fn readdirplus(
        &self,
        dirid: &Self::Handle,
        cookie: u64,
    ) -> impl Future<Output = Result<impl ReadDirPlusIterator<Self::Handle>, nfsstat3>> + Send {
        let result = self.node(dirid).and_then(|node| {
            if node.directory {
                Ok(SnapshotDirectory {
                    entries: self.children(node, cookie),
                    index: 0,
                })
            } else {
                Err(nfsstat3::NFS3ERR_NOTDIR)
            }
        });
        std::future::ready(result)
    }

    fn readlink(
        &self,
        _: &Self::Handle,
    ) -> impl Future<Output = Result<nfspath3<'_>, nfsstat3>> + Send {
        std::future::ready(Err(nfsstat3::NFS3ERR_NOTSUPP))
    }
}

fn attr(entry: &VfsEntry, id: u64) -> fattr3 {
    fattr3 {
        type_: if entry.directory {
            ftype3::NF3DIR
        } else {
            ftype3::NF3REG
        },
        mode: if entry.directory { 0o555 } else { 0o444 },
        nlink: 1,
        uid: 0,
        gid: 0,
        size: entry.size,
        used: entry.size,
        rdev: specdata3::default(),
        fsid: 0,
        fileid: id,
        atime: nfs_time(entry.modified_unix),
        mtime: nfs_time(entry.modified_unix),
        ctime: nfs_time(entry.modified_unix),
    }
}

fn nfs_time(seconds: u64) -> nfstime3 {
    nfstime3 {
        seconds: u32::try_from(seconds).unwrap_or(u32::MAX),
        nseconds: 0,
    }
}

struct SnapshotDirectory {
    entries: Vec<DirEntryPlus<FileHandleU64>>,
    index: usize,
}

impl ReadDirPlusIterator<FileHandleU64> for SnapshotDirectory {
    fn next(&mut self) -> impl Future<Output = NextResult<DirEntryPlus<FileHandleU64>>> + Send {
        let result = if let Some(entry) = self.entries.get(self.index).cloned() {
            self.index = self.index.saturating_add(1);
            NextResult::Ok(entry)
        } else {
            NextResult::Eof
        };
        std::future::ready(result)
    }
}

pub struct NfsExport {
    port: u16,
    hydration: Arc<RwLock<MountHydrationMode>>,
    last_io: Arc<std::sync::Mutex<std::time::Instant>>,
    task: JoinHandle<()>,
    mountpoint: Option<PathBuf>,
}

impl NfsExport {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn hydration(&self) -> Arc<RwLock<MountHydrationMode>> {
        self.hydration.clone()
    }

    pub fn last_io(&self) -> Arc<std::sync::Mutex<std::time::Instant>> {
        self.last_io.clone()
    }
}

impl Drop for NfsExport {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(mountpoint) = &self.mountpoint {
            unmount_os(mountpoint);
        }
    }
}

pub async fn mount_nfs3(
    reader: RepositoryReader,
    manifest: SnapshotManifest,
    mountpoint: &Path,
) -> crate::Result<NfsExport> {
    let mountpoint = canonical_restore_root(mountpoint).map_err(|_| StreamError::InvalidRequest)?;
    let vfs = SnapshotVfs::new(reader, manifest)?;
    let mut export = serve_vfs(vfs).await?;
    mount_os(export.port, &mountpoint)?;
    export.mountpoint = Some(mountpoint);
    Ok(export)
}

pub async fn mount_nfs3_envelopes(
    reader: RepositoryReader,
    envelopes: Vec<SnapshotEnvelope>,
    snapshot_id: Option<&str>,
    mountpoint: &Path,
    hydration: MountHydrationMode,
) -> crate::Result<NfsExport> {
    let mountpoint = canonical_restore_root(mountpoint).map_err(|_| StreamError::InvalidRequest)?;
    let vfs = SnapshotVfs::with_envelopes(reader, envelopes, snapshot_id, hydration)?;
    let mut export = serve_vfs(vfs).await?;
    mount_os(export.port, &mountpoint)?;
    export.mountpoint = Some(mountpoint);
    Ok(export)
}

pub async fn serve_nfs3(
    reader: RepositoryReader,
    manifest: SnapshotManifest,
) -> crate::Result<NfsExport> {
    serve_vfs(SnapshotVfs::new(reader, manifest)?).await
}

pub async fn serve_nfs3_envelopes(
    reader: RepositoryReader,
    envelopes: Vec<SnapshotEnvelope>,
    snapshot_id: Option<&str>,
    hydration: MountHydrationMode,
) -> crate::Result<NfsExport> {
    serve_vfs(SnapshotVfs::with_envelopes(
        reader,
        envelopes,
        snapshot_id,
        hydration,
    )?)
    .await
}

async fn serve_vfs(vfs: SnapshotVfs) -> crate::Result<NfsExport> {
    let hydration = vfs.vfs.hydration();
    let last_io = vfs.vfs.last_io();
    let listener = Builder::new()
        .read_only_filesystem(vfs)
        .export_name("/")
        .bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await?;
    let port = listener.get_listen_port();
    let task = tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    Ok(NfsExport {
        port,
        hydration,
        last_io,
        task,
        mountpoint: None,
    })
}

fn manifest_envelope(manifest: &SnapshotManifest) -> SnapshotEnvelope {
    SnapshotEnvelope {
        version: manifest.version,
        generation: manifest.generation,
        id: manifest.id,
        created_unix: manifest.created_unix,
        epoch: manifest.epoch,
        tags: manifest.tags.clone(),
        logical_bytes: manifest
            .files
            .iter()
            .fold(0_u64, |total, file| total.saturating_add(file.size)),
        manifest_path: "legacy".to_owned(),
        entries: manifest
            .files
            .iter()
            .map(|file| FileEnvelopeEntry {
                path: file.path.clone(),
                size: file.size,
                modified_unix: file.modified_unix,
                created_unix: None,
                unix_mode: file.unix_mode,
                windows_attributes: file.windows_attributes,
                mime_type: "application/octet-stream".to_owned(),
                width: None,
                height: None,
                duration_ms: None,
                preview_snippet: None,
                thumbnail: None,
            })
            .collect(),
    }
}

#[cfg(target_os = "macos")]
fn mount_os(port: u16, mountpoint: &Path) -> crate::Result<()> {
    let options = format!("nfsvers=3,tcp,port={port},mountport={port},nolocks,soft,intr");
    run_mount(
        std::process::Command::new("mount")
            .args(["-t", "nfs", "-o"])
            .arg(options)
            .arg("127.0.0.1:/")
            .arg(mountpoint),
    )
}

#[cfg(target_os = "linux")]
fn mount_os(port: u16, mountpoint: &Path) -> crate::Result<()> {
    let options = format!("vers=3,proto=tcp,port={port},mountport={port},nolock");
    run_mount(
        std::process::Command::new("mount")
            .args(["-t", "nfs", "-o"])
            .arg(options)
            .arg("127.0.0.1:/")
            .arg(mountpoint),
    )
}

#[cfg(windows)]
fn mount_os(_: u16, _: &Path) -> crate::Result<()> {
    Err(StreamError::Unsupported)
}

#[cfg(unix)]
fn unmount_os(mountpoint: &Path) {
    let _ = std::process::Command::new("umount")
        .arg(mountpoint)
        .status();
}

#[cfg(windows)]
fn unmount_os(_: &Path) {}

#[cfg(unix)]
fn run_mount(command: &mut std::process::Command) -> crate::Result<()> {
    let status = command.status()?;
    if status.success() {
        Ok(())
    } else {
        Err(StreamError::Unsupported)
    }
}
