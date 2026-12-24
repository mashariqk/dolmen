// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use dolmen_storage::{RepositoryReader, SnapshotManifest, canonical_restore_root};
use nfs3_server::nfs3_types::nfs3::{
    fattr3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, specdata3,
};
use nfs3_server::tcp::{Builder, NFSTcp};
use nfs3_server::vfs::{
    DirEntryPlus, FileHandleU64, NextResult, NfsReadFileSystem, ReadDirPlusIterator,
};
use tokio::task::JoinHandle;

use crate::error::StreamError;

#[derive(Clone)]
struct Node {
    name: String,
    parent: u64,
    directory: bool,
    size: u64,
    modified: u64,
    path: Option<String>,
}

impl Node {
    fn attr(&self, id: u64) -> fattr3 {
        fattr3 {
            type_: if self.directory {
                ftype3::NF3DIR
            } else {
                ftype3::NF3REG
            },
            mode: if self.directory { 0o555 } else { 0o444 },
            nlink: 1,
            uid: 0,
            gid: 0,
            size: self.size,
            used: self.size,
            rdev: specdata3::default(),
            fsid: 0,
            fileid: id,
            atime: nfs_time(self.modified),
            mtime: nfs_time(self.modified),
            ctime: nfs_time(self.modified),
        }
    }
}

fn nfs_time(seconds: u64) -> nfstime3 {
    nfstime3 {
        seconds: u32::try_from(seconds).unwrap_or(u32::MAX),
        nseconds: 0,
    }
}

pub struct SnapshotVfs {
    reader: RepositoryReader,
    manifest: Arc<SnapshotManifest>,
    nodes: BTreeMap<u64, Node>,
}

impl SnapshotVfs {
    pub fn new(reader: RepositoryReader, manifest: SnapshotManifest) -> crate::Result<Self> {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            1,
            Node {
                name: "/".to_owned(),
                parent: 1,
                directory: true,
                size: 0,
                modified: manifest.created_unix,
                path: None,
            },
        );
        let mut next_id = 2_u64;
        for file in &manifest.files {
            let mut parent = 1_u64;
            let components: Vec<_> = file
                .path
                .split('/')
                .filter(|component| !component.is_empty())
                .collect();
            if components.is_empty() {
                return Err(StreamError::InvalidRequest);
            }
            for (index, component) in components.iter().enumerate() {
                let is_file = index + 1 == components.len();
                let existing = nodes
                    .iter()
                    .find(|(_, node)| node.parent == parent && node.name == *component)
                    .map(|(id, _)| *id);
                let id = if let Some(existing) = existing {
                    existing
                } else {
                    let id = next_id;
                    next_id = next_id.checked_add(1).ok_or(StreamError::InvalidRequest)?;
                    nodes.insert(
                        id,
                        Node {
                            name: (*component).to_owned(),
                            parent,
                            directory: !is_file,
                            size: if is_file { file.size } else { 0 },
                            modified: file.modified_unix,
                            path: is_file.then_some(file.path.clone()),
                        },
                    );
                    id
                };
                if is_file {
                    let node = nodes.get(&id).ok_or(StreamError::InvalidRequest)?;
                    if node.directory {
                        return Err(StreamError::InvalidRequest);
                    }
                } else if !nodes.get(&id).is_some_and(|node| node.directory) {
                    return Err(StreamError::InvalidRequest);
                }
                parent = id;
            }
        }
        Ok(Self {
            reader,
            manifest: Arc::new(manifest),
            nodes,
        })
    }

    fn node(&self, id: &FileHandleU64) -> Result<&Node, nfsstat3> {
        self.nodes.get(&id.as_u64()).ok_or(nfsstat3::NFS3ERR_NOENT)
    }

    fn children(&self, parent: u64, cookie: u64) -> Vec<DirEntryPlus<FileHandleU64>> {
        self.nodes
            .iter()
            .filter(|(id, node)| node.parent == parent && **id != 1 && **id > cookie)
            .map(|(id, node)| DirEntryPlus {
                fileid: *id,
                name: filename3::from(node.name.clone().into_bytes()),
                cookie: *id,
                name_attributes: Some(node.attr(*id)),
                name_handle: Some(FileHandleU64::from(*id)),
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
                return Ok(FileHandleU64::from(directory.parent));
            }
            self.nodes
                .iter()
                .find(|(_, node)| {
                    node.parent == dirid.as_u64() && node.name.as_bytes() == filename.as_ref()
                })
                .map(|(id, _)| FileHandleU64::from(*id))
                .ok_or(nfsstat3::NFS3ERR_NOENT)
        })();
        std::future::ready(result)
    }

    fn getattr(&self, id: &Self::Handle) -> impl Future<Output = Result<fattr3, nfsstat3>> + Send {
        std::future::ready(self.node(id).map(|node| node.attr(id.as_u64())))
    }

    fn read(
        &self,
        id: &Self::Handle,
        offset: u64,
        count: u32,
    ) -> impl Future<Output = Result<(Bytes, bool), nfsstat3>> + Send {
        let node = self.node(id).cloned();
        let reader = self.reader.clone();
        let manifest = self.manifest.clone();
        async move {
            let node = node?;
            let path = node.path.ok_or(nfsstat3::NFS3ERR_ISDIR)?;
            if offset >= node.size {
                return Ok((Bytes::new(), true));
            }
            let length = u64::from(count).min(node.size - offset);
            let plaintext = reader
                .read_file_range(&manifest, &path, offset, length)
                .await
                .map_err(|_| nfsstat3::NFS3ERR_IO)?;
            let eof =
                offset.saturating_add(u64::try_from(plaintext.len()).unwrap_or(0)) >= node.size;
            Ok((Bytes::from(plaintext.to_vec()), eof))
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
                    entries: self.children(dirid.as_u64(), cookie),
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
    task: JoinHandle<()>,
    mountpoint: Option<PathBuf>,
}

impl NfsExport {
    pub fn port(&self) -> u16 {
        self.port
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
    let mut export = serve_nfs3(reader, manifest).await?;
    mount_os(export.port, &mountpoint)?;
    export.mountpoint = Some(mountpoint);
    Ok(export)
}

pub async fn serve_nfs3(
    reader: RepositoryReader,
    manifest: SnapshotManifest,
) -> crate::Result<NfsExport> {
    let vfs = SnapshotVfs::new(reader, manifest)?;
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
        task,
        mountpoint: None,
    })
}

#[cfg(target_os = "macos")]
fn mount_os(port: u16, mountpoint: &Path) -> crate::Result<()> {
    let options = format!("nfsvers=3,tcp,port={port},mountport={port},nolocks,soft,intr");
    run_mount(
        Command::new("mount")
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
        Command::new("mount")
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

#[cfg(unix)]
use std::process::Command;
