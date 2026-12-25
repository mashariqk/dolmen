// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod error;
mod mount;
mod nfs;
mod server;
mod vfs;
mod webdav;

pub use error::{Result, StreamError};
pub use mount::{OsMount, mount_webdav_os};
pub use nfs::{
    NfsExport, SnapshotVfs, mount_nfs3, mount_nfs3_envelopes, serve_nfs3, serve_nfs3_envelopes,
};
pub use server::{MediaServer, StreamRegistry, StreamTicket, loopback_address};
pub use vfs::{MountHydrationMode, Vfs, VfsEntry, format_unix, is_junk_path};
pub use webdav::WebDavServer;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountDriver {
    Auto,
    WebDav,
    Nfs3,
    Fuse,
    WinFsp,
}

pub fn mount_read_only(_driver: MountDriver, _mountpoint: &std::path::Path) -> Result<()> {
    Err(StreamError::Unsupported)
}
