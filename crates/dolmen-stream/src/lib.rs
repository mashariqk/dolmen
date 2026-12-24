// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod error;
mod nfs;
mod server;

pub use error::{Result, StreamError};
pub use nfs::{NfsExport, SnapshotVfs, mount_nfs3, serve_nfs3};
pub use server::{MediaServer, StreamRegistry, StreamTicket, loopback_address};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MountDriver {
    Nfs3,
    Fuse,
    WinFsp,
}

pub fn mount_read_only(_driver: MountDriver, _mountpoint: &std::path::Path) -> Result<()> {
    Err(StreamError::Unsupported)
}
