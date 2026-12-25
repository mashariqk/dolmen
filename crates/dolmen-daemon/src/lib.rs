// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod error;
mod protocol;
mod providers;
mod runtime;
mod server;
mod state;
mod wire;

pub use dolmen_auth::UnlockOrigin;
pub use dolmen_crypto::{FrameCipher, KdfCosts, SlotKind};
pub use dolmen_format::StorageProfile;
pub use dolmen_storage::{RepositoryDescriptor, RepositoryLocation};
pub use dolmen_stream::{MountDriver, MountHydrationMode};
pub use error::DaemonError;
pub use protocol::*;
pub use providers::{MemoryDevice, MemoryFido2};
pub use runtime::RuntimePaths;
pub use server::{run, serve, serve_at};
pub use state::{Daemon, error_code};
pub use wire::{DaemonClient, IpcListener, server_handshake};
