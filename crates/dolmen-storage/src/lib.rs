// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod cache_index;
mod error;
mod maintenance;
mod manifest;
mod metadata;
mod path;
mod reader;
mod snapshot;
mod transport;

pub use cache_index::EncryptedIndex;
pub use dolmen_format::{FileEnvelopeEntry, SnapshotEnvelope, ThumbnailBlob, ThumbnailFormat};
pub use error::{Result, StorageError};
pub use maintenance::{CompactOptions, CompactReport, compact_packs};
pub use manifest::{FileEntry, SnapshotManifest, SnapshotReport, SnapshotSummary};
pub use path::{atomic_secret_write, canonical_restore_root, canonical_source, safe_virtual_path};
pub use reader::RepositoryReader;
pub use snapshot::{SnapshotRequest, create_snapshot, restore_snapshot};
pub use transport::{CloudCredentials, Repository, RepositoryDescriptor, RepositoryLocation};
