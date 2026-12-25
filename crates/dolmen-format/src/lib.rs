// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

mod catalog;
mod chunk;
mod error;
mod pack;
mod seek;

pub use catalog::{
    CATALOG_AEAD_CONTEXT, FileEnvelopeEntry, MAX_INLINE_THUMBNAIL_BYTES, MAX_THUMBNAIL_BYTES,
    SealedEnvelope, SnapshotEnvelope, ThumbnailBlob, ThumbnailFormat, catalog_path, open_envelope,
    seal_envelope,
};
pub use chunk::{
    AVG_CHUNK_SIZE, CHUNK_ID_CONTEXT, ChunkCodec, Chunker, DATA_AEAD_CONTEXT, FASTCDC_SEED_CONTEXT,
    MAX_CHUNK_SIZE, META_AEAD_CONTEXT, MIN_CHUNK_SIZE, PlainChunk, PreparedChunk, is_media_path,
};
pub use error::{FormatError, Result};
pub use pack::{
    FrameRange, Pack, PackBuilder, PackEntry, PackFooter, PackKind, PackMetadata, SealedPack,
    StorageProfile, decrypt_window, encode_hex, pack_path, parse_trailer, random_id,
};
pub use seek::{Extent, ExtentSlice, SeekTable};
