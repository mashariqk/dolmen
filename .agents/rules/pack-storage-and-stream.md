---
trigger: glob
globs: "crates/dolmen-format/**, crates/dolmen-storage/**, crates/dolmen-stream/**"
---
# Packs, storage, and streaming

- Use keyed FastCDC boundaries (512 KiB minimum, 2 MiB average, 8 MiB maximum) and keyed BLAKE3 chunk IDs. Bypass media and poorly compressing input.
- Data frames contain at most 65,536 plaintext bytes. Their AAD is `"dlmn.frm.v1" || epoch_le || chunk_id || frame_idx_le || is_final`.
- Packs have `DLMNPK01` magic and exact sizes: sync data 16 MiB, object data 32 MiB, metadata 4 MiB, nursery 1 MiB. Shard data and metadata paths into `00` through `ff`.
- Resolve file extents with cumulative logical ends and `partition_point`; raw media range reads fetch only intersecting verified frames.
- Seal sync-folder packs in an out-of-tree `.dolmen-staging` directory, fsync, then atomically rename. Never incrementally write a pack in a watched folder.
- Check raw and canonical paths for system directories, sockets, key files, and SQLite sidecars. Restore through a same-directory temporary file and atomic rename.
- Bound plaintext caches by bytes and invalidate them on every lock. Sequential reads prefetch bounded ranges; sync-folder hydration uses one-byte positional reads and rolling eviction.
- Media HTTP binds only to `127.0.0.1:0`. Require a live 256-bit capability token, reject cross-origin requests and non-loopback Host values, implement strong ETags and `206`/`416`, and clamp open-ended probes to 8 MiB.
- `DLMNEV01` catalog envelopes use `dolmen.v1.catalog-aead`, deterministic snapshot-bound frame IDs, zstd, 64 KiB frames, and 64 KiB/256 KiB/1 MiB/4 MiB quantized containers. Keep thumbnails within per-file and per-envelope budgets.
- WebDAV and NFSv3 share envelope-only trees. `PROPFIND`, `HEAD`, `getattr`, `lookup`, `readdirplus`, sidecar JSON, thumbnails, and OS junk probes must perform zero `meta/`, `data/`, or `nursery/` reads. `MetadataOnly` permits sidecars but rejects raw content. Lazy manifests belong only to explicit content reads.
- Locking revokes all tokens immediately. Optional VFS drivers must fail closed when their platform provider is unavailable.
