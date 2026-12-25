# Dolmen contributor guide

## Architecture

`dolmen-memlock` is the only unsafe-code crate and is owned by the daemon for locked session keys. `dolmen-crypto` is headless and owns headers and frame AEAD. `dolmen-auth` supplies credential-provider traits and in-memory test providers; production CTAP2 and biometric host adapters remain integration work. `dolmen-format` depends on `dolmen-crypto` and owns keyed chunking, compression, packs, and extent indexes. `dolmen-storage` adds OpenDAL/local transport, encrypted cache records, snapshots, compaction, and frame caching. `dolmen-stream` consumes storage readers for HTTP and read-only NFSv3 exports. `dolmen-daemon` composes all headless crates and exports the typed protocol/client used by both `dolmen-cli` and the isolated `apps/dolmen-desktop/src-tauri` crate.

The dependency direction is:

```text
memlock     crypto     auth
   \          |         /
    \       format     /
     \        |       /
      \     storage  /
       \      |     /
        \   stream /
         \     |  /
          daemon
          /     \
        CLI    Tauri IPC bridge
```

`dolmen-crypto` and `dolmen-format` must remain free of CLI, Tauri, socket, HTTP, and cloud-network dependencies. UI and terminal presentation never become library trust boundaries.

## Encrypted catalog and shared drive

Every new snapshot writes a quantized `DLMNEV01` envelope under `catalog/`, sealed with `dolmen.v1.catalog-aead`. Envelopes contain bounded file metadata, previews, and thumbnails but no extents. `RepositoryReader` uses the encrypted local cache first; new snapshot listing, inspection, mount enumeration, and directory metadata must not read `meta/`, `data/`, or `nursery/`. Content manifests load only for an explicit content read. WebDAV and NFSv3 share the same VFS, with `/latest` and timestamped snapshot trees, `.dolmen-meta` sidecars, OS probe blocking, and live `MetadataOnly` enforcement. Never weaken this shield to make a shell preview work.

## Session separation

1. **Active session state** records `ColdCredentialUnlock`, `DeviceBiometricUnlock`, or `SoftLockResume`; these states are not interchangeable authorization evidence. Soft resume requires device unseal and authenticated header unwrap.
2. **Human re-verification target** is an enrolled Master Password or FIDO2 slot. Password rotation, slot mutation, recovery export, epoch advance, and remote credential export reject biometric-only evidence with `HumanVerificationRequired`.
3. **Active repository path** is the current `repo_id` plus canonical descriptor in the daemon session. Every operation uses this live selection after repository switches; no operation falls back to a startup-only path.

## Prohibited constructs

- Unsafe code outside `dolmen-memlock`; unsafe there is limited to aligned allocation and OS page-locking APIs.
- `.unwrap()`, `.expect()`, `panic!()`, and unchecked indexing in workspace source. Use checked access, checked arithmetic, and typed errors.
- Passwords, PINs, cloud secrets, or recovery codes in command arguments or environment variables.
- DOM HTML insertion/evaluation APIs and remote URL literals in `apps/dolmen-desktop/ui/`.
- Unvalidated KDF costs, non-atomic secret-file creation, or incremental pack writes in watched sync folders.

Inspect `git status -sb` before editing an existing checkout. Keep rule files flat in `.agents/rules`, and update the relevant rule and this guide when behavior changes.

## Verification

Run all deliverable checks from the repository root:

```bash
node --check apps/dolmen-desktop/ui/app.js
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --release
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked --release
cargo clippy --manifest-path apps/dolmen-desktop/src-tauri/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path apps/dolmen-desktop/src-tauri/Cargo.toml --locked --release
cargo package --workspace --list --allow-dirty --locked
cargo deny check
cargo audit
```

Only claim platforms actually exercised. Production CTAP2/biometric adapters, Windows owner-SID Named Pipe DACLs, Windows NFS mounting, and optional FUSE/WinFsp providers are known integration gaps; fail closed rather than substituting an unverified provider. Crate tests that inspect workspace siblings must first check that the sibling exists so unpacked crate archives also pass.

## Git discipline

Before committing, inspect `git status -sb` and `git diff`, confirm there are no secret/test artifacts, and stage explicit paths only. Never stage the whole tree with a blanket add command. Create signed commits with `git commit -S` and verify them with `git verify-commit HEAD`.
