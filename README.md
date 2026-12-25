# Dolmen

Dolmen is a zero-knowledge Rust backup and media-streaming workspace for S3, Backblaze B2, Cloudflare R2, WebDAV, iCloud Drive, OneDrive, Dropbox, and Syncthing folders.

- Uniform 16/32 MiB data packs, 4 MiB metadata packs, and 1 MiB nursery packs hide file shapes.
- Independently authenticated 64 KiB frames make raw-video range reads small and seekable instead of downloading an archive.
- A multi-slot envelope supports Master Password and offline recovery, with FIDO2 and OS device-slot provider interfaces covered by mocked privilege-boundary tests.
- Password and slot rotation changes only the 64 KiB repository header. Optional epoch advance protects future snapshots while old snapshots remain readable.
- Quantized `DLMNEV01` catalog envelopes carry file metadata, media properties, text previews, and bounded thumbnails. Browse, inspect, and mount directories without downloading extent or data packs.
- Read-only WebDAV and NFSv3 shared drives expose one snapshot or the whole repository, with a live metadata-only mode that blocks cloud content downloads until explicitly enabled.

```text
 source -> keyed FastCDC -> media-aware zstd/raw chunks -> 64 KiB AEAD frames
                                                           |
                                      +--------------------+--------------------+
                                      | fixed packs + cumulative extent indexes |
                                      +--------------------+--------------------+
                                                           |
                                      quantized DLMNEV01 catalog envelopes
                                                           |
                                               OpenDAL / sync-folder staging
                                                           |
                  +------------------------ dolmend -------+----------------+
                  | unlocked locked-page state / snapshot / verify / stream |
                  +---------------------+----------------+----------------+
                                        | encrypted local IPC
                               +--------+---------+
                               |                  |
                          dolmen CLI       Dolmen Desktop (Tauri 2)
                                                 |
                         loopback HTTP 206 / WebDAV + NFSv3 shared drive
```

## Quickstart

Build `dolmen` and `dolmend`, then use a private, empty backup destination. Secrets are entered through hidden prompts or explicit standard-input pipes, never arguments or environment variables.

```bash
cargo build --release --bins
dolmen init --repo /Volumes/Backup/Dolmen --profile sync-folder --export-recovery ~/Documents/Dolmen-Recovery.svg
dolmen snapshot create ~/Movies --tag movies
dolmen snapshot list
dolmen stream SNAPSHOT_ID:/Movies/film.mp4 --open mpv
dolmen mount --mountpoint /Volumes/Dolmen --metadata-only
dolmen mount-status
dolmen mount-mode MOUNT_ID smart-on-demand
dolmen slot rotate-password
```

Use `--json` on non-interactive status, slot, and snapshot commands. `dolmen unlock --method recovery --recovery-file recovery.svg` and `dolmen slot add-recovery --output recovery.svg` support offline recovery workflows. Exported SVG kits contain both a QR matrix and legible grouped recovery text. Store printed or exported recovery material offline in two physically separate locations; anyone who obtains it and the repository header can attempt recovery.

For object storage, use an S3-compatible URI such as `s3://bucket/prefix` or `b2://bucket/prefix`. Endpoint and credentials are requested securely by the client rather than read from process environments. Sync-folder packs are sealed in `.dolmen-staging` outside the watched directory and atomically renamed into place.

## Platform notes

The media server needs no kernel driver and works with VLC, IINA, mpv, and QuickTime through capability URLs bound to loopback. Shared-drive mode defaults to loopback WebDAV: Windows uses `net use`, macOS uses `mount_webdav` with NFS fallback, and Linux uses `gio mount` when available or the returned local endpoint. NFSv3 is available as an explicit driver and may require mount privileges. `/latest` contains the newest snapshot; `/snapshots/` contains timestamped versions. Each drive exposes `.dolmen-meta/` JSON and thumbnail sidecars, and metadata-only mode rejects raw content reads until changed live. On Windows 11, pin the Dolmen tray icon through Taskbar settings. GNOME users may install an AppIndicator extension for tray visibility. Optional FUSE and WinFsp providers remain integration points.

## Current integration boundaries

Production CTAP2/FIDO2 and biometric/OS-keychain host providers are not wired in this build; their commands return an explicit provider-unavailable error. In-memory providers exist only for testing enrollment and the biometric privilege boundary. The Windows Named Pipe transport is present, but its explicit owner-SID DACL hardening still needs implementation. The hardware enrollment flow reserved for those host providers is:

```bash
dolmen slot add-yubikey --label "Primary YubiKey 5C"
dolmen slot add-yubikey --label "Off-site backup key"
```

Nursery and sparse-pack compaction, epoch-purge rewriting, S3/B2/R2/WebDAV transports, and sync-folder repositories are implemented. Network tests in this checkout use local repositories; cloud-provider credentials and endpoint compatibility still need validation against each service.

## License & Attribution

Dolmen is licensed under **MITNC-1.1 and the Apache License, Version 2.0** (see `LICENSE`, `LICENSE-APACHE`, and `NOTICE`). Both licenses apply, and MITNC-1.1 is mandatory. Any redistribution in source or binary form must retain those files and their attribution notices.

Copyright 2026 Mashariq Khan and Dolmen Contributors.

## Development and support

Read `AGENTS.md`, `.agents/rules/`, and `SECURITY.md` before changing security boundaries. The full build, lint, test, packaging, supply-chain, and desktop verification pipeline is listed in `AGENTS.md`.
