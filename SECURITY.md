# Dolmen security

## Threat model

| Protection or risk | Scope |
| --- | --- |
| Compromised S3, B2, R2, WebDAV, or sync provider | In scope: confidential fixed-tier packs, authenticated frames and metadata, hidden chunk boundaries and tree contents. |
| Copied bucket or stolen cold device | In scope: repository data remains encrypted without an enrolled credential. |
| Lost hardware key | In scope after its header slot is revoked; retain a primary and an off-site backup key. |
| Known-file correlation | In scope: keyed BLAKE3 chunk IDs and MRK-seeded FastCDC boundaries prevent unkeyed fingerprinting. |
| Desktop renderer injection | In scope: offline CSP, no remote connections, text-only DOM construction, and no keys held by the renderer. |
| Root/kernel compromise or same-UID inspection while unlocked | Residual: locked pages and dump exclusion reduce exposure but cannot defend a compromised OS. |
| Hardware keyloggers | Out of scope. |
| Aggregate repository size | Residual: fixed packs hide individual file shapes but aggregate pack count permits coarse volume estimation. |
| Remote deletion or rollback | Residual: enable S3/B2/R2 Object Lock or immutable versioning against attackers with cloud write credentials. |

## Cryptographic reference

All integers in binary formats are little-endian. `repo.header` is exactly 65,536 bytes, begins with `DLMNv001`, and has an atomic `.bak` mirror.

| Offset | Size | Meaning |
| ---: | ---: | --- |
| 0 | 8 | Magic |
| 8 | 1 | Format version |
| 9 | 1 | Frame cipher |
| 10 | 1 | Slot count, at most 16 |
| 11 | 1 | Reserved |
| 12 | 16 | Repository UUID |
| 28 | 8 | Header epoch |
| 36 | 4 | Active MRK epoch |
| 40 | 4 | CRC-32 of public slot metadata |
| 44 | 8192 | Sixteen fixed 512-byte public slot descriptors |
| 8236 | 4 | Encrypted payload length |
| 8240 | 12 | Payload nonce |
| 8252 | variable | AES-256-GCM payload and tag; zero padding follows |

Slot descriptors record ID, kind, creation time, bounded Argon2id costs, salt, wrap epoch, wrapping nonce, 48-byte wrapped Header Payload Key, label, non-discoverable credential ID, FIDO salt, and RP ID. Public CRC validation and KDF limits (`2 GiB`, 16 iterations, 16 lanes) precede Argon2id. Slot wrap AAD is `"dlmn.hdr.v1" || repo_uuid || slot_id || slot_kind || wrap_epoch_u64_le`. Each descriptor retains its wrap epoch when another slot rotates; this preserves other factors without possessing their secrets.

Payload AAD additionally binds `"dlmn.hdr.payload.v1"`, the format version, cipher, repository UUID, header epoch, active MRK epoch, and a BLAKE3 digest of the full encoded public slot table. This authenticates `require_pin`, RP ID, credential ID, costs, cipher, and slot count. Duplicate slot IDs are rejected. Legacy payload-AAD headers are accepted only to permit migration; the next credential mutation reseals them with the expanded binding. A single-slot password rotation with epoch advance also replaces the Header Payload Key. On multi-slot headers, revoking a compromised factor on versioned cloud storage should be paired with pruning prior `repo.header` object versions.

Soft lock is available only when a device-biometric slot is enrolled on the current host. Resume requires successful device unseal and authenticated header unwrap; otherwise a cold password, FIDO2, or recovery unlock is required. Locked sessions discard their keyring and cached plaintext, and generation changes cancel long storage operations.

The encrypted payload holds `EpochKeyring`. Domain-separated `blake3::derive_key` labels are `dolmen.v1.data-aead`, `dolmen.v1.meta-aead`, `dolmen.v1.chunk-id-mac`, `dolmen.v1.fastcdc-seed`, `dolmen.v1.catalog-aead`, and `dolmen.v1.local-cache-index`. Ordinary credential changes reseal only the header. Epoch advance appends a new MRK while retaining old MRKs for reads. Epoch purge re-encrypts live chunks, manifests, and catalogs under the active epoch before deleting the purged key from the header.

Frames contain at most 65,536 plaintext bytes and a 16-byte tag. Frame AAD is `"dlmn.frm.v1" || epoch_u32_le || chunk_id_32B || frame_idx_u32_le || is_final_u8`. Packs begin with `DLMNPK01` and end with a length-delimited postcard footer and `DLMNFT01`; fixed sizes are 16/32 MiB data, 4 MiB metadata, and 1 MiB nursery.

`DLMNEV01` catalog envelopes are quantized to 64 KiB, 256 KiB, 1 MiB, or 4 MiB. Their 16-byte header carries magic, version, reserved zeros, and epoch. The postcard `SnapshotEnvelope` is compressed with zstd level 3 and encrypted in 64 KiB frames using `dolmen.v1.catalog-aead` and a deterministic keyed chunk ID bound to the snapshot ID. A 12-byte trailer carries encrypted payload length, frame count, and `DLME`; all remaining padding is zero. Each thumbnail is at most 16,384 bytes and the total inline thumbnail budget is 384 KiB. Catalog envelopes contain no extents. The local `EncryptedIndex` seals cached envelopes using the independent `dolmen.v1.local-cache-index` subkey.

WebDAV and NFSv3 mounts share the same in-memory envelope tree. Directory traversal, `PROPFIND`, `HEAD`, `getattr`, `lookup`, `readdirplus`, metadata sidecars, and thumbnails do not read extent packs or data packs. `MetadataOnly` rejects raw content reads, while `SmartOnDemand` loads manifests only for explicit content access. Capability URLs bind to `127.0.0.1`, and browser-origin and unexpected fetch-metadata requests are rejected. Windows pipe names are deterministic BLAKE3 hashes of the canonical per-user runtime path and do not require PowerShell.

Recovery payloads carry a public sheet ID, ciphertext masked with a public-domain BLAKE3 stream, and CRC-32 of the masked bytes. They deliberately omit a standalone plaintext MAC or AEAD tag; `repo.header` is the sole authentication oracle. QR kits use Version 4-L byte mode with Reed-Solomon error correction and ISO/IEC 18004 masks. Printable SVG kits include the grouped Base32 text in a dedicated `<desc id="dolmen-recovery-code">` and legible text lines, and can be used directly for recovery.

## Coordinated disclosure

Use GitHub Private Vulnerability Reporting for this repository, or email `security@dolmen.example` (PGP key: `PGP-KEY-PLACEHOLDER`). Do not open a public issue for a suspected vulnerability.

We aim to acknowledge reports within 3 business days, provide a triage decision within 10 business days, and coordinate a fix and disclosure timeline with the reporter. Reporters acting in good faith, limiting testing to their own repositories and data, avoiding privacy violations and service disruption, and allowing reasonable remediation time will not be pursued for legal action by the project. We will credit reporters with permission.
