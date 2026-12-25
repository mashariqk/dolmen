---
trigger: glob
globs: "crates/dolmen-memlock/**, crates/dolmen-crypto/**, crates/dolmen-auth/**"
---
# Cryptography and authentication

- Keep `dolmen-memlock` at or below 150 non-comment source lines. It is the only crate that may use unsafe code, and only for page allocation, locking, unlocking, and dump exclusion.
- Validate `DLMNv001`, version, public slot-header CRC, and Argon2id limits (`m_cost <= 2 GiB`, `t_cost <= 16`, `p_cost <= 16`) before password KDF work.
- Slot wrapping binds `"dlmn.hdr.v1"`, repository UUID, slot ID, kind, and that slot's wrap epoch. A retained slot keeps its original wrap epoch during another slot's rotation so password rotation does not invalidate hardware slots.
- Payload wrapping also binds the format version, cipher, repository UUID, header epoch, active MRK epoch, and a digest of the complete public slot table. Reject duplicate slot IDs and any unauthenticated slot metadata change.
- Soft lock retains state only when an enrolled device slot is available on this host. Resumption requires successful device unseal and header authentication; there is no credential-free `SoftLockResume` path.
- Frame encryption binds `"dlmn.frm.v1"`, epoch, chunk ID, frame index, and final-frame flag. Never accept a missing, swapped, or reordered final frame.
- Human security mutations require Master Password or FIDO2 verification. Device biometrics alone return `HumanVerificationRequired`.
- Windows FIDO2 providers use unprivileged `webauthn.dll`; macOS and Linux use direct CTAP2 USB HID. Enrollment uses non-discoverable credentials.
- Recovery payloads contain only public metadata, masked ciphertext, and a public CRC-32 over the masked ciphertext. No standalone plaintext MAC or AEAD authentication tag is permitted.
- Test every custom encoder with an independent decoder. For QR matrices check fixed patterns, format bits, masking, and Reed-Solomon syndromes.
- Authentication failures are opaque until the presentation layer. Wrap passwords, KDF output, unwrapped keys, hardware secrets, and metadata plaintext in `Zeroizing`.
