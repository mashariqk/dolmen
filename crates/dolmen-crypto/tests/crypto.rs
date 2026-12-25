// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::BTreeSet;
use std::error::Error;

use dolmen_crypto::{
    CryptoError, FRAME_PLAINTEXT_SIZE, FrameCipher, HEADER_SIZE, Header, KdfCosts, NewSlot,
    QrMatrix, RecoveryKit, SlotInput, open_frame, seal_frame,
};

type TestResult = Result<(), Box<dyn Error>>;

const FAST: KdfCosts = KdfCosts {
    m_cost: 1024,
    t_cost: 1,
    p_cost: 1,
};

#[test]
fn multi_slot_rotation_preserves_every_other_factor() -> TestResult {
    let initialized = Header::initialize(FrameCipher::Aes256Gcm, b"old password", "Primary", FAST)?;
    let original_uuid = initialized.header.repo_uuid;
    let mut encoded = initialized.header.encode()?;
    assert_eq!(encoded.len(), HEADER_SIZE);
    assert_eq!(encoded.get(..8), Some(b"DLMNv001".as_slice()));
    let decoded = Header::decode(&encoded)?;
    assert!(matches!(
        decoded.unlock_with_password(b"wrong"),
        Err(CryptoError::AuthenticationFailed)
    ));

    let fido_secret = [7_u8; 32];
    let fido_id = initialized.header.slots.len() as u8 + 1;
    let mut unlocked = decoded.unlock_with_password(b"old password")?;
    unlocked.add_slot(NewSlot {
        label: "Backup YubiKey",
        costs: FAST,
        input: SlotInput::Fido2 {
            secret: &fido_secret,
            credential_id: b"non-discoverable-test-credential",
            rp_id: "dolmen.local",
            require_pin: true,
        },
    })?;
    let recovery_key = [9_u8; 32];
    let recovery_id = unlocked.add_slot(NewSlot {
        label: "Paper recovery",
        costs: FAST,
        input: SlotInput::Recovery(&recovery_key),
    })?;
    let password_id = unlocked
        .header
        .slots
        .first()
        .map(|slot| slot.id)
        .ok_or(CryptoError::Format)?;
    unlocked.rotate_password(password_id, b"new password", FAST)?;
    encoded = unlocked.header.encode()?;
    let rotated = Header::decode(&encoded)?;
    assert_eq!(rotated.repo_uuid, original_uuid);
    assert!(rotated.unlock_with_password(b"old password").is_err());
    let new_unlock = rotated.unlock_with_password(b"new password")?;
    assert_eq!(
        new_unlock.keyring().active_key()?,
        initialized.keyring().active_key()?
    );
    let fido = rotated.unlock(
        fido_id,
        &SlotInput::Fido2 {
            secret: &fido_secret,
            credential_id: b"non-discoverable-test-credential",
            rp_id: "dolmen.local",
            require_pin: true,
        },
    )?;
    assert_eq!(
        fido.keyring().active_key()?,
        initialized.keyring().active_key()?
    );
    let recovery = rotated.unlock(recovery_id, &SlotInput::Recovery(&recovery_key))?;
    assert_eq!(
        recovery.keyring().active_key()?,
        initialized.keyring().active_key()?
    );
    Ok(())
}

#[test]
fn recovery_slot_is_not_live_human_reverification() -> TestResult {
    let mut unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"password", "Primary", FAST)?;
    let recovery_key = [9_u8; 32];
    unlocked.add_slot(NewSlot {
        label: "Paper recovery",
        costs: FAST,
        input: SlotInput::Recovery(&recovery_key),
    })?;
    assert!(matches!(
        unlocked.revoke_slot(1),
        Err(CryptoError::LastHumanSlot)
    ));
    Ok(())
}

#[test]
fn header_rejects_out_of_bounds_kdf_before_unlock() -> TestResult {
    let unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"password", "Primary", FAST)?;
    let mut encoded = unlocked.header.encode()?;
    let cost = u32::MAX.to_le_bytes();
    encoded
        .get_mut(64..68)
        .ok_or(CryptoError::Format)?
        .copy_from_slice(&cost);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(encoded.get(..40).ok_or(CryptoError::Format)?);
    hasher.update(encoded.get(44..8252).ok_or(CryptoError::Format)?);
    let crc = hasher.finalize().to_le_bytes();
    encoded
        .get_mut(40..44)
        .ok_or(CryptoError::Format)?
        .copy_from_slice(&crc);
    assert!(matches!(Header::decode(&encoded), Err(CryptoError::Limit)));
    Ok(())
}

#[test]
fn frame_boundaries_and_tampering_are_enforced() -> TestResult {
    let key = [3_u8; 32];
    let chunk = [4_u8; 32];
    for size in [1, FRAME_PLAINTEXT_SIZE] {
        let plaintext = vec![0x5a; size];
        let sealed = seal_frame(FrameCipher::Aes256Gcm, &key, 0, &chunk, 0, true, &plaintext)?;
        assert_eq!(sealed.len(), size + 16);
        assert_eq!(
            open_frame(FrameCipher::Aes256Gcm, &key, 0, &chunk, 0, true, &sealed)?.as_slice(),
            plaintext
        );
        let mut tampered = sealed.to_vec();
        let first = tampered.first_mut().ok_or(CryptoError::Format)?;
        *first ^= 1;
        assert!(open_frame(FrameCipher::Aes256Gcm, &key, 0, &chunk, 0, true, &tampered).is_err());
        assert!(open_frame(FrameCipher::Aes256Gcm, &key, 0, &chunk, 0, false, &sealed).is_err());
        assert!(open_frame(FrameCipher::Aes256Gcm, &key, 0, &chunk, 1, true, &sealed).is_err());
    }
    Ok(())
}

#[test]
fn recovery_text_round_trip_has_no_embedded_authentication_tag() -> TestResult {
    let (kit, key) = RecoveryKit::generate()?;
    assert_eq!(kit.recovery_key().as_slice(), key.as_slice());
    let decoded = RecoveryKit::from_text(kit.grouped_text())?;
    assert_eq!(decoded.recovery_key().as_slice(), key.as_slice());
    assert_eq!(kit.payload().encode().len(), 53);
    Ok(())
}

#[test]
fn qr_is_independently_decodable_with_valid_ecc_and_format() -> TestResult {
    let mut masks = BTreeSet::new();
    for sample in 0..32_u8 {
        let mut payload = Vec::new();
        for index in 0..53_u8 {
            payload.push(sample.wrapping_mul(37).wrapping_add(index));
        }
        let matrix = QrMatrix::encode_v4_l(&payload)?;
        masks.insert(matrix.mask());
        let decoded = independently_decode(&matrix)?;
        assert_eq!(decoded, payload);
    }
    assert_eq!(masks.len(), 8);
    Ok(())
}

fn independently_decode(matrix: &QrMatrix) -> Result<Vec<u8>, Box<dyn Error>> {
    assert_eq!(matrix.size(), 33);
    let mut format = 0_u16;
    for index in 0..15 {
        let (x, y) = match index {
            0..=5 => (8, index),
            6 => (8, 7),
            7 => (8, 8),
            8 => (7, 8),
            _ => (14 - index, 8),
        };
        if matrix.is_dark(x, y).ok_or(CryptoError::Format)? {
            format |= 1 << index;
        }
    }
    let unmasked = format ^ 0x5412;
    let data = unmasked >> 10;
    assert_eq!(data >> 3, 1);
    let mask = u8::try_from(data & 7)?;
    let mut remainder = data;
    for _ in 0..10 {
        remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
    }
    assert_eq!(unmasked, (data << 10) | remainder);

    let mut codewords = vec![0_u8; 100];
    let mut bit_index = 0_usize;
    let mut right = 32_usize;
    loop {
        if right == 6 {
            right = 5;
        }
        for vertical in 0..33_usize {
            let y = if ((right + 1) & 2) == 0 {
                32 - vertical
            } else {
                vertical
            };
            for column in 0..2 {
                let x = right.checked_sub(column).ok_or(CryptoError::Format)?;
                if independent_function_module(x, y) {
                    continue;
                }
                let mut dark = matrix.is_dark(x, y).ok_or(CryptoError::Format)?;
                if independent_mask(mask, x, y)? {
                    dark = !dark;
                }
                if bit_index < 800 && dark {
                    let byte = codewords
                        .get_mut(bit_index / 8)
                        .ok_or(CryptoError::Format)?;
                    *byte |= 1 << (7 - bit_index % 8);
                }
                bit_index += 1;
            }
        }
        if right <= 1 {
            break;
        }
        right -= 2;
    }
    assert_eq!(bit_index, 807);
    let mut root = 1_u8;
    for _ in 0..20 {
        let mut syndrome = 0_u8;
        for byte in &codewords {
            syndrome = gf_mul(syndrome, root) ^ byte;
        }
        assert_eq!(syndrome, 0);
        root = gf_mul(root, 2);
    }
    let mode = codewords.first().copied().ok_or(CryptoError::Format)? >> 4;
    assert_eq!(mode, 4);
    let first = codewords.first().copied().ok_or(CryptoError::Format)?;
    let second = codewords.get(1).copied().ok_or(CryptoError::Format)?;
    let length = usize::from(first & 15) << 4 | usize::from(second >> 4);
    let mut bits = Vec::new();
    for byte in codewords.get(..80).ok_or(CryptoError::Format)? {
        for shift in (0..8).rev() {
            bits.push((byte >> shift) & 1);
        }
    }
    let mut payload = Vec::with_capacity(length);
    for index in 0..length {
        let start = 12_usize
            .checked_add(index.checked_mul(8).ok_or(CryptoError::Format)?)
            .ok_or(CryptoError::Format)?;
        let mut byte = 0_u8;
        for bit in bits.get(start..start + 8).ok_or(CryptoError::Format)? {
            byte = (byte << 1) | bit;
        }
        payload.push(byte);
    }
    Ok(payload)
}

fn independent_function_module(x: usize, y: usize) -> bool {
    (x <= 7 && y <= 7)
        || (x >= 25 && y <= 7)
        || (x <= 7 && y >= 25)
        || x == 6
        || y == 6
        || ((24..=28).contains(&x) && (24..=28).contains(&y))
        || (x == 8 && (y <= 8 || y >= 25))
        || (y == 8 && (x <= 8 || x >= 25))
}

fn independent_mask(mask: u8, x: usize, y: usize) -> Result<bool, CryptoError> {
    match mask {
        0 => Ok((x + y).is_multiple_of(2)),
        1 => Ok(y.is_multiple_of(2)),
        2 => Ok(x.is_multiple_of(3)),
        3 => Ok((x + y).is_multiple_of(3)),
        4 => Ok((y / 2 + x / 3).is_multiple_of(2)),
        5 => Ok((x * y) % 2 + (x * y) % 3 == 0),
        6 => Ok(((x * y) % 2 + (x * y) % 3).is_multiple_of(2)),
        7 => Ok(((x + y) % 2 + (x * y) % 3).is_multiple_of(2)),
        _ => Err(CryptoError::Format),
    }
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut result = 0_u8;
    for _ in 0..8 {
        if y & 1 != 0 {
            result ^= x;
        }
        let high = x & 0x80;
        x <<= 1;
        if high != 0 {
            x ^= 0x1d;
        }
        y >>= 1;
    }
    result
}

fn refresh_header_crc(encoded: &mut [u8]) -> TestResult {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(encoded.get(..40).ok_or(CryptoError::Format)?);
    hasher.update(encoded.get(44..8252).ok_or(CryptoError::Format)?);
    let crc = hasher.finalize().to_le_bytes();
    encoded
        .get_mut(40..44)
        .ok_or(CryptoError::Format)?
        .copy_from_slice(&crc);
    Ok(())
}

#[test]
fn header_authenticates_public_slot_metadata_and_rejects_duplicate_ids() -> TestResult {
    let mut unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"password", "Primary", FAST)?;
    unlocked.add_slot(NewSlot {
        label: "Backup key",
        costs: FAST,
        input: SlotInput::Fido2 {
            secret: &[7_u8; 32],
            credential_id: b"second-slot",
            rp_id: "dolmen.local",
            require_pin: true,
        },
    })?;
    let encoded = unlocked.header.encode()?;
    for (offset, value) in [(9, 3), (558, 0), (958, b'X'), (732, b'Y')] {
        let mut tampered = encoded.clone();
        if offset == 9 {
            let cipher = tampered.get_mut(offset).ok_or(CryptoError::Format)?;
            *cipher ^= value;
        } else if offset == 558 {
            let flags = tampered
                .get_mut(offset..offset + 2)
                .ok_or(CryptoError::Format)?;
            flags.copy_from_slice(&u16::from(value).to_le_bytes());
        } else {
            let byte = tampered.get_mut(offset).ok_or(CryptoError::Format)?;
            *byte = value;
        }
        refresh_header_crc(&mut tampered)?;
        let header = Header::decode(&tampered)?;
        assert!(header.unlock_with_password(b"password").is_err());
    }

    let mut duplicate = encoded;
    let first = duplicate.get(44..556).ok_or(CryptoError::Format)?.to_vec();
    duplicate
        .get_mut(556..1068)
        .ok_or(CryptoError::Format)?
        .copy_from_slice(&first);
    refresh_header_crc(&mut duplicate)?;
    assert!(Header::decode(&duplicate).is_err());
    Ok(())
}

#[test]
fn single_slot_epoch_rotation_replaces_payload_key_and_prunes_old_epochs() -> TestResult {
    let mut unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"old", "Primary", FAST)?;
    let before = unlocked.to_locked_bytes()?;
    unlocked.rotate_password_with_epoch(1, b"new", FAST, true)?;
    let after = unlocked.to_locked_bytes()?;
    assert_ne!(before.get(..32), after.get(..32));
    assert_eq!(unlocked.keyring().active_epoch(), 1);
    let encoded = unlocked.header.encode()?;
    assert!(
        Header::decode(&encoded)?
            .unlock_with_password(b"new")
            .is_ok()
    );
    assert!(matches!(
        unlocked.remove_epoch(1),
        Err(CryptoError::ActiveEpoch)
    ));
    unlocked.remove_epoch(0)?;
    assert!(unlocked.keyring().key(0).is_err());
    let encoded = unlocked.header.encode()?;
    let decoded = Header::decode(&encoded)?.unlock_with_password(b"new")?;
    assert!(decoded.keyring().key(0).is_err());
    Ok(())
}

#[test]
fn printable_svg_recovery_kit_is_directly_recoverable() -> TestResult {
    let (kit, key) = RecoveryKit::generate()?;
    let svg = kit.svg()?;
    assert!(svg.contains("<desc id=\"dolmen-recovery-code\">"));
    assert!(svg.contains("<text"));
    let decoded = RecoveryKit::from_input(&svg)?;
    assert_eq!(decoded.recovery_key().as_slice(), key.as_slice());
    let raw = RecoveryKit::from_input(kit.grouped_text())?;
    assert_eq!(raw.recovery_key().as_slice(), key.as_slice());
    Ok(())
}
