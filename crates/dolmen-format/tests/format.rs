// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::io::Cursor;

use dolmen_crypto::{FrameCipher, Header, KdfCosts};
use dolmen_format::{
    ChunkCodec, Chunker, Extent, FormatError, Pack, PackBuilder, PackKind, PlainChunk,
    PreparedChunk, SeekTable, StorageProfile, parse_trailer,
};
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn raw_frames_support_sparse_ranges_and_detect_swaps() -> TestResult {
    let plaintext: Vec<u8> = (0..(2 * 65_536 + 37))
        .map(|value| (value % 251) as u8)
        .collect();
    let chunk_id = [7_u8; 32];
    let prepared = PreparedChunk::prepare(
        PlainChunk {
            id: chunk_id,
            plaintext: Zeroizing::new(plaintext.clone()),
        },
        true,
    )?;
    let key = [4_u8; 32];
    let mut builder = PackBuilder::new(
        PackKind::Nursery,
        StorageProfile::SyncFolder,
        0,
        FrameCipher::Aes256Gcm,
        key,
    )?;
    builder.add_chunk(&prepared)?;
    let sealed = builder.finish_with_path("nursery/test.pack".to_owned())?;
    assert_eq!(sealed.bytes.len(), 1024 * 1024);
    let trailer_start = sealed
        .bytes
        .len()
        .checked_sub(12)
        .ok_or(FormatError::InvalidEncoding)?;
    let trailer = sealed
        .bytes
        .get(trailer_start..)
        .ok_or(FormatError::InvalidEncoding)?;
    let footer_length = parse_trailer(trailer)?;
    assert!(footer_length > 0);
    assert_eq!(sealed.bytes.get(..8), Some(b"DLMNPK01".as_slice()));

    let pack = Pack::parse(sealed.bytes.clone())?;
    let entry = pack.metadata.entry(&chunk_id)?;
    for (offset, length) in [
        (0, 1),
        (65_535, 2),
        (65_536, 1),
        (100, 65_600),
        (131_072, 37),
    ] {
        let decoded = pack.read_chunk_range(entry, offset, length, &key, FrameCipher::Aes256Gcm)?;
        let start = usize::try_from(offset)?;
        let end = usize::try_from(offset + length)?;
        assert_eq!(
            decoded.as_slice(),
            plaintext.get(start..end).ok_or(FormatError::Range)?
        );
    }
    let window = entry.frame_window(65_535, 2)?;
    assert_eq!(window.first_frame, 0);
    assert_eq!(window.frame_count, 2);
    assert_eq!(window.pack_read_end - window.pack_read_start, 2 * 65_552);

    let mut swapped = sealed.bytes;
    for index in 0..65_552_usize {
        let second = index + 65_552;
        let left = *swapped.get(16 + index).ok_or(FormatError::Range)?;
        let right = *swapped.get(16 + second).ok_or(FormatError::Range)?;
        *swapped.get_mut(16 + index).ok_or(FormatError::Range)? = right;
        *swapped.get_mut(16 + second).ok_or(FormatError::Range)? = left;
    }
    let swapped = Pack::parse(swapped)?;
    let entry = swapped.metadata.entry(&chunk_id)?;
    assert!(
        swapped
            .read_chunk_range(entry, 0, 65_536, &key, FrameCipher::Aes256Gcm)
            .is_err()
    );
    Ok(())
}

#[test]
fn zstd_chunks_round_trip_ranges() -> TestResult {
    let plaintext = b"compressible dolmen metadata ".repeat(10_000);
    let chunk_id = [8_u8; 32];
    let prepared = PreparedChunk::prepare(
        PlainChunk {
            id: chunk_id,
            plaintext: Zeroizing::new(plaintext.clone()),
        },
        false,
    )?;
    assert_eq!(prepared.codec, ChunkCodec::ZstdFramed64K);
    let key = [1_u8; 32];
    let mut builder = PackBuilder::new(
        PackKind::Metadata,
        StorageProfile::ObjectStore,
        3,
        FrameCipher::XChaCha20Poly1305,
        key,
    )?;
    builder.add_chunk(&prepared)?;
    let pack = Pack::parse(builder.finish()?.bytes)?;
    let decoded = pack.read_chunk_range(
        pack.metadata.entry(&chunk_id)?,
        31,
        997,
        &key,
        FrameCipher::XChaCha20Poly1305,
    )?;
    assert_eq!(
        decoded.as_slice(),
        plaintext.get(31..1028).ok_or(FormatError::Range)?
    );
    Ok(())
}

#[test]
fn keyed_chunking_is_deterministic_and_keyed() -> TestResult {
    let input = vec![0x42_u8; 600_000];
    let chunk_key = [2_u8; 32];
    let seed = [3_u8; 32];
    let first: Vec<_> =
        Chunker::new(Cursor::new(input.clone()), chunk_key, seed)?.collect::<Result<_, _>>()?;
    let second: Vec<_> =
        Chunker::new(Cursor::new(input.clone()), chunk_key, seed)?.collect::<Result<_, _>>()?;
    let third: Vec<_> =
        Chunker::new(Cursor::new(input), [9_u8; 32], seed)?.collect::<Result<_, _>>()?;
    assert_eq!(first.len(), 1);
    assert_eq!(
        first.first().map(|chunk| chunk.id),
        second.first().map(|chunk| chunk.id)
    );
    assert_ne!(
        first.first().map(|chunk| chunk.id),
        third.first().map(|chunk| chunk.id)
    );
    Ok(())
}

#[test]
fn cumulative_extent_seek_crosses_chunks_in_logarithmic_lookup() -> TestResult {
    let extents = vec![
        Extent {
            logical_end: 100,
            chunk_id: [1; 32],
            pack_path: "data/aa/one.pack".to_owned(),
            codec: ChunkCodec::RawFramed64K,
            chunk_length: 100,
        },
        Extent {
            logical_end: 250,
            chunk_id: [2; 32],
            pack_path: "data/bb/two.pack".to_owned(),
            codec: ChunkCodec::RawFramed64K,
            chunk_length: 150,
        },
        Extent {
            logical_end: 300,
            chunk_id: [3; 32],
            pack_path: "data/cc/three.pack".to_owned(),
            codec: ChunkCodec::RawFramed64K,
            chunk_length: 50,
        },
    ];
    let table = SeekTable::new(300, extents)?;
    let slices = table.locate(90, 170)?;
    assert_eq!(slices.len(), 3);
    assert_eq!(
        slices
            .first()
            .map(|slice| (slice.chunk_offset, slice.length)),
        Some((90, 10))
    );
    assert_eq!(
        slices
            .get(1)
            .map(|slice| (slice.chunk_offset, slice.length)),
        Some((0, 150))
    );
    assert_eq!(
        slices
            .get(2)
            .map(|slice| (slice.chunk_offset, slice.length)),
        Some((0, 10))
    );
    assert!(table.locate(299, 2).is_err());
    Ok(())
}

#[test]
fn catalog_envelopes_round_trip_multiple_frames_and_reject_tampering() -> TestResult {
    let unlocked = Header::initialize(
        FrameCipher::Aes256Gcm,
        b"password",
        "Primary",
        KdfCosts {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
        },
    )?;
    let entries = (0..3000_u64)
        .map(|index| dolmen_format::FileEnvelopeEntry {
            path: format!("folder/file-{index:05}.txt"),
            size: 1,
            modified_unix: 10,
            created_unix: Some(9),
            unix_mode: Some(0o640),
            windows_attributes: None,
            mime_type: "text/plain".to_owned(),
            width: None,
            height: None,
            duration_ms: None,
            preview_snippet: Some("preview text".repeat(12)),
            thumbnail: None,
        })
        .collect::<Vec<_>>();
    let id = [8_u8; 16];
    let envelope = dolmen_format::SnapshotEnvelope {
        version: 1,
        generation: 0,
        id,
        created_unix: 10,
        epoch: 0,
        tags: vec!["test".to_owned()],
        logical_bytes: 3000,
        manifest_path: "meta/00/test.pack".to_owned(),
        entries,
    };
    let sealed =
        dolmen_format::seal_envelope(&envelope, unlocked.keyring(), FrameCipher::Aes256Gcm)?;
    assert!(sealed.bytes.len() >= 64 * 1024);
    let decoded = dolmen_format::open_envelope(
        &sealed.bytes,
        &id,
        unlocked.keyring(),
        FrameCipher::Aes256Gcm,
    )?;
    assert_eq!(decoded.id, id);
    assert_eq!(decoded.entries.len(), 3000);
    assert_eq!(decoded.logical_bytes, 3000);
    assert!(decoded.entry("folder/file-00000.txt").is_some());
    let mut tampered = sealed.bytes;
    let byte = tampered.get_mut(20).ok_or(FormatError::Integrity)?;
    *byte ^= 1;
    assert!(
        dolmen_format::open_envelope(&tampered, &id, unlocked.keyring(), FrameCipher::Aes256Gcm,)
            .is_err()
    );
    Ok(())
}
