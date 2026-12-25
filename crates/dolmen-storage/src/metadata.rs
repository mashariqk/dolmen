// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use dolmen_format::{FileEnvelopeEntry, ThumbnailBlob, ThumbnailFormat};
use image::{GenericImageView, ImageFormat, ImageReader};

use crate::snapshot::SourceFile;

const MAX_PROBE: u64 = 1024 * 1024;

#[derive(Default)]
struct MediaInfo {
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
}

pub(crate) fn extract(source: &SourceFile) -> FileEnvelopeEntry {
    let path = &source.canonical;
    let head = read_range(path, 0, 512).unwrap_or_default();
    let mime_type = infer_mime(path, &head).to_owned();
    let mut media = MediaInfo::default();
    if mime_type.starts_with("image/") {
        media = image_info(path);
    } else if mime_type.starts_with("video/") {
        media = mp4_info(path, source.size);
    } else if mime_type == "audio/flac" {
        media.duration_ms = flac_duration(&head);
    } else if mime_type == "audio/wav" {
        media = wav_info(path);
    }
    let preview_snippet = if is_text_path(path) {
        read_range(path, 0, 512)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|text| utf8_prefix(&text, 256))
    } else {
        None
    };
    let thumbnail = if mime_type.starts_with("image/") {
        make_thumbnail(path)
    } else {
        None
    };
    FileEnvelopeEntry {
        path: source.virtual_path.clone(),
        size: source.size,
        modified_unix: source.modified_unix,
        created_unix: source.created_unix,
        unix_mode: source.unix_mode,
        windows_attributes: source.windows_attributes,
        mime_type,
        width: media.width,
        height: media.height,
        duration_ms: media.duration_ms,
        preview_snippet,
        thumbnail,
    }
}

pub(crate) fn apply_thumbnail_budget(entries: &mut [FileEnvelopeEntry]) {
    let mut used = 0_usize;
    for entry in entries {
        let Some(size) = entry
            .thumbnail
            .as_ref()
            .map(|thumbnail| thumbnail.bytes.len())
        else {
            continue;
        };
        if used.saturating_add(size) > dolmen_format::MAX_INLINE_THUMBNAIL_BYTES {
            entry.thumbnail = None;
        } else {
            used = used.saturating_add(size);
        }
    }
}

fn infer_mime(path: &Path, head: &[u8]) -> &'static str {
    if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if head.starts_with(&[0xff, 0xd8, 0xff]) {
        return "image/jpeg";
    }
    if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        return "image/gif";
    }
    if head.starts_with(b"BM") {
        return "image/bmp";
    }
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP".as_slice()) {
        return "image/webp";
    }
    if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WAVE".as_slice()) {
        return "audio/wav";
    }
    if head.starts_with(b"fLaC") {
        return "audio/flac";
    }
    if head.get(4..8) == Some(b"ftyp".as_slice()) {
        return if head.get(8..12) == Some(b"qt  ".as_slice()) {
            "video/quicktime"
        } else {
            "video/mp4"
        };
    }
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "mp4" | "m4v" => "video/mp4",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        "wav" => "audio/wav",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "md" => "text/markdown",
        "json" => "application/json",
        _ if is_text_path(path) => "text/plain",
        _ => "application/octet-stream",
    }
}

fn is_text_path(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "txt"
            | "md"
            | "rs"
            | "js"
            | "css"
            | "html"
            | "json"
            | "toml"
            | "yaml"
            | "yml"
            | "py"
            | "c"
            | "cc"
            | "cpp"
            | "h"
            | "hpp"
            | "sh"
            | "xml"
            | "csv"
    )
}

fn utf8_prefix(text: &str, maximum: usize) -> String {
    let mut end = text.len().min(maximum);
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or("").to_owned()
}

fn decode_image(path: &Path) -> Option<image::DynamicImage> {
    let reader = ImageReader::open(path).ok()?;
    let reader = reader.with_guessed_format().ok()?;
    reader.decode().ok()
}

fn image_info(path: &Path) -> MediaInfo {
    let Some(image) = decode_image(path) else {
        return MediaInfo::default();
    };
    let (width, height) = image.dimensions();
    MediaInfo {
        width: Some(width),
        height: Some(height),
        duration_ms: None,
    }
}

fn make_thumbnail(path: &Path) -> Option<ThumbnailBlob> {
    let image = decode_image(path)?;
    let thumbnail = image.thumbnail(72, 72).to_rgb8();
    let width = u16::try_from(thumbnail.width()).ok()?;
    let height = u16::try_from(thumbnail.height()).ok()?;
    let mut encoded = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(thumbnail)
        .write_to(&mut encoded, ImageFormat::Bmp)
        .ok()?;
    let bytes = encoded.into_inner();
    if bytes.len() > dolmen_format::MAX_THUMBNAIL_BYTES {
        return None;
    }
    Some(ThumbnailBlob {
        format: ThumbnailFormat::Bmp,
        width,
        height,
        bytes,
    })
}

fn flac_duration(head: &[u8]) -> Option<u64> {
    if !head.starts_with(b"fLaC") || head.len() < 42 || head.get(4).copied()? & 0x7f != 0 {
        return None;
    }
    let packed = read_u64(head, 18)?;
    let sample_rate = (packed >> 44) & 0x0f_ffff;
    let samples = packed & 0x0f_ffff_ffff;
    if sample_rate == 0 {
        return None;
    }
    Some(((samples as u128 * 1000) / sample_rate as u128) as u64)
}

fn wav_info(path: &Path) -> MediaInfo {
    let bytes = read_range(path, 0, MAX_PROBE).unwrap_or_default();
    let mut info = MediaInfo::default();
    let mut channels = 0_u16;
    let mut sample_rate = 0_u32;
    let mut bits = 0_u16;
    let mut data_length = None;
    let mut cursor = 12_usize;
    while let Some(id) = bytes.get(cursor..cursor.saturating_add(4)) {
        let Some(length) = read_u32(&bytes, cursor + 4).map(|value| value as usize) else {
            break;
        };
        let body = cursor.saturating_add(8);
        if id == b"fmt " {
            channels = read_u16(&bytes, body + 2).unwrap_or(0);
            sample_rate = read_u32(&bytes, body + 4).unwrap_or(0);
            bits = read_u16(&bytes, body + 14).unwrap_or(0);
        } else if id == b"data" {
            data_length = Some(length);
            break;
        }
        cursor = match body
            .checked_add(length)
            .and_then(|end| end.checked_add(length % 2))
        {
            Some(next) if next <= bytes.len() => next,
            _ => break,
        };
    }
    let rate = u64::from(sample_rate)
        .checked_mul(u64::from(channels))
        .and_then(|value| value.checked_mul(u64::from(bits) / 8));
    if let (Some(rate), Some(length)) = (rate.filter(|rate| *rate > 0), data_length) {
        info.duration_ms = Some((length as u128 * 1000 / rate as u128) as u64);
    }
    info
}

fn mp4_info(path: &Path, size: u64) -> MediaInfo {
    let mut info = MediaInfo::default();
    if let Some(bytes) = read_range(path, 0, MAX_PROBE) {
        parse_mp4_segment(&bytes, &mut info);
    }
    if size > MAX_PROBE
        && let Some(bytes) = read_range(path, size.saturating_sub(MAX_PROBE), MAX_PROBE)
    {
        parse_mp4_segment(&bytes, &mut info);
    }
    info
}

fn parse_mp4_segment(bytes: &[u8], info: &mut MediaInfo) {
    if let Some(position) = bytes.windows(4).position(|window| window == b"moov") {
        if let Some(start) = position.checked_sub(4) {
            parse_mp4_box(bytes, start, 0, info);
        }
    } else {
        parse_mp4_box(bytes, 0, 0, info);
    }
}

fn parse_mp4_box(bytes: &[u8], start: usize, depth: u8, info: &mut MediaInfo) -> bool {
    if depth > 6 {
        return false;
    }
    let Some(size) = read_u32(bytes, start).map(|value| value as usize) else {
        return false;
    };
    let Some(kind) = bytes.get(start + 4..start + 8) else {
        return false;
    };
    let header = if size == 1 { 16 } else { 8 };
    let size = if size == 1 {
        read_u64(bytes, start + 8).and_then(|value| usize::try_from(value).ok())
    } else if size == 0 {
        bytes.len().checked_sub(start)
    } else {
        Some(size)
    };
    let Some(size) = size.filter(|size| *size >= header) else {
        return false;
    };
    let Some(end) = start.checked_add(size).filter(|end| *end <= bytes.len()) else {
        return false;
    };
    let body = start + header;
    if kind == b"mvhd" {
        let version = bytes.get(body).copied().unwrap_or(0);
        let (scale, duration) = if version == 1 {
            (
                read_u32(bytes, body + 20).map(u64::from),
                read_u64(bytes, body + 24),
            )
        } else {
            (
                read_u32(bytes, body + 12).map(u64::from),
                read_u32(bytes, body + 16).map(u64::from),
            )
        };
        if let (Some(scale), Some(duration)) = (scale.filter(|scale| *scale > 0), duration) {
            info.duration_ms = Some((duration as u128 * 1000 / scale as u128) as u64);
        }
    } else if kind == b"tkhd" {
        let version = bytes.get(body).copied().unwrap_or(0);
        let offset = if version == 1 { 84 } else { 76 };
        let width = read_u32(bytes, body + offset).map(|value| value >> 16);
        let height = read_u32(bytes, body + offset + 4).map(|value| value >> 16);
        if width.is_some_and(|width| width > 0) {
            info.width = width;
            info.height = height;
        }
    } else if matches!(kind, b"moov" | b"trak" | b"mdia") {
        let mut cursor = body;
        while cursor < end {
            let Some(next) = read_u32(bytes, cursor)
                .and_then(|size| usize::try_from(size).ok())
                .and_then(|size| cursor.checked_add(size))
                .filter(|next| *next <= end)
            else {
                break;
            };
            let _ = parse_mp4_box(bytes, cursor, depth + 1, info);
            cursor = next;
        }
    }
    true
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn read_range(path: &Path, offset: u64, length: u64) -> Option<Vec<u8>> {
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = Vec::new();
    file.take(length).read_to_end(&mut bytes).ok()?;
    Some(bytes)
}
