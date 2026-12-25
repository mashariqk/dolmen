// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::HashMap;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use dolmen_crypto::{FrameCipher, Header, KdfCosts};
use dolmen_format::{
    ChunkCodec, Extent, PackBuilder, PackKind, PlainChunk, PreparedChunk, StorageProfile,
    encode_hex, random_id,
};
use dolmen_storage::{
    FileEntry, Repository, RepositoryDescriptor, RepositoryReader, SnapshotManifest,
};
use dolmen_stream::MediaServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn Error>>;

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[tokio::test]
async fn http_ranges_origin_etags_and_revocation_are_enforced() -> TestResult {
    let path =
        std::env::temp_dir().join(format!("dolmen-stream-test-{}", encode_hex(&random_id()?)));
    std::fs::create_dir(&path)?;
    let temporary = TestDir(path.clone());
    let descriptor = RepositoryDescriptor::parse(
        &path.join("repo").to_string_lossy(),
        Some(StorageProfile::SyncFolder),
    )?;
    let repository = Arc::new(Repository::create(descriptor, None)?);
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
    let plaintext: Vec<u8> = (0..9 * 1024 * 1024)
        .map(|index| (index % 251) as u8)
        .collect();
    let chunk_id = [7_u8; 32];
    let prepared = PreparedChunk::prepare(
        PlainChunk {
            id: chunk_id,
            plaintext: Zeroizing::new(plaintext.clone()),
        },
        true,
    )?;
    let key = unlocked.keyring().derive_subkey(0, "dolmen.v1.data-aead")?;
    let mut builder = PackBuilder::new(
        PackKind::Data,
        StorageProfile::SyncFolder,
        0,
        FrameCipher::Aes256Gcm,
        *key,
    )?;
    builder.add_chunk(&prepared)?;
    let sealed = builder.finish()?;
    let pack_path = sealed.path.clone();
    repository.write_pack(&sealed).await?;
    let manifest = SnapshotManifest {
        version: 1,
        generation: 0,
        id: random_id()?,
        created_unix: 1,
        epoch: 0,
        tags: Vec::new(),
        metadata_parts: Vec::new(),
        files: vec![FileEntry {
            path: "movie.mp4".to_owned(),
            size: u64::try_from(plaintext.len())?,
            modified_unix: 1,
            unix_mode: None,
            windows_attributes: None,
            extents: vec![Extent {
                logical_end: u64::try_from(plaintext.len())?,
                chunk_id,
                pack_path,
                codec: ChunkCodec::RawFramed64K,
                chunk_length: u64::try_from(plaintext.len())?,
            }],
        }],
    };
    let reader = RepositoryReader::new(
        repository,
        unlocked.keyring().clone(),
        FrameCipher::Aes256Gcm,
    );
    let server = MediaServer::start().await?;
    let registry = server.registry();
    let ticket = registry
        .register(reader, manifest, "movie.mp4", 120)
        .await?;
    let stream_path = ticket
        .url
        .get(ticket.url.find("/stream/").ok_or("path")?..)
        .ok_or("path")?
        .to_owned();

    let open = request(
        registry.port(),
        &stream_path,
        "GET",
        "Range: bytes=0-\r\n",
        None,
    )
    .await?;
    assert_eq!(open.status, 206);
    assert_eq!(
        open.headers.get("content-length").map(String::as_str),
        Some("8388608")
    );
    assert_eq!(open.body.len(), 8 * 1024 * 1024);
    assert_eq!(
        open.body.get(65_536..65_536 + 32),
        plaintext.get(65_536..65_536 + 32)
    );

    let scrub = request(
        registry.port(),
        &stream_path,
        "GET",
        "Range: bytes=1048576-1048607\r\n",
        None,
    )
    .await?;
    assert_eq!(scrub.status, 206);
    assert_eq!(
        scrub.body,
        plaintext.get(1_048_576..1_048_608).ok_or("range")?
    );

    let tail = request(
        registry.port(),
        &stream_path,
        "GET",
        "Range: bytes=-32\r\n",
        None,
    )
    .await?;
    assert_eq!(tail.status, 206);
    assert_eq!(
        tail.body,
        plaintext.get(plaintext.len() - 32..).ok_or("range")?
    );

    let invalid = request(
        registry.port(),
        &stream_path,
        "GET",
        "Range: bytes=999999999-\r\n",
        None,
    )
    .await?;
    assert_eq!(invalid.status, 416);
    assert_eq!(
        invalid.headers.get("content-range").map(String::as_str),
        Some(format!("bytes */{}", plaintext.len()).as_str())
    );

    let cross_origin = request(
        registry.port(),
        &stream_path,
        "GET",
        "Origin: null\r\n",
        None,
    )
    .await?;
    assert_eq!(cross_origin.status, 403);
    let bad_host = request(
        registry.port(),
        &stream_path,
        "GET",
        "",
        Some("example.invalid"),
    )
    .await?;
    assert_eq!(bad_host.status, 403);
    let stale_if_range = request(
        registry.port(),
        &stream_path,
        "HEAD",
        "Range: bytes=0-99\r\nIf-Range: \"stale\"\r\n",
        None,
    )
    .await?;
    assert_eq!(stale_if_range.status, 200);
    assert_eq!(
        stale_if_range
            .headers
            .get("content-length")
            .map(String::as_str),
        Some(plaintext.len().to_string().as_str())
    );
    assert!(stale_if_range.body.is_empty());

    registry.revoke_all().await;
    let revoked = request(
        registry.port(),
        &stream_path,
        "GET",
        "Range: bytes=0-31\r\n",
        None,
    )
    .await?;
    assert_eq!(revoked.status, 403);
    drop(temporary);
    Ok(())
}

async fn request(
    port: u16,
    path: &str,
    method: &str,
    extra_headers: &str,
    host_override: Option<&str>,
) -> Result<HttpResponse, Box<dyn Error>> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let host = host_override.map_or_else(|| format!("127.0.0.1:{port}"), str::to_owned);
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra_headers}\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut encoded = Vec::new();
    stream.read_to_end(&mut encoded).await?;
    let header_end = encoded
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("headers")?;
    let body_start = header_end + 4;
    let header_text = std::str::from_utf8(encoded.get(..header_end).ok_or("headers")?)?;
    let mut lines = header_text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or("status")?
        .parse::<u16>()?;
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    Ok(HttpResponse {
        status,
        headers,
        body: encoded.get(body_start..).ok_or("body")?.to_vec(),
    })
}
