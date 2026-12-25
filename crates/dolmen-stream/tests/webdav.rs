// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::sync::Arc;

use dolmen_crypto::{FrameCipher, Header, KdfCosts};
use dolmen_storage::{
    Repository, RepositoryDescriptor, RepositoryReader, SnapshotRequest, create_snapshot,
};
use dolmen_stream::{MountHydrationMode, SnapshotVfs, Vfs, WebDavServer};
use nfs3_server::nfs3_types::nfs3::{filename3, nfsstat3};
use nfs3_server::vfs::NfsReadFileSystem;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FAST: KdfCosts = KdfCosts {
    m_cost: 1024,
    t_cost: 1,
    p_cost: 1,
};

type TestResult = Result<(), Box<dyn Error>>;

#[tokio::test]
async fn webdav_and_nfs_enforce_the_zero_download_metadata_shield() -> TestResult {
    let temporary = std::env::temp_dir().join(format!("dm-dav-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temporary);
    std::fs::create_dir(&temporary)?;
    let repository = Arc::new(Repository::create(
        RepositoryDescriptor::parse(
            &temporary.join("repository").to_string_lossy(),
            Some(dolmen_format::StorageProfile::SyncFolder),
        )?,
        None,
    )?);
    repository.initialize_layout().await?;
    let unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"password", "Primary", FAST)?;
    repository.write_header(&unlocked.header.encode()?).await?;
    let source = temporary.join("source");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("note.txt"), b"note contents")?;
    image::DynamicImage::new_rgb8(16, 16).save(source.join("image.png"))?;
    let report = create_snapshot(
        repository.clone(),
        &unlocked,
        SnapshotRequest {
            sources: vec![source],
            tags: vec!["drive".to_owned()],
            excludes: Vec::new(),
        },
        None,
    )
    .await?;
    let reader = RepositoryReader::new(
        repository.clone(),
        unlocked.keyring().clone(),
        unlocked.header.cipher,
    );
    let envelopes = reader.list_envelopes(None).await?;
    assert_eq!(
        envelopes.first().map(|envelope| envelope.id_hex()),
        Some(report.summary.id.clone())
    );
    let vfs = Vfs::new(
        reader.clone(),
        envelopes.clone(),
        None,
        MountHydrationMode::MetadataOnly,
    )?;
    let server = WebDavServer::start(vfs).await?;
    repository.clear_read_counts();

    let options = request(server.url(), "OPTIONS", "", &[]).await?;
    assert!(
        options.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&options)
    );
    assert!(
        String::from_utf8_lossy(&options)
            .to_ascii_lowercase()
            .contains("dav: 1, 2")
    );
    let listing = request(
        server.url(),
        "PROPFIND",
        "/latest/source",
        &[("Depth", "1")],
    )
    .await?;
    assert!(listing.starts_with(b"HTTP/1.1 207"));
    assert!(
        String::from_utf8_lossy(&listing).contains("source/note.txt"),
        "{}",
        String::from_utf8_lossy(&listing)
    );
    let head = request(server.url(), "HEAD", "/latest/source/note.txt", &[]).await?;
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let metadata = request(
        server.url(),
        "GET",
        "/latest/.dolmen-meta/source/note.txt.json",
        &[],
    )
    .await?;
    assert!(metadata.starts_with(b"HTTP/1.1 200"));
    assert!(String::from_utf8_lossy(&metadata).contains("note contents"));
    let thumbnail = request(
        server.url(),
        "GET",
        "/latest/.dolmen-meta/source/image.png.thumb.bmp",
        &[],
    )
    .await?;
    assert!(thumbnail.starts_with(b"HTTP/1.1 200"));
    let blocked = request(server.url(), "GET", "/latest/source/note.txt", &[]).await?;
    assert!(blocked.starts_with(b"HTTP/1.1 403"));
    let junk = request(server.url(), "PROPFIND", "/.DS_Store", &[("Depth", "0")]).await?;
    assert!(junk.starts_with(b"HTTP/1.1 404"));
    let snapshots = request(server.url(), "PROPFIND", "/snapshots", &[("Depth", "1")]).await?;
    assert!(String::from_utf8_lossy(&snapshots).contains("drive_"));
    let infinite = request(
        server.url(),
        "PROPFIND",
        "/latest/source",
        &[("Depth", "infinity")],
    )
    .await?;
    assert!(String::from_utf8_lossy(&infinite).contains("source/note.txt"));
    assert!(!String::from_utf8_lossy(&infinite).contains("/snapshots/"));
    let counts = repository.read_counts();
    assert_eq!(counts.get("data"), None);
    assert_eq!(counts.get("nursery"), None);
    assert_eq!(counts.get("meta"), None);

    let nfs = SnapshotVfs::with_envelopes(
        reader.clone(),
        envelopes,
        None,
        MountHydrationMode::MetadataOnly,
    )?;
    let root = nfs.root_dir();
    let latest = nfs
        .lookup(&root, &filename3::from(b"latest".to_vec()))
        .await
        .map_err(|_| "latest lookup")?;
    let source_handle = nfs
        .lookup(&latest, &filename3::from(b"source".to_vec()))
        .await
        .map_err(|_| "source lookup")?;
    let note = nfs
        .lookup(&source_handle, &filename3::from(b"note.txt".to_vec()))
        .await
        .map_err(|_| "note lookup")?;
    assert_eq!(nfs.read(&note, 0, 4).await, Err(nfsstat3::NFS3ERR_ACCES));
    let counts = repository.read_counts();
    assert_eq!(counts.get("data"), None);
    assert_eq!(counts.get("nursery"), None);
    assert_eq!(counts.get("meta"), None);

    *server.hydration().write().await = MountHydrationMode::SmartOnDemand;
    let range = request(
        server.url(),
        "GET",
        "/latest/source/note.txt",
        &[("Range", "bytes=0-4")],
    )
    .await?;
    assert!(range.starts_with(b"HTTP/1.1 206"));
    assert!(range.ends_with(b"note "));
    let lock = request(server.url(), "LOCK", "/latest/source/note.txt", &[]).await?;
    assert!(lock.starts_with(b"HTTP/1.1 200"));
    let unlock = request(server.url(), "UNLOCK", "/latest/source/note.txt", &[]).await?;
    assert!(unlock.starts_with(b"HTTP/1.1 204"));
    let put = request(server.url(), "PUT", "/latest/source/note.txt", &[]).await?;
    assert!(put.starts_with(b"HTTP/1.1 403"));
    let cross_origin = request(
        server.url(),
        "HEAD",
        "/latest/source/note.txt",
        &[("Origin", "null")],
    )
    .await?;
    assert!(cross_origin.starts_with(b"HTTP/1.1 403"));
    let bad_token = request(
        &server.url().replacen("/dav/", "/dav/00", 1),
        "HEAD",
        "/latest/source/note.txt",
        &[],
    )
    .await?;
    assert!(bad_token.starts_with(b"HTTP/1.1 403"));
    drop(server);
    let _ = std::fs::remove_dir_all(temporary);
    Ok(())
}

async fn request(
    base: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let address = base
        .strip_prefix("http://127.0.0.1:")
        .ok_or("loopback URL")?;
    let (port, prefix) = address.split_once('/').ok_or("path")?;
    let mut connection =
        tokio::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>()?)).await?;
    let mut request = format!(
        "{method} /{prefix}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    connection.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response).await?;
    Ok(response)
}
