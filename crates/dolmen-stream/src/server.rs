// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{
    ACCEPT_RANGES, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST,
    IF_NONE_MATCH, IF_RANGE, ORIGIN, RANGE,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use dolmen_format::encode_hex;
use dolmen_storage::{RepositoryReader, SnapshotManifest};
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

use crate::error::{Result, StreamError};

const OPEN_RANGE_CLAMP: u64 = 8 * 1024 * 1024;
const BODY_CHUNK: u64 = 1024 * 1024;

#[derive(Clone)]
struct ActiveStream {
    id: String,
    reader: RepositoryReader,
    manifest: Arc<SnapshotManifest>,
    virtual_path: String,
    size: u64,
    etag: String,
    expires: tokio::time::Instant,
    expires_unix: u64,
    url: String,
}

#[derive(Clone)]
pub struct StreamRegistry {
    active: Arc<RwLock<HashMap<String, ActiveStream>>>,
    port: u16,
}

#[derive(Clone)]
pub struct StreamTicket {
    pub id: String,
    pub url: String,
    pub expires_unix: u64,
}

pub struct MediaServer {
    registry: StreamRegistry,
}

impl MediaServer {
    pub async fn start() -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let registry = StreamRegistry {
            active: Arc::new(RwLock::new(HashMap::new())),
            port,
        };
        let router = Router::new()
            .route("/stream/{token}/{name}", any(serve_stream))
            .with_state(registry.clone());
        tokio::spawn(async move {
            if let Err(error) = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            {
                eprintln!("dolmen loopback media server stopped: {error}");
            }
        });
        Ok(Self { registry })
    }

    pub fn registry(&self) -> StreamRegistry {
        self.registry.clone()
    }
}

impl StreamRegistry {
    pub fn port(&self) -> u16 {
        self.port
    }

    pub async fn register(
        &self,
        reader: RepositoryReader,
        manifest: SnapshotManifest,
        virtual_path: &str,
        ttl_minutes: u32,
    ) -> Result<StreamTicket> {
        let file_size = manifest.file(virtual_path)?.size;
        let ttl = ttl_minutes.clamp(1, 24 * 60);
        let token = Zeroizing::new(random_token()?);
        let token_hex = encode_hex(token.as_slice());
        let id = blake3::hash(token.as_slice()).to_hex().to_string();
        let etag = format!(
            "\"{}\"",
            blake3::hash(format!("{}:{virtual_path}", manifest.id_hex()).as_bytes()).to_hex()
        );
        let name = std::path::Path::new(virtual_path)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(StreamError::InvalidRequest)?;
        let safe_name: String = name
            .chars()
            .filter(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
            })
            .collect();
        if safe_name.is_empty() {
            return Err(StreamError::InvalidRequest);
        }
        let url = format!(
            "http://127.0.0.1:{}/stream/{token_hex}/{safe_name}",
            self.port
        );
        let expires_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| StreamError::InvalidRequest)?
            .as_secs()
            .saturating_add(u64::from(ttl) * 60);
        let active = ActiveStream {
            id: id.clone(),
            reader,
            manifest: Arc::new(manifest),
            virtual_path: virtual_path.to_owned(),
            size: file_size,
            etag,
            expires: tokio::time::Instant::now() + Duration::from_secs(u64::from(ttl) * 60),
            expires_unix,
            url: url.clone(),
        };
        self.active.write().await.insert(id.clone(), active);
        Ok(StreamTicket {
            id,
            url,
            expires_unix,
        })
    }

    pub async fn revoke(&self, id: &str) -> bool {
        self.active.write().await.remove(id).is_some()
    }

    pub async fn revoke_all(&self) {
        self.active.write().await.clear();
    }

    pub async fn active_count(&self) -> usize {
        let now = tokio::time::Instant::now();
        self.active
            .write()
            .await
            .retain(|_, stream| stream.expires > now);
        self.active.read().await.len()
    }

    pub async fn list(&self) -> Vec<StreamTicket> {
        self.active_count().await;
        self.active
            .read()
            .await
            .values()
            .map(|stream| StreamTicket {
                id: stream.id.clone(),
                url: stream.url.clone(),
                expires_unix: stream.expires_unix,
            })
            .collect()
    }
}

async fn serve_stream(
    State(registry): State<StreamRegistry>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, _name)): Path<(String, String)>,
    request: Request<Body>,
) -> Response<Body> {
    let (parts, _) = request.into_parts();
    match serve_validated(&registry, peer, &token, &parts.method, &parts.headers).await {
        Ok(response) => response,
        Err(error) => error_response(error),
    }
}

async fn serve_validated(
    registry: &StreamRegistry,
    peer: SocketAddr,
    token: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response<Body>> {
    if !peer.ip().is_loopback() || !valid_host(headers, registry.port) || cross_origin(headers) {
        return Err(StreamError::Forbidden);
    }
    if method != Method::GET && method != Method::HEAD {
        return error_with_status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let decoded = decode_token(token)?;
    let id = blake3::hash(&decoded).to_hex().to_string();
    let active = registry
        .active
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or(StreamError::Forbidden)?;
    if tokio::time::Instant::now() >= active.expires {
        registry.active.write().await.remove(&id);
        return Err(StreamError::Forbidden);
    }
    if headers
        .get(IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        == Some(active.etag.as_str())
    {
        return response_with_headers(registry, StatusCode::NOT_MODIFIED, &active, None, 0, true);
    }
    let if_range = headers.get(IF_RANGE).and_then(|value| value.to_str().ok());
    let range_header = headers.get(RANGE).and_then(|value| value.to_str().ok());
    let requested_range = if if_range.is_some_and(|value| value != active.etag) {
        None
    } else {
        match range_header
            .map(|value| parse_range(value, active.size))
            .transpose()
        {
            Ok(range) => range,
            Err(_) => return range_not_satisfiable(active.size),
        }
    };
    let head = method == Method::HEAD;
    if let Some(range) = requested_range {
        response_with_headers(
            registry,
            StatusCode::PARTIAL_CONTENT,
            &active,
            Some(range),
            range.1 - range.0,
            head,
        )
    } else {
        response_with_headers(registry, StatusCode::OK, &active, None, active.size, head)
    }
}

fn response_with_headers(
    registry: &StreamRegistry,
    status: StatusCode,
    active: &ActiveStream,
    range: Option<(u64, u64)>,
    length: u64,
    head: bool,
) -> Result<Response<Body>> {
    let mut builder = Response::builder()
        .status(status)
        .header(ACCEPT_RANGES, "bytes")
        .header(CACHE_CONTROL, "private, no-store")
        .header(ETAG, &active.etag)
        .header(CONTENT_LENGTH, length.to_string())
        .header(CONTENT_TYPE, media_type(&active.virtual_path))
        .header("x-content-type-options", "nosniff")
        .header("content-security-policy", "default-src 'none'");
    if let Some((start, end)) = range {
        builder = builder.header(
            CONTENT_RANGE,
            format!("bytes {start}-{}/{}", end - 1, active.size),
        );
    }
    let body = if head || status == StatusCode::NOT_MODIFIED {
        Body::empty()
    } else {
        let (start, length) = range.map_or((0, active.size), |(start, end)| (start, end - start));
        streaming_body(registry, active, start, length)
    };
    builder.body(body).map_err(|_| StreamError::InvalidRequest)
}

fn streaming_body(
    registry: &StreamRegistry,
    active: &ActiveStream,
    start: u64,
    length: u64,
) -> Body {
    struct Cursor {
        registry: StreamRegistry,
        stream_id: String,
        expires: tokio::time::Instant,
        reader: RepositoryReader,
        manifest: Arc<SnapshotManifest>,
        path: String,
        offset: u64,
        end: u64,
    }
    let cursor = Cursor {
        registry: registry.clone(),
        stream_id: active.id.clone(),
        expires: active.expires,
        reader: active.reader.fork(),
        manifest: active.manifest.clone(),
        path: active.virtual_path.clone(),
        offset: start,
        end: start.saturating_add(length),
    };
    let stream = futures::stream::unfold(cursor, |mut cursor| async move {
        if cursor.offset >= cursor.end {
            return None;
        }
        if tokio::time::Instant::now() >= cursor.expires
            || !cursor
                .registry
                .active
                .read()
                .await
                .contains_key(&cursor.stream_id)
        {
            cursor.offset = cursor.end;
            return Some((
                Err(std::io::Error::other("stream capability revoked")),
                cursor,
            ));
        }
        let length = BODY_CHUNK.min(cursor.end - cursor.offset);
        match cursor
            .reader
            .read_file_range(&cursor.manifest, &cursor.path, cursor.offset, length)
            .await
        {
            Ok(plaintext) => {
                cursor.offset = cursor
                    .offset
                    .saturating_add(u64::try_from(plaintext.len()).unwrap_or(0));
                Some((
                    Ok::<Bytes, std::io::Error>(Bytes::from(plaintext.to_vec())),
                    cursor,
                ))
            }
            Err(_) => {
                cursor.offset = cursor.end;
                Some((
                    Err(std::io::Error::other("encrypted media read failed")),
                    cursor,
                ))
            }
        }
    });
    Body::from_stream(stream)
}

fn parse_range(value: &str, size: u64) -> Result<(u64, u64)> {
    let specification = value.strip_prefix("bytes=").ok_or(StreamError::Range)?;
    if specification.contains(',') {
        return Err(StreamError::Range);
    }
    let (start, end) = specification.split_once('-').ok_or(StreamError::Range)?;
    if size == 0 {
        return Err(StreamError::Range);
    }
    if start.is_empty() {
        let suffix = end.parse::<u64>().map_err(|_| StreamError::Range)?;
        if suffix == 0 {
            return Err(StreamError::Range);
        }
        let length = suffix.min(size);
        return Ok((size - length, size));
    }
    let start = start.parse::<u64>().map_err(|_| StreamError::Range)?;
    if start >= size {
        return Err(StreamError::Range);
    }
    if end.is_empty() {
        let end = if start == 0 {
            OPEN_RANGE_CLAMP.min(size)
        } else {
            size
        };
        return Ok((start, end));
    }
    let inclusive_end = end.parse::<u64>().map_err(|_| StreamError::Range)?;
    if inclusive_end < start {
        return Err(StreamError::Range);
    }
    let end = inclusive_end.saturating_add(1).min(size);
    Ok((start, end))
}

fn valid_host(headers: &HeaderMap, port: u16) -> bool {
    headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host == format!("127.0.0.1:{port}"))
}

fn cross_origin(headers: &HeaderMap) -> bool {
    headers.contains_key(ORIGIN)
        || headers
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value != "none")
}

fn decode_token(token: &str) -> Result<Zeroizing<Vec<u8>>> {
    if token.len() != 64 {
        return Err(StreamError::Forbidden);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(32));
    for pair in token.as_bytes().chunks(2) {
        let high = hex_value(*pair.first().ok_or(StreamError::Forbidden)?)?;
        let low = hex_value(*pair.get(1).ok_or(StreamError::Forbidden)?)?;
        bytes.push((high << 4) | low);
    }
    Ok(bytes)
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(StreamError::Forbidden),
    }
}

fn random_token() -> Result<[u8; 32]> {
    let mut token = [0_u8; 32];
    getrandom::fill(&mut token).map_err(|_| StreamError::Transport)?;
    Ok(token)
}

fn media_type(path: &str) -> &'static str {
    let extension = std::path::Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "mp4" | "m4v" => "video/mp4",
        "mkv" => "video/x-matroska",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        "flac" => "audio/flac",
        _ => "application/octet-stream",
    }
}

fn error_response(error: StreamError) -> Response<Body> {
    let status = match error {
        StreamError::Forbidden | StreamError::Storage => StatusCode::FORBIDDEN,
        StreamError::Range => StatusCode::RANGE_NOT_SATISFIABLE,
        StreamError::InvalidRequest => StatusCode::BAD_REQUEST,
        StreamError::Transport | StreamError::Unsupported => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error_with_status(status).unwrap_or_else(|_| Response::new(Body::empty()))
}

fn error_with_status(status: StatusCode) -> Result<Response<Body>> {
    Response::builder()
        .status(status)
        .header(CACHE_CONTROL, "private, no-store")
        .body(Body::empty())
        .map_err(|_| StreamError::InvalidRequest)
}

fn range_not_satisfiable(size: u64) -> Result<Response<Body>> {
    Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(CACHE_CONTROL, "private, no-store")
        .header(CONTENT_RANGE, format!("bytes */{size}"))
        .body(Body::empty())
        .map_err(|_| StreamError::InvalidRequest)
}

pub fn loopback_address(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}
