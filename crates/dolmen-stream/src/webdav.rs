// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::net::{Ipv4Addr, SocketAddr};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST, ORIGIN, RANGE,
};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use axum::routing::any;
use dolmen_format::encode_hex;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::error::{Result, StreamError};
use crate::vfs::{MountHydrationMode, Vfs, VfsEntry, format_unix};

const OPEN_RANGE_CLAMP: u64 = 8 * 1024 * 1024;
const READ_CHUNK: u64 = 1024 * 1024;

#[derive(Clone)]
struct WebDavState {
    vfs: Vfs,
    token: String,
    token_hash: String,
    port: u16,
}

pub struct WebDavServer {
    url: String,
    port: u16,
    hydration: std::sync::Arc<RwLock<MountHydrationMode>>,
    last_io: std::sync::Arc<std::sync::Mutex<std::time::Instant>>,
    task: JoinHandle<()>,
}

impl WebDavServer {
    pub async fn start(vfs: Vfs) -> Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let mut token = Zeroizing::new([0_u8; 32]);
        getrandom::fill(token.as_mut_slice()).map_err(|_| StreamError::Transport)?;
        let token_hash = blake3::hash(token.as_slice()).to_hex().to_string();
        let token_hex = encode_hex(token.as_slice());
        let hydration = vfs.hydration();
        let last_io = vfs.last_io();
        let state = WebDavState {
            vfs,
            token: token_hex.clone(),
            token_hash,
            port,
        };
        let router = Router::new()
            .route("/dav/{token}", any(dispatch_root))
            .route("/dav/{token}/{*path}", any(dispatch))
            .with_state(state);
        let task = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/dav/{token_hex}"),
            port,
            hydration,
            last_io,
            task,
        })
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn hydration(&self) -> std::sync::Arc<RwLock<MountHydrationMode>> {
        self.hydration.clone()
    }

    pub fn last_io(&self) -> std::sync::Arc<std::sync::Mutex<std::time::Instant>> {
        self.last_io.clone()
    }
}

impl Drop for WebDavServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn dispatch_root(
    State(state): State<WebDavState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(token): Path<String>,
    request: Request<Body>,
) -> Response<Body> {
    dispatch(
        State(state),
        ConnectInfo(peer),
        Path((token, String::new())),
        request,
    )
    .await
}

async fn dispatch(
    State(state): State<WebDavState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, path)): Path<(String, String)>,
    request: Request<Body>,
) -> Response<Body> {
    let (parts, _) = request.into_parts();
    if !peer.ip().is_loopback()
        || !valid_host(&parts.headers, state.port)
        || parts.headers.contains_key(ORIGIN)
        || parts.headers.contains_key("sec-fetch-site")
        || !valid_token(&token, &state.token_hash)
    {
        return response(StatusCode::FORBIDDEN, "text/plain", Body::from("Forbidden"));
    }
    let path = format!("/{}", path.trim_start_matches('/'));
    match parts.method.as_str() {
        "OPTIONS" => Response::builder()
            .status(StatusCode::OK)
            .header("DAV", "1, 2")
            .header("Allow", "OPTIONS, PROPFIND, HEAD, GET, LOCK, UNLOCK")
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty())),
        "PROPFIND" => propfind(&state, &path, &parts.headers),
        "HEAD" => get(&state, &path, &parts.headers, true).await,
        "GET" => get(&state, &path, &parts.headers, false).await,
        "LOCK" => lock(&path),
        "UNLOCK" => response(StatusCode::NO_CONTENT, "text/plain", Body::empty()),
        "PUT" | "POST" | "DELETE" | "MKCOL" | "MOVE" | "COPY" | "PROPPATCH" => {
            response(StatusCode::FORBIDDEN, "text/plain", Body::from("Read only"))
        }
        _ => response(StatusCode::METHOD_NOT_ALLOWED, "text/plain", Body::empty()),
    }
}

fn valid_token(token: &str, expected_hash: &str) -> bool {
    if token.len() != 64 {
        return false;
    }
    let mut decoded = Zeroizing::new([0_u8; 32]);
    for (index, byte) in decoded.iter_mut().enumerate() {
        let Some(start) = index.checked_mul(2) else {
            return false;
        };
        let Some(end) = start.checked_add(2) else {
            return false;
        };
        let Some(pair) = token.get(start..end) else {
            return false;
        };
        let Ok(value) = u8::from_str_radix(pair, 16) else {
            return false;
        };
        *byte = value;
    }
    blake3::hash(decoded.as_slice()).to_hex().as_str() == expected_hash
}

fn valid_host(headers: &HeaderMap, port: u16) -> bool {
    headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| host == format!("127.0.0.1:{port}"))
}

fn propfind(state: &WebDavState, path: &str, headers: &HeaderMap) -> Response<Body> {
    let depth = headers
        .get("depth")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("1");
    let entries = match state.vfs.entry(path).and_then(|entry| {
        let mut entries = vec![entry];
        if depth == "1" {
            entries.extend(state.vfs.list(path)?);
        } else if depth == "infinity" {
            let root = entries
                .first()
                .map(|entry| entry.path.clone())
                .unwrap_or_default();
            let prefix = format!("{}/", root.trim_end_matches('/'));
            for path in state
                .vfs
                .paths()
                .into_iter()
                .filter(|path| path.starts_with(&prefix) && path != &root)
            {
                entries.push(state.vfs.entry(&path)?);
                if entries.len() >= 256 {
                    break;
                }
            }
        } else if depth != "0" {
            return Err(StreamError::InvalidRequest);
        }
        Ok(entries)
    }) {
        Ok(entries) => entries,
        Err(error) => return error_response(error),
    };
    let token = state.token.clone();
    let mut xml =
        String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">");
    for entry in entries.iter().take(256) {
        xml.push_str(&propfind_entry(&token, entry));
    }
    xml.push_str("</D:multistatus>");
    response(
        StatusCode::MULTI_STATUS,
        "application/xml; charset=utf-8",
        Body::from(xml),
    )
}

fn propfind_entry(token: &str, entry: &VfsEntry) -> String {
    let path = percent_encode(&entry.path);
    let resource_type = if entry.directory {
        "<D:collection/>"
    } else {
        ""
    };
    let modified = format_unix(entry.modified_unix);
    let created = format_unix(entry.created_unix.unwrap_or(entry.modified_unix));
    let etag = format!(
        "\"{}\"",
        blake3::hash(
            format!(
                "{}:{}",
                entry.snapshot_id.as_deref().unwrap_or("virtual"),
                entry.path
            )
            .as_bytes()
        )
        .to_hex()
    );
    format!(
        "<D:response><D:href>/dav/{token}{path}</D:href><D:propstat><D:prop><D:getcontentlength>{}</D:getcontentlength><D:getlastmodified>{modified}</D:getlastmodified><D:creationdate>{created}</D:creationdate><D:getcontenttype>{}</D:getcontenttype><D:getetag>{etag}</D:getetag><D:resourcetype>{resource_type}</D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        entry.size,
        xml_escape(&entry.mime_type),
    )
}

async fn get(state: &WebDavState, path: &str, headers: &HeaderMap, head: bool) -> Response<Body> {
    let entry = match state.vfs.entry(path) {
        Ok(entry) => entry,
        Err(error) => return error_response(error),
    };
    if entry.directory {
        return response(StatusCode::OK, "httpd/unix-directory", Body::empty());
    }
    let range = match requested_range(headers, entry.size) {
        Ok(range) => range,
        Err(response) => return response,
    };
    if !head && entry.inline.is_none() {
        let hydration = state.vfs.hydration();
        if *hydration.read().await == MountHydrationMode::MetadataOnly {
            return response(
                StatusCode::FORBIDDEN,
                "text/plain",
                Body::from("Cloud downloads are disabled"),
            );
        }
    }
    let (start, length) = range.unwrap_or((0, entry.size));
    let status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let etag = format!(
        "\"{}\"",
        blake3::hash(
            format!(
                "{}:{}",
                entry.snapshot_id.as_deref().unwrap_or("virtual"),
                entry.path
            )
            .as_bytes()
        )
        .to_hex()
    );
    let mut builder = Response::builder()
        .status(status)
        .header(ACCEPT_RANGES, "bytes")
        .header(CONTENT_LENGTH, length.to_string())
        .header(CONTENT_TYPE, &entry.mime_type)
        .header(ETAG, etag)
        .header("Last-Modified", format_unix(entry.modified_unix));
    if let Some((start, end)) = range {
        builder = builder.header(
            CONTENT_RANGE,
            format!("bytes {start}-{}/{}", end.saturating_sub(1), entry.size),
        );
    }
    let body = if head {
        Body::empty()
    } else {
        streaming_body(state.vfs.clone(), entry, start, length)
    };
    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn streaming_body(vfs: Vfs, entry: VfsEntry, start: u64, length: u64) -> Body {
    let end = start.saturating_add(length);
    let stream = futures::stream::unfold(
        (vfs, entry, start, end),
        |(vfs, entry, cursor, end)| async move {
            if cursor >= end {
                return None;
            }
            let length = READ_CHUNK.min(end.saturating_sub(cursor));
            let next = cursor.saturating_add(length);
            let result = vfs.read_entry(&entry, cursor, length).await;
            Some((result, (vfs, entry, next, end)))
        },
    );
    Body::from_stream(stream)
}

fn requested_range(
    headers: &HeaderMap,
    size: u64,
) -> std::result::Result<Option<(u64, u64)>, Response<Body>> {
    let Some(value) = headers.get(RANGE).and_then(|value| value.to_str().ok()) else {
        return Ok(None);
    };
    let Some(range) = value
        .strip_prefix("bytes=")
        .filter(|value| !value.contains(','))
    else {
        return Err(range_error(size));
    };
    let Some((start, end)) = range.split_once('-') else {
        return Err(range_error(size));
    };
    if start.is_empty() {
        let suffix = end.parse::<u64>().map_err(|_| range_error(size))?;
        if suffix == 0 || size == 0 {
            return Err(range_error(size));
        }
        let length = suffix.min(size).min(OPEN_RANGE_CLAMP);
        return Ok(Some((size - length, length)));
    }
    let start = start.parse::<u64>().map_err(|_| range_error(size))?;
    if start >= size {
        return Err(range_error(size));
    }
    let length = if end.is_empty() {
        OPEN_RANGE_CLAMP.min(size - start)
    } else {
        let end = end.parse::<u64>().map_err(|_| range_error(size))?;
        if end < start {
            return Err(range_error(size));
        }
        end.saturating_sub(start)
            .saturating_add(1)
            .min(size - start)
    };
    Ok(Some((start, length)))
}

fn range_error(size: u64) -> Response<Body> {
    Response::builder()
        .status(StatusCode::RANGE_NOT_SATISFIABLE)
        .header(CONTENT_RANGE, format!("bytes */{size}"))
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn lock(path: &str) -> Response<Body> {
    let token = blake3::hash(path.as_bytes()).to_hex();
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock><D:locktype><D:read/></D:locktype><D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth><D:timeout>Second-300</D:timeout><D:locktoken><D:href>urn:uuid:{token}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>"
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/xml; charset=utf-8")
        .header("Lock-Token", format!("<urn:uuid:{token}>"))
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn percent_encode(path: &str) -> String {
    let mut output = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    xml_escape(&output)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn response(status: StatusCode, content_type: &str, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn error_response(error: StreamError) -> Response<Body> {
    let status = match error {
        StreamError::Forbidden => StatusCode::FORBIDDEN,
        StreamError::Range | StreamError::InvalidRequest => StatusCode::NOT_FOUND,
        StreamError::Unsupported => StatusCode::SERVICE_UNAVAILABLE,
        StreamError::Storage | StreamError::Transport => StatusCode::INTERNAL_SERVER_ERROR,
    };
    response(status, "text/plain", Body::empty())
}
