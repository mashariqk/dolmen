// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use hkdf::Hkdf;
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};
use crate::protocol::{DaemonRequest, DaemonResponse, ProgressEvent};
use crate::runtime::{MAX_IPC_FRAME, RuntimePaths};

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}
pub type BoxedIo = Box<dyn IoStream>;

pub struct Wire {
    stream: BoxedIo,
    key: Zeroizing<[u8; 32]>,
    send_direction: u8,
    receive_direction: u8,
    send_sequence: u64,
    receive_sequence: u64,
}

impl Wire {
    pub async fn send<T: Serialize>(&mut self, message: &T) -> Result<()> {
        let plaintext = Zeroizing::new(postcard::to_stdvec(message)?);
        if plaintext.len() > MAX_IPC_FRAME {
            return Err(DaemonError::Protocol);
        }
        let aad = frame_aad(self.send_direction, self.send_sequence);
        let encrypted = dolmen_crypto::seal_blob(&self.key, &aad, &plaintext)
            .map_err(|_| DaemonError::Protocol)?;
        if encrypted.len() > MAX_IPC_FRAME {
            return Err(DaemonError::Protocol);
        }
        let length = u32::try_from(encrypted.len()).map_err(|_| DaemonError::Protocol)?;
        self.stream.write_u32_le(length).await?;
        self.stream.write_all(&encrypted).await?;
        self.stream.flush().await?;
        self.send_sequence = self
            .send_sequence
            .checked_add(1)
            .ok_or(DaemonError::Protocol)?;
        Ok(())
    }

    pub async fn receive<T: DeserializeOwned>(&mut self) -> Result<T> {
        let length = self.stream.read_u32_le().await?;
        let length = usize::try_from(length).map_err(|_| DaemonError::Protocol)?;
        if !(28..=MAX_IPC_FRAME).contains(&length) {
            return Err(DaemonError::Protocol);
        }
        let mut encrypted = Zeroizing::new(vec![0_u8; length]);
        self.stream.read_exact(&mut encrypted).await?;
        let aad = frame_aad(self.receive_direction, self.receive_sequence);
        let plaintext = dolmen_crypto::open_blob(&self.key, &aad, &encrypted)
            .map_err(|_| DaemonError::Protocol)?;
        self.receive_sequence = self
            .receive_sequence
            .checked_add(1)
            .ok_or(DaemonError::Protocol)?;
        Ok(postcard::from_bytes(&plaintext)?)
    }
}

pub struct DaemonClient {
    wire: Wire,
}

impl DaemonClient {
    pub async fn connect() -> Result<Self> {
        let paths = RuntimePaths::current()?;
        Self::connect_to(&paths).await
    }

    pub async fn connect_autostart() -> Result<Self> {
        match Self::connect().await {
            Ok(client) => Ok(client),
            Err(_) => {
                spawn_daemon()?;
                let mut client = None;
                for _ in 0..10 {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                    if let Ok(connected) = Self::connect().await {
                        client = Some(connected);
                        break;
                    }
                }
                client.ok_or(DaemonError::Protocol)
            }
        }
    }

    pub async fn connect_to(paths: &RuntimePaths) -> Result<Self> {
        let stream = connect_stream(paths).await?;
        let cookie = paths.read_cookie()?;
        let wire = client_handshake(stream, &cookie).await?;
        Ok(Self { wire })
    }

    pub async fn request(&mut self, request: &DaemonRequest) -> Result<DaemonResponse> {
        self.request_with_progress(request, |_| {}).await
    }

    pub async fn request_with_progress<F>(
        &mut self,
        request: &DaemonRequest,
        mut on_progress: F,
    ) -> Result<DaemonResponse>
    where
        F: FnMut(ProgressEvent) + Send,
    {
        self.wire.send(request).await?;
        loop {
            let response: DaemonResponse = self.wire.receive().await?;
            if let DaemonResponse::Progress(event) = response {
                on_progress(event);
            } else {
                return Ok(response);
            }
        }
    }
}

#[cfg(unix)]
async fn connect_stream(paths: &RuntimePaths) -> Result<BoxedIo> {
    let stream = tokio::net::UnixStream::connect(&paths.endpoint).await?;
    let credentials = stream.peer_cred()?;
    if !paths.owner_matches(credentials.uid())? {
        return Err(DaemonError::Protocol);
    }
    Ok(Box::new(stream))
}

#[cfg(windows)]
async fn connect_stream(paths: &RuntimePaths) -> Result<BoxedIo> {
    let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(&paths.endpoint)?;
    Ok(Box::new(stream))
}

#[cfg(unix)]
pub struct IpcListener {
    listener: tokio::net::UnixListener,
    paths: RuntimePaths,
}

#[cfg(windows)]
pub struct IpcListener {
    paths: RuntimePaths,
    next: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
}

impl IpcListener {
    pub fn bind(paths: RuntimePaths) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};
            let socket = std::path::Path::new(&paths.endpoint);
            if socket.exists() {
                if std::os::unix::net::UnixStream::connect(&paths.endpoint).is_ok() {
                    return Err(DaemonError::Protocol);
                }
                let metadata = std::fs::symlink_metadata(socket)?;
                if !metadata.file_type().is_socket() {
                    return Err(DaemonError::Protocol);
                }
                std::fs::remove_file(socket)?;
            }
            let listener = tokio::net::UnixListener::bind(socket)?;
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self { listener, paths })
        }
        #[cfg(windows)]
        {
            let next = create_pipe(&paths, true)?;
            Ok(Self {
                paths,
                next: Some(next),
            })
        }
    }

    pub async fn accept(&mut self) -> Result<BoxedIo> {
        #[cfg(unix)]
        {
            let (stream, _) = self.listener.accept().await?;
            let credentials = stream.peer_cred()?;
            if !self.paths.owner_matches(credentials.uid())? {
                return Err(DaemonError::Protocol);
            }
            Ok(Box::new(stream))
        }
        #[cfg(windows)]
        {
            let server = self.next.take().ok_or(DaemonError::Protocol)?;
            self.next = Some(create_pipe(&self.paths, false)?);
            server.connect().await?;
            Ok(Box::new(server))
        }
    }
}

#[cfg(windows)]
fn create_pipe(
    paths: &RuntimePaths,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    Ok(options.create(&paths.endpoint)?)
}

async fn client_handshake(mut stream: BoxedIo, cookie: &[u8]) -> Result<Wire> {
    let client_secret = StaticSecret::from(random_32()?);
    let client_public = PublicKey::from(&client_secret);
    let client_nonce = random_32()?;
    let tag = hello_tag(
        cookie,
        b"client",
        &[client_public.as_bytes(), &client_nonce],
    )?;
    stream.write_all(client_public.as_bytes()).await?;
    stream.write_all(&client_nonce).await?;
    stream.write_all(&tag).await?;
    stream.flush().await?;
    let server_public = read_32(&mut stream).await?;
    let server_nonce = read_32(&mut stream).await?;
    let server_tag = read_32(&mut stream).await?;
    let expected = hello_tag(
        cookie,
        b"server",
        &[
            client_public.as_bytes(),
            &client_nonce,
            &server_public,
            &server_nonce,
        ],
    )?;
    if !bool::from(server_tag.as_slice().ct_eq(&expected)) {
        return Err(DaemonError::Protocol);
    }
    let shared = client_secret.diffie_hellman(&PublicKey::from(server_public));
    let key = session_key(
        cookie,
        shared.as_bytes(),
        client_public.as_bytes(),
        &client_nonce,
        &server_public,
        &server_nonce,
    )?;
    Ok(Wire {
        stream,
        key,
        send_direction: 0,
        receive_direction: 1,
        send_sequence: 0,
        receive_sequence: 0,
    })
}

pub async fn server_handshake(mut stream: BoxedIo, cookie: &[u8]) -> Result<Wire> {
    let client_public = read_32(&mut stream).await?;
    let client_nonce = read_32(&mut stream).await?;
    let received_tag = read_32(&mut stream).await?;
    let expected = hello_tag(cookie, b"client", &[&client_public, &client_nonce])?;
    if !bool::from(received_tag.as_slice().ct_eq(&expected)) {
        return Err(DaemonError::Protocol);
    }
    let server_secret = StaticSecret::from(random_32()?);
    let server_public = PublicKey::from(&server_secret);
    let server_nonce = random_32()?;
    let server_tag = hello_tag(
        cookie,
        b"server",
        &[
            &client_public,
            &client_nonce,
            server_public.as_bytes(),
            &server_nonce,
        ],
    )?;
    stream.write_all(server_public.as_bytes()).await?;
    stream.write_all(&server_nonce).await?;
    stream.write_all(&server_tag).await?;
    stream.flush().await?;
    let shared = server_secret.diffie_hellman(&PublicKey::from(client_public));
    let key = session_key(
        cookie,
        shared.as_bytes(),
        &client_public,
        &client_nonce,
        server_public.as_bytes(),
        &server_nonce,
    )?;
    Ok(Wire {
        stream,
        key,
        send_direction: 1,
        receive_direction: 0,
        send_sequence: 0,
        receive_sequence: 0,
    })
}

fn session_key(
    cookie: &[u8],
    shared: &[u8; 32],
    client_public: &[u8; 32],
    client_nonce: &[u8; 32],
    server_public: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = b"dolmen.v1.ipc".to_vec();
    for part in [
        client_public.as_slice(),
        client_nonce,
        server_public,
        server_nonce,
    ] {
        info.extend_from_slice(part);
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(cookie), shared)
        .expand(&info, key.as_mut_slice())
        .map_err(|_| DaemonError::Protocol)?;
    Ok(key)
}

fn hello_tag(cookie: &[u8], role: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let key: &[u8; 32] = cookie.try_into().map_err(|_| DaemonError::Protocol)?;
    let mut message = b"dolmen.v1.ipc.hello".to_vec();
    message.extend_from_slice(role);
    for part in parts {
        message.extend_from_slice(part);
    }
    Ok(*blake3::keyed_hash(key, &message).as_bytes())
}

fn frame_aad(direction: u8, sequence: u64) -> Vec<u8> {
    let mut aad = b"dlmn.ipc.v1".to_vec();
    aad.push(direction);
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad
}

async fn read_32(stream: &mut BoxedIo) -> Result<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn random_32() -> Result<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn spawn_daemon() -> Result<()> {
    let executable = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(|parent| parent.join(executable_name())))
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from(executable_name()));
    let mut command = std::process::Command::new(executable);
    command
        .arg("--background")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0000_0008);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let child = command.spawn()?;
    drop(child);
    Ok(())
}

#[cfg(windows)]
fn executable_name() -> &'static str {
    "dolmend.exe"
}

#[cfg(unix)]
fn executable_name() -> &'static str {
    "dolmend"
}

use std::path::PathBuf;
