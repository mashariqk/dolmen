// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

use std::path::PathBuf;

use dolmen_daemon::*;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use tokio::sync::Mutex;

struct DesktopState {
    client: Mutex<Option<DaemonClient>>,
}

impl DesktopState {
    fn new() -> Self {
        Self {
            client: Mutex::new(None),
        }
    }
}

async fn request<R: tauri::Runtime>(
    app: &AppHandle<R>,
    request: DaemonRequest,
) -> Result<DaemonResponse, String> {
    let state = app.state::<DesktopState>();
    let mut guard = state.client.lock().await;
    if guard.is_none() {
        *guard = Some(DaemonClient::connect_autostart().await.map_err(|_| {
            "Dolmen could not start its background service. Restart the app and try again."
                .to_owned()
        })?);
    }
    let client = guard
        .as_mut()
        .ok_or_else(|| "The background service is unavailable.".to_owned())?;
    let response = match client.request(&request).await {
        Ok(response) => response,
        Err(_) => {
            *guard = None;
            return Err(
                "The background service disconnected. Your repository remains locked; try again."
                    .to_owned(),
            );
        }
    };
    if let DaemonResponse::Error { code, message } = response {
        return Err(match code {
            ErrorCode::AuthenticationFailed | ErrorCode::Locked => "Unlock failed. Check the repository and credential, then try again.".to_owned(),
            ErrorCode::HumanVerificationRequired => "Confirm your master password or registered security key before changing security settings.".to_owned(),
            ErrorCode::Integrity => "Dolmen could not verify this encrypted data. Use an immutable backup copy and run verification again.".to_owned(),
            ErrorCode::Transport => "Dolmen could not read or write the repository. Check the folder or cloud connection and try again.".to_owned(),
            ErrorCode::InvalidRequest if message == "invalid request" => "Dolmen could not complete that action with the selected path or item.".to_owned(),
            ErrorCode::Unavailable => "That feature is unavailable on this device.".to_owned(),
            _ => message,
        });
    }
    Ok(response)
}

#[tauri::command]
async fn get_status<R: tauri::Runtime>(app: AppHandle<R>) -> Result<DaemonStatus, String> {
    match request(&app, DaemonRequest::GetStatus).await? {
        DaemonResponse::Status(status) => Ok(status),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn initialize_repository<R: tauri::Runtime>(
    app: AppHandle<R>,
    repository: String,
    profile: StorageProfile,
    cipher: FrameCipher,
    password: Secret,
    cloud: Option<CloudSecret>,
) -> Result<String, String> {
    let descriptor = RepositoryDescriptor::parse(&repository, Some(profile))
        .map_err(|error| error.to_string())?;
    match request(
        &app,
        DaemonRequest::InitRepo {
            descriptor,
            profile,
            cipher,
            password,
            cloud,
            export_recovery: None,
        },
    )
    .await?
    {
        DaemonResponse::Initialized { repo_uuid, .. } => Ok(repo_uuid),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn unlock_repository<R: tauri::Runtime>(
    app: AppHandle<R>,
    repository: Option<String>,
    method: UnlockMethod,
    secret: Option<Secret>,
) -> Result<(), String> {
    let descriptor = repository
        .map(|repository| RepositoryDescriptor::parse(&repository, None))
        .transpose()
        .map_err(|error| error.to_string())?;
    request(
        &app,
        DaemonRequest::UnlockRepo {
            descriptor,
            method,
            slot_id: None,
            secret,
            cloud: None,
        },
    )
    .await?;
    Ok(())
}

#[tauri::command]
async fn lock_repository<R: tauri::Runtime>(app: AppHandle<R>, hard: bool) -> Result<(), String> {
    request(&app, DaemonRequest::LockRepo { hard }).await?;
    Ok(())
}

#[tauri::command]
async fn list_snapshots<R: tauri::Runtime>(
    app: AppHandle<R>,
) -> Result<Vec<dolmen_storage::SnapshotSummary>, String> {
    match request(&app, DaemonRequest::ListSnapshots { tag: None }).await? {
        DaemonResponse::Snapshots(snapshots) => Ok(snapshots),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn create_snapshot<R: tauri::Runtime>(
    app: AppHandle<R>,
    sources: Vec<PathBuf>,
    tags: Vec<String>,
) -> Result<dolmen_storage::SnapshotReport, String> {
    match request(
        &app,
        DaemonRequest::CreateSnapshot {
            sources,
            tags,
            excludes: Vec::new(),
        },
    )
    .await?
    {
        DaemonResponse::SnapshotCreated(report) => Ok(report),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn inspect_snapshot<R: tauri::Runtime>(
    app: AppHandle<R>,
    snapshot_id: String,
) -> Result<dolmen_storage::SnapshotEnvelope, String> {
    match request(&app, DaemonRequest::InspectSnapshot { snapshot_id }).await? {
        DaemonResponse::Snapshot(manifest) => Ok(*manifest),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn inspect_snapshot_file<R: tauri::Runtime>(
    app: AppHandle<R>,
    snapshot_id: String,
    path: String,
) -> Result<dolmen_storage::FileEnvelopeEntry, String> {
    match request(
        &app,
        DaemonRequest::InspectSnapshotFile { snapshot_id, path },
    )
    .await?
    {
        DaemonResponse::SnapshotFile(entry) => Ok(*entry),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn restore_snapshot<R: tauri::Runtime>(
    app: AppHandle<R>,
    snapshot_id: String,
    target: PathBuf,
    includes: Vec<String>,
) -> Result<u64, String> {
    match request(
        &app,
        DaemonRequest::RestoreSnapshot {
            snapshot_id,
            target,
            includes,
        },
    )
    .await?
    {
        DaemonResponse::Restored { files } => Ok(files),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn list_slots(app: AppHandle) -> Result<Vec<SlotInfo>, String> {
    match request(&app, DaemonRequest::ListSlots).await? {
        DaemonResponse::Slots(slots) => Ok(slots),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn enroll_biometric(app: AppHandle, label: String, human: HumanProof) -> Result<u8, String> {
    match request(&app, DaemonRequest::EnrollBiometricSlot { label, human }).await? {
        DaemonResponse::SlotAdded { id } => Ok(id),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn enroll_yubikey(
    app: AppHandle,
    label: String,
    require_pin: bool,
    human: HumanProof,
) -> Result<u8, String> {
    match request(
        &app,
        DaemonRequest::EnrollFido2Slot {
            label,
            require_pin,
            human,
        },
    )
    .await?
    {
        DaemonResponse::SlotAdded { id } => Ok(id),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn enroll_recovery(app: AppHandle, output: PathBuf, human: HumanProof) -> Result<u8, String> {
    match request(&app, DaemonRequest::EnrollRecoverySlot { output, human }).await? {
        DaemonResponse::SlotAdded { id } => Ok(id),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn rotate_password(
    app: AppHandle,
    slot_id: u8,
    new_password: Secret,
    advance_epoch: bool,
    human: HumanProof,
) -> Result<(), String> {
    request(
        &app,
        DaemonRequest::RotateMasterPassword {
            slot_id,
            new_password,
            advance_epoch,
            human,
        },
    )
    .await?;
    Ok(())
}

#[tauri::command]
async fn revoke_slot(app: AppHandle, slot_id: u8, human: HumanProof) -> Result<(), String> {
    request(&app, DaemonRequest::RevokeSlot { slot_id, human }).await?;
    Ok(())
}

#[tauri::command]
async fn start_stream<R: tauri::Runtime>(
    app: AppHandle<R>,
    snapshot_id: String,
    virtual_path: String,
) -> Result<StreamInfo, String> {
    match request(
        &app,
        DaemonRequest::StartMediaStream {
            snapshot_id,
            virtual_path,
            ttl_minutes: 120,
        },
    )
    .await?
    {
        DaemonResponse::Stream(stream) => Ok(stream),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn stop_stream<R: tauri::Runtime>(
    app: AppHandle<R>,
    stream_id: String,
) -> Result<(), String> {
    request(&app, DaemonRequest::StopMediaStream { stream_id }).await?;
    Ok(())
}

#[tauri::command]
async fn list_streams(app: AppHandle) -> Result<Vec<StreamInfo>, String> {
    match request(&app, DaemonRequest::ListStreams).await? {
        DaemonResponse::Streams(streams) => Ok(streams),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn list_mounts(app: AppHandle) -> Result<Vec<MountInfo>, String> {
    match request(&app, DaemonRequest::ListMounts).await? {
        DaemonResponse::Mounts(mounts) => Ok(mounts),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn mount_repository(
    app: AppHandle,
    snapshot_id: Option<String>,
    mountpoint: PathBuf,
    driver: MountDriver,
    metadata_only: bool,
) -> Result<MountInfo, String> {
    match request(
        &app,
        DaemonRequest::MountRepo {
            snapshot_id,
            mountpoint,
            driver,
            hydration: if metadata_only {
                MountHydrationMode::MetadataOnly
            } else {
                MountHydrationMode::SmartOnDemand
            },
            foreground: false,
        },
    )
    .await?
    {
        DaemonResponse::Mount(info) => Ok(info),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn unmount_repository(app: AppHandle, mountpoint: PathBuf) -> Result<(), String> {
    request(&app, DaemonRequest::UnmountRepo { mountpoint }).await?;
    Ok(())
}

#[tauri::command]
async fn set_mount_hydration(
    app: AppHandle,
    id: String,
    metadata_only: bool,
) -> Result<MountInfo, String> {
    match request(
        &app,
        DaemonRequest::SetMountHydration {
            id,
            hydration: if metadata_only {
                MountHydrationMode::MetadataOnly
            } else {
                MountHydrationMode::SmartOnDemand
            },
        },
    )
    .await?
    {
        DaemonResponse::Mount(info) => Ok(info),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn reveal_in_file_manager(path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        if path.is_empty() || path.contains('\0') {
            return Err("Choose a mounted folder first.".to_owned());
        }
        #[cfg(unix)]
        if !std::fs::metadata(&path)
            .map_err(|_| "The mounted folder is unavailable.".to_owned())?
            .is_dir()
        {
            return Err("The mount target is not a folder.".to_owned());
        }
        #[cfg(windows)]
        let mut command = std::process::Command::new("explorer");
        #[cfg(unix)]
        let mut command = default_opener()?;
        command
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        drop(
            command
                .spawn()
                .map_err(|_| "The file manager could not be opened.".to_owned())?,
        );
        Ok(())
    })
    .await
    .map_err(|_| "The file manager request closed unexpectedly.".to_owned())?
}

#[tauri::command]
async fn choose_recovery_file(app: AppHandle) -> Result<Option<Secret>, String> {
    tokio::task::spawn_blocking(move || {
        let path = app
            .dialog()
            .file()
            .set_title("Open a Dolmen recovery kit")
            .add_filter("Dolmen recovery kit", &["svg", "txt"])
            .blocking_pick_file();
        path.map(|path| {
            std::fs::read_to_string(path.to_string())
                .map(Secret::new)
                .map_err(|_| "The recovery kit could not be read.".to_owned())
        })
        .transpose()
    })
    .await
    .map_err(|_| "The recovery file dialog closed unexpectedly.".to_owned())?
}

#[tauri::command]
async fn choose_folder(app: AppHandle, title: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_title(&title)
            .blocking_pick_folder()
            .map(|path| path.to_string())
    })
    .await
    .map_err(|_| "The folder dialog closed unexpectedly.".to_owned())
}

#[tauri::command]
async fn choose_recovery_path(app: AppHandle) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || {
        let path = app
            .dialog()
            .file()
            .set_title("Save the offline Dolmen recovery kit")
            .set_file_name("Dolmen Recovery.svg")
            .add_filter("SVG image", &["svg"])
            .blocking_save_file();
        path.map(|path| {
            let mut path = PathBuf::from(path.to_string());
            if path.extension().is_none() {
                path.set_extension("svg");
            }
            path.to_string_lossy().into_owned()
        })
    })
    .await
    .map_err(|_| "The save dialog closed unexpectedly.".to_owned())
}

#[tauri::command]
async fn get_home_directory() -> Result<String, String> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|path| path.to_string_lossy().into_owned())
        .ok_or_else(|| "Home directory unavailable.".to_owned())
}

#[tauri::command]
async fn open_media(url: String) -> Result<(), String> {
    if !url.starts_with("http://127.0.0.1:") {
        return Err("The media address is not local to this device.".to_owned());
    }
    let mut command = default_opener()?;
    command
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    drop(command.spawn().map_err(|_| {
        "No media player could be opened. Install VLC, IINA, or mpv and try again.".to_owned()
    })?);
    Ok(())
}

#[cfg(target_os = "macos")]
fn default_opener() -> Result<std::process::Command, String> {
    Ok(std::process::Command::new("open"))
}

#[cfg(target_os = "windows")]
fn default_opener() -> Result<std::process::Command, String> {
    let mut command = std::process::Command::new("rundll32");
    command.arg("url.dll,FileProtocolHandler");
    Ok(command)
}

#[cfg(target_os = "linux")]
fn default_opener() -> Result<std::process::Command, String> {
    Ok(std::process::Command::new("xdg-open"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(DesktopState::new())
        .invoke_handler(tauri::generate_handler![
            get_status,
            initialize_repository,
            unlock_repository,
            lock_repository,
            list_snapshots,
            create_snapshot,
            inspect_snapshot,
            inspect_snapshot_file,
            restore_snapshot,
            list_slots,
            enroll_biometric,
            enroll_yubikey,
            enroll_recovery,
            rotate_password,
            revoke_slot,
            start_stream,
            stop_stream,
            list_streams,
            list_mounts,
            mount_repository,
            unmount_repository,
            set_mount_hydration,
            reveal_in_file_manager,
            choose_recovery_file,
            choose_folder,
            choose_recovery_path,
            get_home_directory,
            open_media,
        ])
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("Dolmen desktop stopped: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    type TestResult = Result<(), Box<dyn Error>>;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Result<Self, Box<dyn Error>> {
            let unique = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let path = std::env::temp_dir().join(format!("dm-d-{unique:x}"));
            std::fs::create_dir(&path)?;
            Ok(Self(path))
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn read_media_range(url: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let address = url
            .strip_prefix("http://127.0.0.1:")
            .ok_or("stream URL is not loopback")?;
        let (port, target) = address.split_once('/').ok_or("stream path is missing")?;
        let mut connection =
            tokio::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>()?)).await?;
        connection
            .write_all(
                format!(
                    "GET /{target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut response = Vec::new();
        connection.read_to_end(&mut response).await?;
        Ok(response)
    }

    #[tokio::test]
    async fn snapshot_commands_work_over_the_desktop_ipc_connection() -> TestResult {
        let temporary = TestDir::new()?;
        let runtime = temporary.0.join("runtime");
        std::fs::create_dir(&runtime)?;
        #[cfg(unix)]
        let endpoint = runtime.join("d.sock").to_string_lossy().into_owned();
        #[cfg(windows)]
        let endpoint = format!(r"\\.\pipe\dolmen-desktop-test-{}", std::process::id());
        let paths = RuntimePaths {
            endpoint,
            cookie: runtime.join("ipc.cookie"),
            directory: runtime,
        };
        let daemon = Daemon::with_providers(
            Arc::new(MemoryFido2::new([10_u8; 32])),
            Arc::new(MemoryDevice::new()),
        )
        .await?;
        let server = tokio::spawn(serve_at(daemon.clone(), paths.clone()));
        let mut client = None;
        for _ in 0..20 {
            if let Ok(connected) = DaemonClient::connect_to(&paths).await {
                client = Some(connected);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let client = match client {
            Some(client) => client,
            None => DaemonClient::connect_to(&paths).await?,
        };
        let app = tauri::test::mock_app();
        assert!(app.manage(DesktopState {
            client: Mutex::new(Some(client)),
        }));
        let repository = temporary
            .0
            .join("repository")
            .to_string_lossy()
            .into_owned();
        let repo_uuid = initialize_repository(
            app.handle().clone(),
            repository.clone(),
            StorageProfile::SyncFolder,
            FrameCipher::Aes256Gcm,
            Secret::new("desktop test password".to_owned()),
            None,
        )
        .await?;
        assert!(!repo_uuid.is_empty());
        lock_repository(app.handle().clone(), true).await?;
        unlock_repository(
            app.handle().clone(),
            Some(repository),
            UnlockMethod::Password,
            Some(Secret::new("desktop test password".to_owned())),
        )
        .await?;
        assert!(get_status(app.handle().clone()).await?.unlocked);

        let source = temporary.0.join("source");
        std::fs::create_dir(&source)?;
        std::fs::write(source.join("note.txt"), b"restored contents")?;
        std::fs::write(source.join("movie.mp4"), b"video payload")?;
        let report = create_snapshot(
            app.handle().clone(),
            vec![source],
            vec!["desktop test".to_owned()],
        )
        .await?;
        assert_eq!(report.summary.file_count, 2);
        let status = get_status(app.handle().clone()).await?;
        assert!(status.unlocked);
        let snapshots = list_snapshots(app.handle().clone()).await?;
        assert_eq!(snapshots.len(), 1);
        let manifest = inspect_snapshot(app.handle().clone(), report.summary.id.clone()).await?;
        assert_eq!(manifest.id_hex(), report.summary.id);
        assert!(
            manifest
                .entries
                .iter()
                .any(|file| file.path == "source/note.txt")
        );

        let entry = inspect_snapshot_file(
            app.handle().clone(),
            manifest.id_hex(),
            "source/note.txt".to_owned(),
        )
        .await?;
        assert_eq!(entry.path, "source/note.txt");
        assert_eq!(entry.size, 17);
        assert_eq!(entry.mime_type, "text/plain");

        let restored = restore_snapshot(
            app.handle().clone(),
            report.summary.id,
            temporary.0.join("restored"),
            Vec::new(),
        )
        .await?;
        assert_eq!(restored, 2);
        assert_eq!(
            std::fs::read(temporary.0.join("restored/source/note.txt"))?,
            b"restored contents"
        );
        assert_eq!(
            std::fs::read(temporary.0.join("restored/source/movie.mp4"))?,
            b"video payload"
        );

        let stream = start_stream(
            app.handle().clone(),
            manifest.id_hex(),
            "source/movie.mp4".to_owned(),
        )
        .await?;
        let response = read_media_range(&stream.url).await?;
        assert!(response.starts_with(b"HTTP/1.1 206"));
        assert!(response.ends_with(b"video"));
        stop_stream(app.handle().clone(), stream.id).await?;
        let revoked = read_media_range(&stream.url).await?;
        assert!(revoked.starts_with(b"HTTP/1.1 403"));

        lock_repository(app.handle().clone(), true).await?;
        assert!(!get_status(app.handle().clone()).await?.unlocked);
        request(app.handle(), DaemonRequest::Shutdown).await?;
        server.await??;
        Ok(())
    }
}
