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

async fn request(app: &AppHandle, request: DaemonRequest) -> Result<DaemonResponse, String> {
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
            _ => message,
        });
    }
    Ok(response)
}

#[tauri::command]
async fn get_status(app: AppHandle) -> Result<DaemonStatus, String> {
    match request(&app, DaemonRequest::GetStatus).await? {
        DaemonResponse::Status(status) => Ok(status),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn initialize_repository(
    app: AppHandle,
    repository: String,
    profile: StorageProfile,
    cipher: FrameCipher,
    password: Secret,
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
            cloud: None,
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
async fn unlock_repository(
    app: AppHandle,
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
async fn lock_repository(app: AppHandle, hard: bool) -> Result<(), String> {
    request(&app, DaemonRequest::LockRepo { hard }).await?;
    Ok(())
}

#[tauri::command]
async fn list_snapshots(app: AppHandle) -> Result<Vec<dolmen_storage::SnapshotSummary>, String> {
    match request(&app, DaemonRequest::ListSnapshots { tag: None }).await? {
        DaemonResponse::Snapshots(snapshots) => Ok(snapshots),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn create_snapshot(
    app: AppHandle,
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
async fn inspect_snapshot(
    app: AppHandle,
    snapshot_id: String,
) -> Result<dolmen_storage::SnapshotManifest, String> {
    match request(&app, DaemonRequest::InspectSnapshot { snapshot_id }).await? {
        DaemonResponse::Snapshot(manifest) => Ok(*manifest),
        _ => Err("Unexpected service response.".to_owned()),
    }
}

#[tauri::command]
async fn restore_snapshot(
    app: AppHandle,
    snapshot_id: String,
    target: PathBuf,
) -> Result<u64, String> {
    match request(
        &app,
        DaemonRequest::RestoreSnapshot {
            snapshot_id,
            target,
            includes: Vec::new(),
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
async fn start_stream(
    app: AppHandle,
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
async fn stop_stream(app: AppHandle, stream_id: String) -> Result<(), String> {
    request(&app, DaemonRequest::StopMediaStream { stream_id }).await?;
    Ok(())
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
            restore_snapshot,
            list_slots,
            enroll_biometric,
            enroll_yubikey,
            enroll_recovery,
            rotate_password,
            revoke_slot,
            start_stream,
            stop_stream,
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
