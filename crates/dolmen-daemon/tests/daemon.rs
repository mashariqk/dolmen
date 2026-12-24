// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use dolmen_daemon::{
    Daemon, DaemonClient, DaemonRequest, DaemonResponse, ErrorCode, FrameCipher, HumanProof,
    MemoryDevice, MemoryFido2, RuntimePaths, Secret, StorageProfile, UnlockMethod, UnlockOrigin,
    serve_at,
};

type TestResult = Result<(), Box<dyn Error>>;

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Result<Self, Box<dyn Error>> {
        let unique = blake3::hash(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
                .to_le_bytes()
                .as_slice(),
        )
        .to_hex();
        let unique: String = unique.chars().take(8).collect();
        let path = std::env::temp_dir().join(format!("dm-{}-{unique}", std::process::id()));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn connect_with_retry(paths: &RuntimePaths) -> Result<DaemonClient, Box<dyn Error>> {
    for _ in 0..20 {
        if let Ok(client) = DaemonClient::connect_to(paths).await {
            return Ok(client);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    Ok(DaemonClient::connect_to(paths).await?)
}

fn descriptor(
    path: &std::path::Path,
) -> Result<dolmen_storage::RepositoryDescriptor, Box<dyn Error>> {
    Ok(dolmen_storage::RepositoryDescriptor::parse(
        &path.to_string_lossy(),
        Some(StorageProfile::SyncFolder),
    )?)
}

fn password(value: &str) -> Secret {
    Secret::new(value.to_owned())
}

fn proof(id: u8, value: &str) -> HumanProof {
    HumanProof {
        slot_id: id,
        secret: Some(password(value)),
    }
}

#[tokio::test]
async fn biometric_unlock_does_not_authorize_human_mutations() -> TestResult {
    let temporary = TestDir::new()?;
    let daemon = Daemon::with_providers(
        Arc::new(MemoryFido2::new([7_u8; 32])),
        Arc::new(MemoryDevice::new()),
    )
    .await?;
    let initialized = daemon
        .process(DaemonRequest::InitRepo {
            descriptor: descriptor(&temporary.0.join("repo"))?,
            profile: StorageProfile::SyncFolder,
            cipher: FrameCipher::Aes256Gcm,
            password: password("old password"),
            cloud: None,
            export_recovery: None,
        })
        .await?;
    assert!(matches!(initialized, DaemonResponse::Initialized { .. }));
    let biometric = daemon
        .process(DaemonRequest::EnrollBiometricSlot {
            label: "Test biometrics".to_owned(),
            human: proof(1, "old password"),
        })
        .await?;
    let DaemonResponse::SlotAdded { id: biometric_id } = biometric else {
        return Err("biometric slot response".into());
    };
    daemon
        .process(DaemonRequest::LockRepo { hard: true })
        .await?;
    daemon
        .process(DaemonRequest::UnlockRepo {
            descriptor: None,
            method: UnlockMethod::Biometric,
            slot_id: Some(biometric_id),
            secret: None,
            cloud: None,
        })
        .await?;
    let DaemonResponse::Status(status) = daemon.process(DaemonRequest::GetStatus).await? else {
        return Err("status response".into());
    };
    assert_eq!(status.origin, Some(UnlockOrigin::DeviceBiometricUnlock));
    assert!(status.biometric_enrolled);
    let rejected = daemon
        .process(DaemonRequest::RotateMasterPassword {
            slot_id: 1,
            new_password: password("new password"),
            advance_epoch: false,
            human: HumanProof {
                slot_id: biometric_id,
                secret: None,
            },
        })
        .await;
    assert!(matches!(
        rejected,
        Err(dolmen_daemon::DaemonError::HumanVerificationRequired)
    ));
    daemon
        .process(DaemonRequest::RotateMasterPassword {
            slot_id: 1,
            new_password: password("new password"),
            advance_epoch: false,
            human: proof(1, "old password"),
        })
        .await?;
    daemon
        .process(DaemonRequest::LockRepo { hard: true })
        .await?;
    assert!(
        daemon
            .process(DaemonRequest::UnlockRepo {
                descriptor: None,
                method: UnlockMethod::Password,
                slot_id: None,
                secret: Some(password("old password")),
                cloud: None,
            })
            .await
            .is_err()
    );
    daemon
        .process(DaemonRequest::UnlockRepo {
            descriptor: None,
            method: UnlockMethod::Password,
            slot_id: None,
            secret: Some(password("new password")),
            cloud: None,
        })
        .await?;
    let fido = daemon
        .process(DaemonRequest::EnrollFido2Slot {
            label: "Memory CTAP2 provider".to_owned(),
            require_pin: true,
            human: proof(1, "new password"),
        })
        .await?;
    let DaemonResponse::SlotAdded { id: fido_id } = fido else {
        return Err("FIDO slot response".into());
    };
    daemon
        .process(DaemonRequest::LockRepo { hard: true })
        .await?;
    daemon
        .process(DaemonRequest::UnlockRepo {
            descriptor: None,
            method: UnlockMethod::Yubikey,
            slot_id: Some(fido_id),
            secret: None,
            cloud: None,
        })
        .await?;
    Ok(())
}

#[tokio::test]
async fn encrypted_ipc_rejects_wrong_cookie_and_closes_during_shutdown() -> TestResult {
    let temporary = TestDir::new()?;
    let runtime = temporary.0.join("r");
    std::fs::create_dir(&runtime)?;
    #[cfg(unix)]
    let endpoint = runtime.join("d.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\dolmen-test-{}", std::process::id());
    let paths = RuntimePaths {
        endpoint,
        cookie: runtime.join("ipc.cookie"),
        directory: runtime,
    };
    let daemon = Daemon::with_providers(
        Arc::new(MemoryFido2::new([8_u8; 32])),
        Arc::new(MemoryDevice::new()),
    )
    .await?;
    let server = tokio::spawn(serve_at(daemon.clone(), paths.clone()));
    let mut client = connect_with_retry(&paths).await?;
    client
        .request(&DaemonRequest::InitRepo {
            descriptor: descriptor(&temporary.0.join("repo"))?,
            profile: StorageProfile::SyncFolder,
            cipher: FrameCipher::Aes256Gcm,
            password: password("password"),
            cloud: None,
            export_recovery: None,
        })
        .await?;

    let bad_directory = temporary.0.join("bad-runtime");
    std::fs::create_dir(&bad_directory)?;
    let bad_paths = RuntimePaths {
        endpoint: paths.endpoint.clone(),
        cookie: bad_directory.join("ipc.cookie"),
        directory: bad_directory,
    };
    std::fs::write(&bad_paths.cookie, [0x5a_u8; 32])?;
    assert!(DaemonClient::connect_to(&bad_paths).await.is_err());

    let shutdown_daemon = daemon.clone();
    let shutdown =
        tokio::spawn(async move { shutdown_daemon.process(DaemonRequest::Shutdown).await });
    let racing = tokio::spawn(async move { daemon.process(DaemonRequest::GetStatus).await });
    let _ = tokio::join!(shutdown, racing);
    let response = client.request(&DaemonRequest::GetStatus).await;
    assert!(
        response.is_err()
            || matches!(
                response,
                Ok(DaemonResponse::Error {
                    code: ErrorCode::Shutdown,
                    ..
                })
            )
    );
    server.await??;
    assert!(DaemonClient::connect_to(&paths).await.is_err());
    Ok(())
}

#[tokio::test]
async fn snapshot_progress_does_not_desynchronize_client_requests() -> TestResult {
    let temporary = TestDir::new()?;
    let runtime = temporary.0.join("runtime");
    std::fs::create_dir(&runtime)?;
    #[cfg(unix)]
    let endpoint = runtime.join("d.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\dolmen-snapshot-test-{}", std::process::id());
    let paths = RuntimePaths {
        endpoint,
        cookie: runtime.join("ipc.cookie"),
        directory: runtime,
    };
    let daemon = Daemon::with_providers(
        Arc::new(MemoryFido2::new([9_u8; 32])),
        Arc::new(MemoryDevice::new()),
    )
    .await?;
    daemon
        .process(DaemonRequest::InitRepo {
            descriptor: descriptor(&temporary.0.join("repo"))?,
            profile: StorageProfile::SyncFolder,
            cipher: FrameCipher::Aes256Gcm,
            password: password("password"),
            cloud: None,
            export_recovery: None,
        })
        .await?;
    let server = tokio::spawn(serve_at(daemon, paths.clone()));
    let mut client = connect_with_retry(&paths).await?;
    let rejected = client
        .request(&DaemonRequest::CreateSnapshot {
            sources: vec![temporary.0.join("repo")],
            tags: Vec::new(),
            excludes: Vec::new(),
        })
        .await?;
    assert!(matches!(
        rejected,
        DaemonResponse::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    let source = temporary.0.join("source");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("document.txt"), b"snapshot contents")?;

    let created = client
        .request(&DaemonRequest::CreateSnapshot {
            sources: vec![source],
            tags: vec!["desktop".to_owned()],
            excludes: Vec::new(),
        })
        .await?;
    assert!(
        matches!(created, DaemonResponse::SnapshotCreated(_)),
        "snapshot response was {created:?}"
    );
    let status = client.request(&DaemonRequest::GetStatus).await?;
    assert!(matches!(
        status,
        DaemonResponse::Status(ref status) if status.unlocked
    ));
    client.request(&DaemonRequest::Shutdown).await?;
    server.await??;
    Ok(())
}
