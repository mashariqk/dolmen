// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use dolmen_auth::{AuthError, DeviceProvider, Fido2Enrollment, Fido2Provider};
use dolmen_crypto::{Header, KdfCosts, NewSlot, RecoveryKit, SlotInput};
use dolmen_daemon::{
    Daemon, DaemonClient, DaemonRequest, DaemonResponse, ErrorCode, FrameCipher, HumanProof,
    MemoryDevice, MemoryFido2, RuntimePaths, Secret, StorageProfile, UnlockMethod, UnlockOrigin,
    serve_at,
};
use dolmen_storage::Repository;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn Error>>;

const FAST: KdfCosts = KdfCosts {
    m_cost: 1024,
    t_cost: 1,
    p_cost: 1,
};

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

struct SequenceFido2;

impl Fido2Provider for SequenceFido2 {
    fn enroll(&self, _label: &str, _require_pin: bool) -> Result<Fido2Enrollment, AuthError> {
        Err(AuthError::ProviderUnavailable)
    }

    fn unlock(
        &self,
        credential_id: &[u8],
        _salt: &[u8; 32],
        _require_pin: bool,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        if credential_id == b"bad" {
            Err(AuthError::AuthenticationFailed)
        } else {
            Ok(Zeroizing::new(vec![7_u8; 32]))
        }
    }
}

#[tokio::test]
async fn soft_resume_requires_a_verified_enrolled_device() -> TestResult {
    let temporary = TestDir::new()?;
    let daemon = Daemon::with_providers(
        Arc::new(MemoryFido2::new([3_u8; 32])),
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
    daemon
        .process(DaemonRequest::LockRepo { hard: false })
        .await?;
    assert!(
        daemon
            .process(DaemonRequest::UnlockRepo {
                descriptor: None,
                method: UnlockMethod::Auto,
                slot_id: None,
                secret: None,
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
            secret: Some(password("password")),
            cloud: None,
        })
        .await?;
    daemon
        .process(DaemonRequest::EnrollBiometricSlot {
            label: "Test device".to_owned(),
            human: proof(1, "password"),
        })
        .await?;
    daemon
        .process(DaemonRequest::LockRepo { hard: false })
        .await?;
    daemon
        .process(DaemonRequest::UnlockRepo {
            descriptor: None,
            method: UnlockMethod::Auto,
            slot_id: None,
            secret: None,
            cloud: None,
        })
        .await?;
    let DaemonResponse::Status(status) = daemon.process(DaemonRequest::GetStatus).await? else {
        return Err("status response".into());
    };
    assert_eq!(status.origin, Some(UnlockOrigin::DeviceBiometricUnlock));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_responds_while_snapshot_work_is_running() -> TestResult {
    let temporary = TestDir::new()?;
    let daemon = Daemon::with_providers(
        Arc::new(MemoryFido2::new([6_u8; 32])),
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
    let source = temporary.0.join("source");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("large.bin"), vec![42_u8; 4 * 1024 * 1024])?;
    let worker = tokio::spawn({
        let daemon = daemon.clone();
        async move {
            daemon
                .process(DaemonRequest::CreateSnapshot {
                    sources: vec![source],
                    tags: Vec::new(),
                    excludes: Vec::new(),
                })
                .await
        }
    });
    tokio::task::yield_now().await;
    let status = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        daemon.process(DaemonRequest::GetStatus),
    )
    .await??;
    assert!(matches!(status, DaemonResponse::Status(_)));
    let created = worker.await??;
    assert!(matches!(created, DaemonResponse::SnapshotCreated(_)));
    Ok(())
}

#[tokio::test]
async fn unlock_tries_every_matching_hardware_biometric_and_recovery_slot() -> TestResult {
    let temporary = TestDir::new()?;
    let repo_path = temporary.0.join("repo");
    let descriptor = descriptor(&repo_path)?;
    let repository = Repository::create(descriptor.clone(), None)?;
    repository.initialize_layout().await?;
    let mut unlocked = Header::initialize(FrameCipher::Aes256Gcm, b"password", "Primary", FAST)?;
    for credential_id in [b"bad".as_slice(), b"good".as_slice()] {
        unlocked.add_slot(NewSlot {
            label: "Security key",
            costs: FAST,
            input: SlotInput::Fido2 {
                secret: &[7_u8; 32],
                credential_id,
                rp_id: "dolmen.local",
                require_pin: false,
            },
        })?;
    }
    let wrong_recovery = RecoveryKit::from_key([1_u8; 16], &[1_u8; 32])?;
    let recovery = RecoveryKit::from_key([2_u8; 16], &[2_u8; 32])?;
    unlocked.add_slot(NewSlot {
        label: "Wrong recovery",
        costs: FAST,
        input: SlotInput::Recovery(wrong_recovery.recovery_key().as_slice()),
    })?;
    unlocked.add_slot(NewSlot {
        label: "Correct recovery",
        costs: FAST,
        input: SlotInput::Recovery(recovery.recovery_key().as_slice()),
    })?;
    unlocked.add_slot(NewSlot {
        label: "Other device",
        costs: FAST,
        input: SlotInput::Device(&[4_u8; 32]),
    })?;
    let biometric_id = unlocked.add_slot(NewSlot {
        label: "This device",
        costs: FAST,
        input: SlotInput::Device(&[5_u8; 32]),
    })?;
    repository.write_header(&unlocked.header.encode()?).await?;
    let device = Arc::new(MemoryDevice::new());
    device.seal(&unlocked.header.repo_uuid, biometric_id, &[5_u8; 32])?;
    let daemon = Daemon::with_providers(Arc::new(SequenceFido2), device).await?;
    for (method, secret) in [
        (UnlockMethod::Yubikey, None),
        (UnlockMethod::Biometric, None),
        (UnlockMethod::Recovery, Some(Secret::new(recovery.svg()?))),
    ] {
        let response = daemon
            .process(DaemonRequest::UnlockRepo {
                descriptor: Some(descriptor.clone()),
                method,
                slot_id: None,
                secret,
                cloud: None,
            })
            .await?;
        assert!(matches!(response, DaemonResponse::Ok));
        daemon
            .process(DaemonRequest::LockRepo { hard: true })
            .await?;
    }
    Ok(())
}
