// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dolmen_auth::{AuthError, DeviceProvider, Fido2Provider, UnlockOrigin, verify_human};
use dolmen_crypto::{
    FrameCipher, Header, KdfCosts, NewSlot, RecoveryKit, SlotInput, SlotKind, UnlockedHeader,
};
use dolmen_format::{StorageProfile, encode_hex};
use dolmen_memlock::LockedKeyPage;
use dolmen_storage::{
    CloudCredentials, CompactOptions, EncryptedIndex, Repository, RepositoryDescriptor,
    RepositoryLocation, RepositoryReader, SnapshotRequest, atomic_secret_write, canonical_source,
    compact_packs, create_snapshot, restore_snapshot,
};
use dolmen_stream::{MediaServer, MountDriver, NfsExport, StreamRegistry, mount_nfs3};
use tokio::sync::{Mutex, mpsc, watch};
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};
use crate::protocol::*;
use crate::providers::{UnavailableDevice, UnavailableFido2};
use crate::runtime::RuntimePaths;

const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

struct SelectedRepository {
    descriptor: RepositoryDescriptor,
    cloud: Option<CloudCredentials>,
}

struct ActiveSession {
    repository: Arc<Repository>,
    reader: RepositoryReader,
    header: Header,
    key_page: LockedKeyPage,
    origin: UnlockOrigin,
    last_activity: Instant,
}

impl ActiveSession {
    fn new(
        repository: Arc<Repository>,
        unlocked: &UnlockedHeader,
        origin: UnlockOrigin,
    ) -> Result<Self> {
        let bytes = unlocked.to_locked_bytes()?;
        let key_page = LockedKeyPage::new(&bytes)?;
        let reader = RepositoryReader::new(
            repository.clone(),
            unlocked.keyring().clone(),
            unlocked.header.cipher,
        );
        Ok(Self {
            repository,
            reader,
            header: unlocked.header.clone(),
            key_page,
            origin,
            last_activity: Instant::now(),
        })
    }

    fn unlocked(&self) -> Result<UnlockedHeader> {
        Ok(UnlockedHeader::from_locked_bytes(
            self.header.clone(),
            self.key_page.as_slice(),
        )?)
    }

    fn replace(&mut self, unlocked: &UnlockedHeader) -> Result<()> {
        let replacement = Self::new(self.repository.clone(), unlocked, self.origin)?;
        let old_reader = self.reader.clone();
        *self = replacement;
        drop(old_reader);
        Ok(())
    }
}

struct SoftSession {
    header: Header,
    key_page: LockedKeyPage,
}

struct InitRepoParams {
    descriptor: RepositoryDescriptor,
    profile: StorageProfile,
    cipher: FrameCipher,
    password: Secret,
    cloud: Option<CloudSecret>,
    export_recovery: Option<PathBuf>,
}

struct Session {
    selected: Option<SelectedRepository>,
    active: Option<ActiveSession>,
    soft: Option<SoftSession>,
    mounts: HashMap<PathBuf, NfsExport>,
    shutdown: bool,
}

impl Session {
    fn current_header(&self) -> Option<&Header> {
        self.active
            .as_ref()
            .map(|active| &active.header)
            .or_else(|| self.soft.as_ref().map(|soft| &soft.header))
    }

    async fn lock(&mut self, hard: bool, streams: &StreamRegistry) {
        streams.revoke_all().await;
        if let Some(active) = self.active.take() {
            active.reader.invalidate().await;
            if !hard {
                self.soft = Some(SoftSession {
                    header: active.header.clone(),
                    key_page: active.key_page,
                });
            }
        }
        if hard {
            self.soft = None;
        }
        self.mounts.clear();
    }
}

struct Inner {
    session: Mutex<Session>,
    streams: StreamRegistry,
    fido2: Arc<dyn Fido2Provider>,
    device: Arc<dyn DeviceProvider>,
    shutdown: watch::Sender<bool>,
}

#[derive(Clone)]
pub struct Daemon {
    inner: Arc<Inner>,
}

impl Daemon {
    pub async fn new() -> Result<Self> {
        Self::with_providers(Arc::new(UnavailableFido2), Arc::new(UnavailableDevice)).await
    }

    pub async fn with_providers(
        fido2: Arc<dyn Fido2Provider>,
        device: Arc<dyn DeviceProvider>,
    ) -> Result<Self> {
        let media = MediaServer::start().await?;
        let (shutdown, _) = watch::channel(false);
        Ok(Self {
            inner: Arc::new(Inner {
                session: Mutex::new(Session {
                    selected: None,
                    active: None,
                    soft: None,
                    mounts: HashMap::new(),
                    shutdown: false,
                }),
                streams: media.registry(),
                fido2,
                device,
                shutdown,
            }),
        })
    }

    pub fn streams(&self) -> StreamRegistry {
        self.inner.streams.clone()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.inner.shutdown.subscribe()
    }

    pub async fn process(&self, request: DaemonRequest) -> Result<DaemonResponse> {
        let (progress, _) = mpsc::unbounded_channel();
        self.handle(request, progress).await
    }

    pub async fn handle(
        &self,
        request: DaemonRequest,
        progress: mpsc::UnboundedSender<ProgressEvent>,
    ) -> Result<DaemonResponse> {
        let mut session = self.inner.session.lock().await;
        if session.shutdown {
            return Err(DaemonError::Shutdown);
        }
        if matches!(request, DaemonRequest::Shutdown) {
            session.shutdown = true;
            session.lock(true, &self.inner.streams).await;
            let _ = self.inner.shutdown.send(true);
            return Ok(DaemonResponse::Ok);
        }
        self.maybe_auto_lock(&mut session).await;
        let is_status = matches!(request, DaemonRequest::GetStatus);
        let result = self.dispatch(&mut session, request, progress).await;
        if result.is_ok()
            && !is_status
            && let Some(active) = &mut session.active
        {
            active.last_activity = Instant::now();
        }
        result
    }

    async fn dispatch(
        &self,
        session: &mut Session,
        request: DaemonRequest,
        progress: mpsc::UnboundedSender<ProgressEvent>,
    ) -> Result<DaemonResponse> {
        match request {
            DaemonRequest::InitRepo {
                descriptor,
                profile,
                cipher,
                password,
                cloud,
                export_recovery,
            } => {
                self.init_repo(
                    session,
                    InitRepoParams {
                        descriptor,
                        profile,
                        cipher,
                        password,
                        cloud,
                        export_recovery,
                    },
                )
                .await
            }
            DaemonRequest::UnlockRepo {
                descriptor,
                method,
                slot_id,
                secret,
                cloud,
            } => {
                self.unlock_repo(session, descriptor, method, slot_id, secret, cloud)
                    .await
            }
            DaemonRequest::LockRepo { hard } => {
                session.lock(hard, &self.inner.streams).await;
                Ok(DaemonResponse::Ok)
            }
            DaemonRequest::GetStatus => self.status(session).await,
            DaemonRequest::ListSlots => {
                let header = session.current_header().ok_or(DaemonError::Locked)?;
                let slots = header
                    .slots
                    .iter()
                    .map(|slot| SlotInfo {
                        id: slot.id,
                        kind: slot.kind,
                        label: slot.label.clone(),
                        created_unix: slot.created_unix,
                        require_pin: slot.require_pin,
                    })
                    .collect();
                Ok(DaemonResponse::Slots(slots))
            }
            DaemonRequest::EnrollFido2Slot {
                label,
                require_pin,
                human,
            } => {
                self.reverify(session, &human)?;
                let enrollment = self
                    .inner
                    .fido2
                    .enroll(&label, require_pin)
                    .map_err(map_auth)?;
                if !enrollment.user_verified && require_pin || enrollment.hmac_secret.len() != 32 {
                    return Err(DaemonError::AuthenticationFailed);
                }
                self.mutate_header(session, move |unlocked| {
                    unlocked
                        .add_slot(NewSlot {
                            label: &label,
                            costs: KdfCosts::DEFAULT,
                            input: SlotInput::Fido2 {
                                secret: &enrollment.hmac_secret,
                                credential_id: &enrollment.credential_id,
                                rp_id: &enrollment.rp_id,
                                require_pin,
                            },
                        })
                        .map_err(Into::into)
                })
                .await
                .map(|id| DaemonResponse::SlotAdded { id })
            }
            DaemonRequest::EnrollBiometricSlot { label, human } => {
                self.reverify(session, &human)?;
                let header = session.current_header().ok_or(DaemonError::Locked)?;
                let repository = header.repo_uuid;
                let slot_id = next_slot_id(header)?;
                let secret = Zeroizing::new(random_id_32()?);
                self.inner
                    .device
                    .seal(&repository, slot_id, &secret)
                    .map_err(map_auth)?;
                self.mutate_header(session, move |unlocked| {
                    unlocked
                        .add_slot(NewSlot {
                            label: &label,
                            costs: KdfCosts::DEFAULT,
                            input: SlotInput::Device(secret.as_slice()),
                        })
                        .map_err(Into::into)
                })
                .await
                .map(|id| DaemonResponse::SlotAdded { id })
            }
            DaemonRequest::EnrollRecoverySlot { output, human } => {
                self.reverify(session, &human)?;
                let (kit, key) = RecoveryKit::generate()?;
                let id = self
                    .mutate_header(session, move |unlocked| {
                        unlocked
                            .add_slot(NewSlot {
                                label: "Offline recovery kit",
                                costs: KdfCosts::DEFAULT,
                                input: SlotInput::Recovery(key.as_slice()),
                            })
                            .map_err(Into::into)
                    })
                    .await?;
                write_recovery(&output, &kit)?;
                Ok(DaemonResponse::SlotAdded { id })
            }
            DaemonRequest::RotateMasterPassword {
                slot_id,
                new_password,
                advance_epoch,
                human,
            } => {
                self.reverify(session, &human)?;
                self.mutate_header(session, move |unlocked| {
                    unlocked.rotate_password(
                        slot_id,
                        new_password.as_bytes(),
                        KdfCosts::DEFAULT,
                    )?;
                    if advance_epoch {
                        unlocked.advance_epoch()?;
                    }
                    Ok(())
                })
                .await?;
                Ok(DaemonResponse::Ok)
            }
            DaemonRequest::RevokeSlot { slot_id, human } => {
                self.reverify(session, &human)?;
                self.mutate_header(session, move |unlocked| {
                    unlocked.revoke_slot(slot_id).map_err(Into::into)
                })
                .await?;
                Ok(DaemonResponse::Ok)
            }
            DaemonRequest::CreateSnapshot {
                sources,
                tags,
                excludes,
            } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                validate_snapshot_sources(&active.repository, &sources)?;
                let total = u64::try_from(sources.len()).unwrap_or(u64::MAX);
                let _ = progress.send(ProgressEvent {
                    phase: "scan".to_owned(),
                    completed: 0,
                    total: Some(total),
                });
                let unlocked = active.unlocked()?;
                let repository = active.repository.clone();
                let index = open_index(&unlocked)?;
                let report = create_snapshot(
                    repository,
                    &unlocked,
                    SnapshotRequest {
                        sources,
                        tags,
                        excludes,
                    },
                    Some(Arc::new(index)),
                )
                .await?;
                let _ = progress.send(ProgressEvent {
                    phase: "sealed".to_owned(),
                    completed: report.sealed_packs,
                    total: Some(report.sealed_packs),
                });
                Ok(DaemonResponse::SnapshotCreated(report))
            }
            DaemonRequest::ListSnapshots { tag } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                Ok(DaemonResponse::Snapshots(
                    active.reader.list_snapshots(tag.as_deref()).await?,
                ))
            }
            DaemonRequest::InspectSnapshot { snapshot_id } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let manifest = active.reader.find_snapshot(&snapshot_id).await?.0;
                Ok(DaemonResponse::Snapshot(Box::new(manifest)))
            }
            DaemonRequest::RestoreSnapshot {
                snapshot_id,
                target,
                includes,
            } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let manifest = active.reader.find_snapshot(&snapshot_id).await?.0;
                let files = restore_snapshot(&active.reader, &manifest, &target, &includes).await?;
                Ok(DaemonResponse::Restored { files })
            }
            DaemonRequest::StartMediaStream {
                snapshot_id,
                virtual_path,
                ttl_minutes,
            } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let manifest = active.reader.find_snapshot(&snapshot_id).await?.0;
                let ticket = self
                    .inner
                    .streams
                    .register(active.reader.fork(), manifest, &virtual_path, ttl_minutes)
                    .await?;
                Ok(DaemonResponse::Stream(StreamInfo {
                    id: ticket.id,
                    url: ticket.url,
                    expires_unix: ticket.expires_unix,
                }))
            }
            DaemonRequest::StopMediaStream { stream_id } => {
                if self.inner.streams.revoke(&stream_id).await {
                    Ok(DaemonResponse::Stopped)
                } else {
                    Err(DaemonError::InvalidRequest)
                }
            }
            DaemonRequest::MountRepo {
                snapshot_id,
                mountpoint,
                driver,
                ..
            } => {
                if driver != MountDriver::Nfs3 {
                    dolmen_stream::mount_read_only(driver, &mountpoint)?;
                    return Ok(DaemonResponse::Ok);
                }
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let manifest = if let Some(snapshot_id) = snapshot_id {
                    active.reader.find_snapshot(&snapshot_id).await?.0
                } else {
                    let latest = active
                        .reader
                        .list_snapshots(None)
                        .await?
                        .into_iter()
                        .next()
                        .ok_or(DaemonError::InvalidRequest)?;
                    active.reader.load_manifest(&latest.manifest_path).await?
                };
                let export = mount_nfs3(active.reader.fork(), manifest, &mountpoint).await?;
                session.mounts.insert(mountpoint, export);
                Ok(DaemonResponse::Ok)
            }
            DaemonRequest::UnmountRepo { mountpoint } => {
                let removed = session.mounts.remove(&mountpoint);
                drop(removed);
                Ok(DaemonResponse::Ok)
            }
            DaemonRequest::CompactPacks {
                max_dead_ratio_milli,
                nursery_only,
                purge_epoch,
                dry_run,
            } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let unlocked = active.unlocked()?;
                let report = compact_packs(
                    active.repository.clone(),
                    &unlocked,
                    CompactOptions {
                        max_dead_ratio_milli,
                        nursery_only,
                        purge_epoch,
                        dry_run,
                    },
                )
                .await?;
                if !dry_run {
                    open_index(&unlocked)?.clear()?;
                }
                Ok(DaemonResponse::Compacted(CompactionInfo {
                    candidate_packs: report.candidate_packs,
                    rewritten_packs: report.rewritten_packs,
                    reclaimed_packs: report.reclaimed_packs,
                    dry_run: report.dry_run,
                }))
            }
            DaemonRequest::VerifyRepo { mode } => self.verify(session, mode).await,
            DaemonRequest::Shutdown => Err(DaemonError::Shutdown),
        }
    }

    async fn init_repo(
        &self,
        session: &mut Session,
        params: InitRepoParams,
    ) -> Result<DaemonResponse> {
        let InitRepoParams {
            mut descriptor,
            profile,
            cipher,
            password,
            cloud,
            export_recovery,
        } = params;
        session.lock(true, &self.inner.streams).await;
        descriptor.profile = profile;
        let cloud = cloud.map(cloud_credentials).transpose()?;
        let repository = Arc::new(Repository::create(descriptor.clone(), cloud.as_ref())?);
        if repository.exists("repo.header").await? {
            return Err(DaemonError::InvalidRequest);
        }
        repository.initialize_layout().await?;
        let mut unlocked = Header::initialize(
            cipher,
            password.as_bytes(),
            "Primary master password",
            KdfCosts::DEFAULT,
        )?;
        let mut recovery_slot = None;
        if let Some(output) = export_recovery {
            let (kit, key) = RecoveryKit::generate()?;
            let id = unlocked.add_slot(NewSlot {
                label: "Offline recovery kit",
                costs: KdfCosts::DEFAULT,
                input: SlotInput::Recovery(key.as_slice()),
            })?;
            write_recovery(&output, &kit)?;
            recovery_slot = Some(id);
        }
        repository.write_header(&unlocked.header.encode()?).await?;
        let repo_uuid = encode_hex(&unlocked.header.repo_uuid);
        session.selected = Some(SelectedRepository { descriptor, cloud });
        session.active = Some(ActiveSession::new(
            repository,
            &unlocked,
            UnlockOrigin::ColdCredentialUnlock,
        )?);
        Ok(DaemonResponse::Initialized {
            repo_uuid,
            recovery_slot,
        })
    }

    async fn unlock_repo(
        &self,
        session: &mut Session,
        descriptor: Option<RepositoryDescriptor>,
        method: UnlockMethod,
        slot_id: Option<u8>,
        secret: Option<Secret>,
        cloud: Option<CloudSecret>,
    ) -> Result<DaemonResponse> {
        if descriptor.is_some() || cloud.is_some() {
            session.lock(true, &self.inner.streams).await;
            let descriptor = descriptor
                .or_else(|| {
                    session
                        .selected
                        .as_ref()
                        .map(|selected| selected.descriptor.clone())
                })
                .ok_or(DaemonError::InvalidRequest)?;
            session.selected = Some(SelectedRepository {
                descriptor,
                cloud: cloud.map(cloud_credentials).transpose()?,
            });
        }
        if method == UnlockMethod::Auto && secret.is_none() && session.soft.is_some() {
            let soft = session.soft.take().ok_or(DaemonError::Locked)?;
            let selected = session.selected.as_ref().ok_or(DaemonError::Locked)?;
            let repository = Arc::new(Repository::open(
                selected.descriptor.clone(),
                selected.cloud.as_ref(),
            )?);
            let unlocked =
                UnlockedHeader::from_locked_bytes(soft.header, soft.key_page.as_slice())?;
            session.active = Some(ActiveSession::new(
                repository,
                &unlocked,
                UnlockOrigin::SoftLockResume,
            )?);
            return Ok(DaemonResponse::Ok);
        }
        let selected = session
            .selected
            .as_ref()
            .ok_or(DaemonError::InvalidRequest)?;
        let repository = Arc::new(Repository::open(
            selected.descriptor.clone(),
            selected.cloud.as_ref(),
        )?);
        let header = read_header(&repository).await?;
        let origin = if method == UnlockMethod::Biometric
            || (method == UnlockMethod::Auto && secret.is_none())
        {
            UnlockOrigin::DeviceBiometricUnlock
        } else {
            UnlockOrigin::ColdCredentialUnlock
        };
        let unlocked = self.cold_unlock(&header, method, slot_id, secret.as_ref())?;
        session.soft = None;
        session.active = Some(ActiveSession::new(repository, &unlocked, origin)?);
        Ok(DaemonResponse::Ok)
    }

    fn cold_unlock(
        &self,
        header: &Header,
        method: UnlockMethod,
        slot_id: Option<u8>,
        secret: Option<&Secret>,
    ) -> Result<UnlockedHeader> {
        match method {
            UnlockMethod::Password => {
                let password = secret.ok_or(DaemonError::AuthenticationFailed)?;
                if let Some(slot_id) = slot_id {
                    Ok(header.unlock(slot_id, &SlotInput::Password(password.as_bytes()))?)
                } else {
                    Ok(header.unlock_with_password(password.as_bytes())?)
                }
            }
            UnlockMethod::Auto => {
                if let Some(password) = secret {
                    return Ok(header.unlock_with_password(password.as_bytes())?);
                }
                if let Some(slot) = header.slots.iter().find(|slot| {
                    slot.kind == SlotKind::DeviceBiometric
                        && self.inner.device.is_enrolled(&header.repo_uuid, slot.id)
                }) {
                    let device = self
                        .inner
                        .device
                        .unseal(&header.repo_uuid, slot.id)
                        .map_err(map_auth)?;
                    return Ok(header.unlock(slot.id, &SlotInput::Device(device.as_slice()))?);
                }
                Err(DaemonError::AuthenticationFailed)
            }
            UnlockMethod::Yubikey => {
                let slot = find_slot(header, slot_id, SlotKind::Fido2HmacSecret)?;
                let secret = self
                    .inner
                    .fido2
                    .unlock(&slot.credential_id, &slot.hmac_salt, slot.require_pin)
                    .map_err(map_auth)?;
                Ok(header.unlock(
                    slot.id,
                    &SlotInput::Fido2 {
                        secret: &secret,
                        credential_id: &slot.credential_id,
                        rp_id: &slot.rp_id,
                        require_pin: slot.require_pin,
                    },
                )?)
            }
            UnlockMethod::Biometric => {
                let slot = find_slot(header, slot_id, SlotKind::DeviceBiometric)?;
                let device = self
                    .inner
                    .device
                    .unseal(&header.repo_uuid, slot.id)
                    .map_err(map_auth)?;
                Ok(header.unlock(slot.id, &SlotInput::Device(device.as_slice()))?)
            }
            UnlockMethod::Recovery => {
                let text = secret.ok_or(DaemonError::AuthenticationFailed)?;
                let text = std::str::from_utf8(text.as_bytes())
                    .map_err(|_| DaemonError::AuthenticationFailed)?;
                let kit = RecoveryKit::from_text(text)?;
                let key = kit.recovery_key();
                let slot = find_slot(header, slot_id, SlotKind::RecoveryCode)?;
                Ok(header.unlock(slot.id, &SlotInput::Recovery(key.as_slice()))?)
            }
        }
    }

    fn reverify(&self, session: &Session, proof: &HumanProof) -> Result<()> {
        let header = session.current_header().ok_or(DaemonError::Locked)?;
        let slot = header
            .slots
            .iter()
            .find(|slot| slot.id == proof.slot_id)
            .ok_or(DaemonError::AuthenticationFailed)?;
        match slot.kind {
            SlotKind::MasterPassword => {
                let secret = proof
                    .secret
                    .as_ref()
                    .ok_or(DaemonError::AuthenticationFailed)?;
                verify_human(header, slot.id, &SlotInput::Password(secret.as_bytes()))
                    .map_err(map_auth)?;
            }
            SlotKind::Fido2HmacSecret => {
                let secret = self
                    .inner
                    .fido2
                    .unlock(&slot.credential_id, &slot.hmac_salt, slot.require_pin)
                    .map_err(map_auth)?;
                verify_human(
                    header,
                    slot.id,
                    &SlotInput::Fido2 {
                        secret: &secret,
                        credential_id: &slot.credential_id,
                        rp_id: &slot.rp_id,
                        require_pin: slot.require_pin,
                    },
                )
                .map_err(map_auth)?;
            }
            SlotKind::DeviceBiometric | SlotKind::RecoveryCode => {
                return Err(DaemonError::HumanVerificationRequired);
            }
        }
        Ok(())
    }

    async fn mutate_header<R, F>(&self, session: &mut Session, mutation: F) -> Result<R>
    where
        F: FnOnce(&mut UnlockedHeader) -> Result<R> + Send,
    {
        let active = session.active.as_mut().ok_or(DaemonError::Locked)?;
        let mut unlocked = active.unlocked()?;
        let repository = active.repository.clone();
        let old_reader = active.reader.clone();
        let result = mutation(&mut unlocked)?;
        repository.write_header(&unlocked.header.encode()?).await?;
        active.replace(&unlocked)?;
        session.soft = None;
        self.inner.streams.revoke_all().await;
        old_reader.invalidate().await;
        Ok(result)
    }

    async fn status(&self, session: &Session) -> Result<DaemonResponse> {
        let header = session.current_header();
        let active_streams = self.inner.streams.active_count().await;
        let repository = session.selected.as_ref().map(|selected| RepositoryStatus {
            repo_id: header
                .map(|header| encode_hex(&header.repo_uuid))
                .unwrap_or_else(|| {
                    blake3::hash(selected.descriptor.canonical.as_bytes())
                        .to_hex()
                        .to_string()
                }),
            descriptor: selected.descriptor.canonical.clone(),
            profile: selected.descriptor.profile,
        });
        let biometric_enrolled = header.is_some_and(|header| {
            header.slots.iter().any(|slot| {
                slot.kind == SlotKind::DeviceBiometric
                    && self.inner.device.is_enrolled(&header.repo_uuid, slot.id)
            })
        });
        let idle_auto_lock_seconds = session.active.as_ref().and_then(|active| {
            if active_streams > 0 {
                None
            } else {
                Some(
                    IDLE_TIMEOUT
                        .saturating_sub(active.last_activity.elapsed())
                        .as_secs(),
                )
            }
        });
        Ok(DaemonResponse::Status(DaemonStatus {
            unlocked: session.active.is_some(),
            origin: session.active.as_ref().map(|active| active.origin),
            repository,
            active_epoch: header.map(|header| header.active_epoch),
            idle_auto_lock_seconds,
            active_streams,
            active_mounts: session.mounts.len(),
            biometric_enrolled,
            lock_requires_human_credential: session.active.is_none() && session.soft.is_none(),
        }))
    }

    async fn maybe_auto_lock(&self, session: &mut Session) {
        if self.inner.streams.active_count().await > 0 {
            return;
        }
        let expired = session
            .active
            .as_ref()
            .is_some_and(|active| active.last_activity.elapsed() >= IDLE_TIMEOUT);
        if expired {
            session.lock(false, &self.inner.streams).await;
        }
    }

    async fn verify(&self, session: &Session, mode: VerifyMode) -> Result<DaemonResponse> {
        let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
        if let VerifyMode::Sample(percent) = mode
            && !(1..=100).contains(&percent)
        {
            return Err(DaemonError::InvalidRequest);
        }
        let summaries = active.reader.list_snapshots(None).await?;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        for summary in &summaries {
            let manifest = active.reader.load_manifest(&summary.manifest_path).await?;
            for file in &manifest.files {
                let selected = match mode {
                    VerifyMode::MetadataOnly => false,
                    VerifyMode::Full => true,
                    VerifyMode::Sample(percent) => blake3::hash(file.path.as_bytes())
                        .as_bytes()
                        .first()
                        .is_some_and(|value| u16::from(*value) * 100 / 255 < u16::from(percent)),
                };
                if !selected {
                    continue;
                }
                files = files.saturating_add(1);
                let mut offset = 0_u64;
                while offset < file.size {
                    let length = (1024 * 1024).min(file.size - offset);
                    let plaintext = active
                        .reader
                        .read_file_range(&manifest, &file.path, offset, length)
                        .await?;
                    bytes = bytes.saturating_add(u64::try_from(plaintext.len()).unwrap_or(0));
                    offset = offset.saturating_add(length);
                }
            }
        }
        Ok(DaemonResponse::Verified(VerificationInfo {
            snapshots: u64::try_from(summaries.len()).unwrap_or(u64::MAX),
            files,
            bytes,
        }))
    }
}

async fn read_header(repository: &Repository) -> Result<Header> {
    if let Ok(bytes) = repository.read_header().await
        && let Ok(header) = Header::decode(&bytes)
    {
        return Ok(header);
    }
    let backup = repository.read_header_backup().await?;
    Ok(Header::decode(&backup)?)
}

fn find_slot(
    header: &Header,
    slot_id: Option<u8>,
    kind: SlotKind,
) -> Result<&dolmen_crypto::SlotDescriptor> {
    header
        .slots
        .iter()
        .find(|slot| slot.kind == kind && slot_id.is_none_or(|id| id == slot.id))
        .ok_or(DaemonError::AuthenticationFailed)
}

fn next_slot_id(header: &Header) -> Result<u8> {
    (1_u16..=255)
        .find(|candidate| {
            header
                .slots
                .iter()
                .all(|slot| u16::from(slot.id) != *candidate)
        })
        .and_then(|value| u8::try_from(value).ok())
        .ok_or(DaemonError::InvalidRequest)
}

fn cloud_credentials(secret: CloudSecret) -> Result<CloudCredentials> {
    let access = std::str::from_utf8(secret.access_id.as_bytes())
        .map_err(|_| DaemonError::InvalidRequest)?
        .to_owned();
    let secret = std::str::from_utf8(secret.secret.as_bytes())
        .map_err(|_| DaemonError::InvalidRequest)?
        .to_owned();
    Ok(CloudCredentials::new(access, secret))
}

fn write_recovery(path: &Path, kit: &RecoveryKit) -> Result<()> {
    let bytes = if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("svg"))
    {
        kit.svg()?.into_bytes()
    } else {
        format!("{}\n", kit.grouped_text()).into_bytes()
    };
    atomic_secret_write(path, &bytes)?;
    Ok(())
}

fn open_index(unlocked: &UnlockedHeader) -> Result<EncryptedIndex> {
    let runtime = RuntimePaths::current()?;
    let path = runtime
        .directory
        .join(format!("{}.db", encode_hex(&unlocked.header.repo_uuid)));
    let key = unlocked
        .keyring()
        .derive_subkey(unlocked.keyring().active_epoch(), "dolmen.v1.data-aead")?;
    Ok(EncryptedIndex::open(&path, *key)?)
}

fn random_id_32() -> Result<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn map_auth(error: AuthError) -> DaemonError {
    match error {
        AuthError::HumanVerificationRequired => DaemonError::HumanVerificationRequired,
        AuthError::ProviderUnavailable => DaemonError::Unavailable,
        AuthError::AuthenticationFailed | AuthError::InvalidProviderData => {
            DaemonError::AuthenticationFailed
        }
    }
}

fn validate_snapshot_sources(repository: &Repository, sources: &[PathBuf]) -> Result<()> {
    let RepositoryLocation::Local(repository_root) = &repository.descriptor().location else {
        return Ok(());
    };
    let repository_root = std::fs::canonicalize(repository_root)?;
    for source in sources {
        if canonical_source(source)?.starts_with(&repository_root) {
            return Err(DaemonError::InvalidSnapshotSource);
        }
    }
    Ok(())
}

pub fn error_code(error: &DaemonError) -> ErrorCode {
    match error {
        DaemonError::AuthenticationFailed | DaemonError::MemoryLock => {
            ErrorCode::AuthenticationFailed
        }
        DaemonError::HumanVerificationRequired => ErrorCode::HumanVerificationRequired,
        DaemonError::Locked => ErrorCode::Locked,
        DaemonError::Transport | DaemonError::Protocol | DaemonError::Task => ErrorCode::Transport,
        DaemonError::Integrity => ErrorCode::Integrity,
        DaemonError::InvalidRequest | DaemonError::InvalidSnapshotSource => {
            ErrorCode::InvalidRequest
        }
        DaemonError::Unavailable => ErrorCode::Unavailable,
        DaemonError::Shutdown => ErrorCode::Shutdown,
    }
}
