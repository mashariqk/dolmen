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
use dolmen_format::{StorageProfile, encode_hex, random_id};
use dolmen_memlock::LockedKeyPage;
use dolmen_storage::{
    CloudCredentials, CompactOptions, EncryptedIndex, Repository, RepositoryDescriptor,
    RepositoryLocation, RepositoryReader, SnapshotRequest, atomic_secret_write, canonical_source,
    compact_packs, create_snapshot, restore_snapshot,
};
use dolmen_stream::{
    MediaServer, MountDriver, MountHydrationMode, NfsExport, OsMount, StreamRegistry, Vfs,
    WebDavServer, mount_nfs3_envelopes, mount_webdav_os,
};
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
        let index = open_index(unlocked)?;
        let reader = RepositoryReader::new(
            repository.clone(),
            unlocked.keyring().clone(),
            unlocked.header.cipher,
        )
        .with_index(Arc::new(index));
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

    async fn replace(&mut self, unlocked: &UnlockedHeader) -> Result<()> {
        let replacement = Self::new(self.repository.clone(), unlocked, self.origin)?;
        let old_reader = self.reader.clone();
        *self = replacement;
        old_reader.invalidate().await;
        Ok(())
    }
}

struct SoftSession {
    header: Header,
}

struct InitRepoParams {
    descriptor: RepositoryDescriptor,
    profile: StorageProfile,
    cipher: FrameCipher,
    password: Secret,
    cloud: Option<CloudSecret>,
    export_recovery: Option<PathBuf>,
}

enum MountBackend {
    Nfs(NfsExport),
    WebDav {
        server: WebDavServer,
        _os: Option<OsMount>,
    },
}

struct ActiveMount {
    info: MountInfo,
    backend: MountBackend,
}

impl ActiveMount {
    fn hydration(&self) -> Arc<tokio::sync::RwLock<MountHydrationMode>> {
        match &self.backend {
            MountBackend::Nfs(export) => export.hydration(),
            MountBackend::WebDav { server, .. } => server.hydration(),
        }
    }

    fn last_io(&self) -> Arc<std::sync::Mutex<Instant>> {
        match &self.backend {
            MountBackend::Nfs(export) => export.last_io(),
            MountBackend::WebDav { server, .. } => server.last_io(),
        }
    }
}

struct Session {
    selected: Option<SelectedRepository>,
    active: Option<ActiveSession>,
    soft: Option<SoftSession>,
    mounts: HashMap<String, ActiveMount>,
    shutdown: bool,
}

impl Session {
    fn current_header(&self) -> Option<&Header> {
        self.active
            .as_ref()
            .map(|active| &active.header)
            .or_else(|| self.soft.as_ref().map(|soft| &soft.header))
    }

    async fn lock(
        &mut self,
        hard: bool,
        streams: &StreamRegistry,
        device: &Arc<dyn DeviceProvider>,
    ) {
        streams.revoke_all().await;
        let retain_soft = !hard
            && self.current_header().is_some_and(|header| {
                header.slots.iter().any(|slot| {
                    slot.kind == SlotKind::DeviceBiometric
                        && device.is_enrolled(&header.repo_uuid, slot.id)
                })
            });
        if let Some(active) = self.active.take() {
            active.reader.invalidate().await;
            if retain_soft {
                self.soft = Some(SoftSession {
                    header: active.header.clone(),
                });
            }
        }
        if !retain_soft {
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
    generation: watch::Sender<u64>,
}

struct LongContext {
    repository: Arc<Repository>,
    reader: RepositoryReader,
    unlocked: Option<UnlockedHeader>,
    generation: u64,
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
        let (generation, _) = watch::channel(0);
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
                generation,
            }),
        })
    }

    pub fn streams(&self) -> StreamRegistry {
        self.inner.streams.clone()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.inner.shutdown.subscribe()
    }

    fn bump_generation(&self) {
        self.inner
            .generation
            .send_modify(|generation| *generation = generation.saturating_add(1));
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
            session
                .lock(true, &self.inner.streams, &self.inner.device)
                .await;
            self.bump_generation();
            let _ = self.inner.shutdown.send(true);
            return Ok(DaemonResponse::Ok);
        }
        self.maybe_auto_lock(&mut session).await;
        if Self::is_long_request(&request) {
            let context = self.prepare_long(&mut session, &request)?;
            drop(session);
            let (response, unlocked, generation) =
                self.run_long(context, request, progress).await?;
            let mut session = self.inner.session.lock().await;
            if session.shutdown || *self.inner.generation.borrow() != generation {
                return Err(DaemonError::Locked);
            }
            if let Some(unlocked) = unlocked {
                let active = session.active.as_mut().ok_or(DaemonError::Locked)?;
                active.replace(&unlocked).await?;
                self.bump_generation();
            }
            if let Some(active) = &mut session.active {
                active.last_activity = Instant::now();
            }
            return Ok(response);
        }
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

    fn is_long_request(request: &DaemonRequest) -> bool {
        matches!(
            request,
            DaemonRequest::CreateSnapshot { .. }
                | DaemonRequest::RestoreSnapshot { .. }
                | DaemonRequest::CompactPacks { .. }
                | DaemonRequest::VerifyRepo { .. }
        )
    }

    fn prepare_long(&self, session: &mut Session, request: &DaemonRequest) -> Result<LongContext> {
        let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
        let unlocked = if matches!(
            request,
            DaemonRequest::CreateSnapshot { .. } | DaemonRequest::CompactPacks { .. }
        ) {
            Some(active.unlocked()?)
        } else {
            None
        };
        Ok(LongContext {
            repository: active.repository.clone(),
            reader: active.reader.fork(),
            unlocked,
            generation: *self.inner.generation.borrow(),
        })
    }

    async fn run_long(
        &self,
        context: LongContext,
        request: DaemonRequest,
        progress: mpsc::UnboundedSender<ProgressEvent>,
    ) -> Result<(DaemonResponse, Option<UnlockedHeader>, u64)> {
        let generation = context.generation;
        let mut changes = self.inner.generation.subscribe();
        let operation = async move {
            match request {
                DaemonRequest::CreateSnapshot {
                    sources,
                    tags,
                    excludes,
                } => {
                    validate_snapshot_sources(&context.repository, &sources)?;
                    let unlocked = context.unlocked.as_ref().ok_or(DaemonError::Locked)?;
                    let total = u64::try_from(sources.len()).unwrap_or(u64::MAX);
                    let _ = progress.send(ProgressEvent {
                        phase: "scan".to_owned(),
                        completed: 0,
                        total: Some(total),
                    });
                    let index = open_index(unlocked)?;
                    let report = create_snapshot(
                        context.repository,
                        unlocked,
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
                    Ok((DaemonResponse::SnapshotCreated(report), None))
                }
                DaemonRequest::RestoreSnapshot {
                    snapshot_id,
                    target,
                    includes,
                } => {
                    let manifest = context.reader.find_snapshot(&snapshot_id).await?.0;
                    let files =
                        restore_snapshot(&context.reader, &manifest, &target, &includes).await?;
                    Ok((DaemonResponse::Restored { files }, None))
                }
                DaemonRequest::CompactPacks {
                    max_dead_ratio_milli,
                    nursery_only,
                    purge_epoch,
                    dry_run,
                } => {
                    let mut unlocked = context.unlocked.ok_or(DaemonError::Locked)?;
                    let report = compact_packs(
                        context.repository.clone(),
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
                    let update = if !dry_run && purge_epoch.is_some() {
                        unlocked.remove_epoch(purge_epoch.unwrap_or(u32::MAX))?;
                        context
                            .repository
                            .write_header(&unlocked.header.encode()?)
                            .await?;
                        Some(unlocked)
                    } else {
                        None
                    };
                    Ok((
                        DaemonResponse::Compacted(CompactionInfo {
                            candidate_packs: report.candidate_packs,
                            rewritten_packs: report.rewritten_packs,
                            reclaimed_packs: report.reclaimed_packs,
                            dry_run: report.dry_run,
                        }),
                        update,
                    ))
                }
                DaemonRequest::VerifyRepo { mode } => {
                    let info = self.verify_repository(&context.reader, mode).await?;
                    Ok((DaemonResponse::Verified(info), None))
                }
                _ => Err(DaemonError::InvalidRequest),
            }
        };
        tokio::pin!(operation);
        let result = tokio::select! {
            result = &mut operation => result,
            changed = changes.changed() => {
                let _ = changed;
                Err(DaemonError::Locked)
            }
        };
        result.map(|(response, unlocked)| (response, unlocked, generation))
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
                session
                    .lock(hard, &self.inner.streams, &self.inner.device)
                    .await;
                self.bump_generation();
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
                    unlocked.rotate_password_with_epoch(
                        slot_id,
                        new_password.as_bytes(),
                        KdfCosts::DEFAULT,
                        advance_epoch,
                    )?;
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
                let envelope = active.reader.find_envelope(&snapshot_id).await?;
                Ok(DaemonResponse::Snapshot(Box::new(envelope)))
            }
            DaemonRequest::InspectSnapshotFile { snapshot_id, path } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let envelope = active.reader.find_envelope(&snapshot_id).await?;
                let entry = envelope
                    .entry(&path)
                    .cloned()
                    .ok_or(DaemonError::InvalidRequest)?;
                Ok(DaemonResponse::SnapshotFile(Box::new(entry)))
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
            DaemonRequest::ListStreams => Ok(DaemonResponse::Streams(
                self.inner
                    .streams
                    .list()
                    .await
                    .into_iter()
                    .map(|ticket| StreamInfo {
                        id: ticket.id,
                        url: ticket.url,
                        expires_unix: ticket.expires_unix,
                    })
                    .collect(),
            )),
            DaemonRequest::MountRepo {
                snapshot_id,
                mountpoint,
                driver,
                hydration,
                ..
            } => {
                self.mount_repo(session, snapshot_id, mountpoint, driver, hydration)
                    .await
            }
            DaemonRequest::ListMounts => {
                let mut mounts: Vec<_> = session
                    .mounts
                    .values()
                    .map(|mount| mount.info.clone())
                    .collect();
                mounts.sort_by(|left, right| left.mountpoint.cmp(&right.mountpoint));
                Ok(DaemonResponse::Mounts(mounts))
            }
            DaemonRequest::SetMountHydration { id, hydration } => {
                let mount = session
                    .mounts
                    .get_mut(&id)
                    .ok_or(DaemonError::InvalidRequest)?;
                *mount.hydration().write().await = hydration;
                mount.info.hydration = hydration;
                Ok(DaemonResponse::Mount(mount.info.clone()))
            }
            DaemonRequest::UnmountRepo { mountpoint } => {
                let id = session
                    .mounts
                    .iter()
                    .find(|(_, mount)| mount.info.mountpoint == mountpoint)
                    .map(|(id, _)| id.clone())
                    .ok_or(DaemonError::InvalidRequest)?;
                drop(session.mounts.remove(&id));
                Ok(DaemonResponse::Stopped)
            }
            DaemonRequest::CompactPacks {
                max_dead_ratio_milli,
                nursery_only,
                purge_epoch,
                dry_run,
            } => {
                let active = session.active.as_mut().ok_or(DaemonError::Locked)?;
                let mut unlocked = active.unlocked()?;
                let repository = active.repository.clone();
                let report = compact_packs(
                    repository.clone(),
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
                    if let Some(purged) = purge_epoch {
                        unlocked.remove_epoch(purged)?;
                        repository.write_header(&unlocked.header.encode()?).await?;
                        active.replace(&unlocked).await?;
                    }
                }
                Ok(DaemonResponse::Compacted(CompactionInfo {
                    candidate_packs: report.candidate_packs,
                    rewritten_packs: report.rewritten_packs,
                    reclaimed_packs: report.reclaimed_packs,
                    dry_run: report.dry_run,
                }))
            }
            DaemonRequest::VerifyRepo { mode } => {
                let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
                let info = self.verify_repository(&active.reader, mode).await?;
                Ok(DaemonResponse::Verified(info))
            }
            DaemonRequest::Shutdown => Err(DaemonError::Shutdown),
        }
    }

    async fn mount_repo(
        &self,
        session: &mut Session,
        snapshot_id: Option<String>,
        mountpoint: PathBuf,
        driver: MountDriver,
        hydration: MountHydrationMode,
    ) -> Result<DaemonResponse> {
        if session
            .mounts
            .values()
            .any(|mount| mount.info.mountpoint == mountpoint)
        {
            return Err(DaemonError::InvalidRequest);
        }
        let active = session.active.as_ref().ok_or(DaemonError::Locked)?;
        let reader = active.reader.fork();
        let envelopes = reader.list_envelopes(None).await?;
        let id = encode_hex(&random_id()?);
        let automatic = driver == MountDriver::Auto;
        let selected = if automatic {
            MountDriver::WebDav
        } else {
            driver
        };
        let (info, backend) = match selected {
            MountDriver::WebDav => {
                let vfs = Vfs::new(
                    reader.clone(),
                    envelopes.clone(),
                    snapshot_id.as_deref(),
                    hydration,
                )?;
                let server = WebDavServer::start(vfs).await?;
                match mount_webdav_os(&mountpoint, server.url()) {
                    Ok(os) => {
                        let info = MountInfo {
                            id,
                            mountpoint,
                            snapshot_id,
                            driver: MountDriver::WebDav,
                            hydration,
                            url: server.url().to_owned(),
                        };
                        (info, MountBackend::WebDav { server, _os: os })
                    }
                    Err(_) if automatic && cfg!(target_os = "macos") => {
                        drop(server);
                        self.mount_nfs(id, reader, envelopes, snapshot_id, mountpoint, hydration)
                            .await?
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            MountDriver::Nfs3 => {
                self.mount_nfs(id, reader, envelopes, snapshot_id, mountpoint, hydration)
                    .await?
            }
            MountDriver::Auto => return Err(DaemonError::InvalidRequest),
            _ => {
                dolmen_stream::mount_read_only(selected, &mountpoint)?;
                return Err(DaemonError::Unavailable);
            }
        };
        let response = info.clone();
        session
            .mounts
            .insert(response.id.clone(), ActiveMount { info, backend });
        Ok(DaemonResponse::Mount(response))
    }

    async fn mount_nfs(
        &self,
        id: String,
        reader: RepositoryReader,
        envelopes: Vec<dolmen_format::SnapshotEnvelope>,
        snapshot_id: Option<String>,
        mountpoint: PathBuf,
        hydration: MountHydrationMode,
    ) -> Result<(MountInfo, MountBackend)> {
        let export = mount_nfs3_envelopes(
            reader,
            envelopes,
            snapshot_id.as_deref(),
            &mountpoint,
            hydration,
        )
        .await?;
        let info = MountInfo {
            id,
            mountpoint,
            snapshot_id,
            driver: MountDriver::Nfs3,
            hydration,
            url: format!("nfs://127.0.0.1:{}/", export.port()),
        };
        Ok((info, MountBackend::Nfs(export)))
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
        session
            .lock(true, &self.inner.streams, &self.inner.device)
            .await;
        self.bump_generation();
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
            session
                .lock(true, &self.inner.streams, &self.inner.device)
                .await;
            self.bump_generation();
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
                    Ok(header.unlock_with_password(password.as_bytes())?)
                } else {
                    self.unlock_biometric(header, None)
                }
            }
            UnlockMethod::Yubikey => self.unlock_fido(header, slot_id),
            UnlockMethod::Biometric => self.unlock_biometric(header, slot_id),
            UnlockMethod::Recovery => self.unlock_recovery(header, slot_id, secret),
        }
    }

    fn unlock_fido(&self, header: &Header, slot_id: Option<u8>) -> Result<UnlockedHeader> {
        for slot in header.slots.iter().filter(|slot| {
            slot.kind == SlotKind::Fido2HmacSecret && slot_id.is_none_or(|id| id == slot.id)
        }) {
            let Ok(secret) =
                self.inner
                    .fido2
                    .unlock(&slot.credential_id, &slot.hmac_salt, slot.require_pin)
            else {
                continue;
            };
            if let Ok(unlocked) = header.unlock(
                slot.id,
                &SlotInput::Fido2 {
                    secret: &secret,
                    credential_id: &slot.credential_id,
                    rp_id: &slot.rp_id,
                    require_pin: slot.require_pin,
                },
            ) {
                return Ok(unlocked);
            }
        }
        Err(DaemonError::AuthenticationFailed)
    }

    fn unlock_biometric(&self, header: &Header, slot_id: Option<u8>) -> Result<UnlockedHeader> {
        for slot in header.slots.iter().filter(|slot| {
            slot.kind == SlotKind::DeviceBiometric
                && slot_id.is_none_or(|id| id == slot.id)
                && self.inner.device.is_enrolled(&header.repo_uuid, slot.id)
        }) {
            let Ok(device) = self.inner.device.unseal(&header.repo_uuid, slot.id) else {
                continue;
            };
            if let Ok(unlocked) = header.unlock(slot.id, &SlotInput::Device(device.as_slice())) {
                return Ok(unlocked);
            }
        }
        Err(DaemonError::AuthenticationFailed)
    }

    fn unlock_recovery(
        &self,
        header: &Header,
        slot_id: Option<u8>,
        secret: Option<&Secret>,
    ) -> Result<UnlockedHeader> {
        let text = secret.ok_or(DaemonError::AuthenticationFailed)?;
        let text =
            std::str::from_utf8(text.as_bytes()).map_err(|_| DaemonError::AuthenticationFailed)?;
        let kit = RecoveryKit::from_input(text)?;
        let key = kit.recovery_key();
        for slot in header.slots.iter().filter(|slot| {
            slot.kind == SlotKind::RecoveryCode && slot_id.is_none_or(|id| id == slot.id)
        }) {
            if let Ok(unlocked) = header.unlock(slot.id, &SlotInput::Recovery(key.as_slice())) {
                return Ok(unlocked);
            }
        }
        Err(DaemonError::AuthenticationFailed)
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
        active.replace(&unlocked).await?;
        self.bump_generation();
        session.soft = None;
        session.mounts.clear();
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
        let idle_auto_lock_seconds = session.active.as_ref().and_then(|_| {
            if active_streams > 0 {
                None
            } else {
                last_activity(session)
                    .map(|activity| IDLE_TIMEOUT.saturating_sub(activity.elapsed()).as_secs())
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
        let expired =
            last_activity(session).is_some_and(|activity| activity.elapsed() >= IDLE_TIMEOUT);
        if expired {
            session
                .lock(false, &self.inner.streams, &self.inner.device)
                .await;
            self.bump_generation();
        }
    }

    async fn verify_repository(
        &self,
        reader: &RepositoryReader,
        mode: VerifyMode,
    ) -> Result<VerificationInfo> {
        if let VerifyMode::Sample(percent) = mode
            && !(1..=100).contains(&percent)
        {
            return Err(DaemonError::InvalidRequest);
        }
        let summaries = reader.list_snapshots(None).await?;
        let mut files = 0_u64;
        let mut bytes = 0_u64;
        for summary in &summaries {
            let manifest = reader.load_manifest(&summary.manifest_path).await?;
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
                    let plaintext = reader
                        .read_file_range(&manifest, &file.path, offset, length)
                        .await?;
                    bytes = bytes.saturating_add(u64::try_from(plaintext.len()).unwrap_or(0));
                    offset = offset.saturating_add(length);
                }
            }
        }
        Ok(VerificationInfo {
            snapshots: u64::try_from(summaries.len()).unwrap_or(u64::MAX),
            files,
            bytes,
        })
    }
}

fn last_activity(session: &Session) -> Option<Instant> {
    let mut latest = session.active.as_ref().map(|active| active.last_activity);
    for mount in session.mounts.values() {
        if let Ok(activity) = mount.last_io().lock() {
            latest = Some(latest.map_or(*activity, |current| current.max(*activity)));
        }
    }
    latest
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
    let directory = RuntimePaths::cache_directory()?;
    let path = directory.join(format!("{}.db", encode_hex(&unlocked.header.repo_uuid)));
    let key = unlocked.keyring().derive_subkey(
        unlocked.keyring().active_epoch(),
        "dolmen.v1.local-cache-index",
    )?;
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
        let source = canonical_source(source)?;
        if source.starts_with(&repository_root) || repository_root.starts_with(&source) {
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
