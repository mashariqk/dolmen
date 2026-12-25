// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::path::PathBuf;

use dolmen_auth::UnlockOrigin;
use dolmen_crypto::{FrameCipher, SlotKind};
use dolmen_format::{FileEnvelopeEntry, SnapshotEnvelope, StorageProfile};
use dolmen_storage::{RepositoryDescriptor, SnapshotReport, SnapshotSummary};
use dolmen_stream::{MountDriver, MountHydrationMode};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Secret([redacted])")
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Zeroizing::new(String::deserialize(deserializer)?);
        Ok(Self(value))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSecret {
    pub access_id: Secret,
    pub secret: Secret,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnlockMethod {
    Auto,
    Password,
    Yubikey,
    Biometric,
    Recovery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanProof {
    pub slot_id: u8,
    pub secret: Option<Secret>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VerifyMode {
    MetadataOnly,
    Sample(u8),
    Full,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonRequest {
    InitRepo {
        descriptor: RepositoryDescriptor,
        profile: StorageProfile,
        cipher: FrameCipher,
        password: Secret,
        cloud: Option<CloudSecret>,
        export_recovery: Option<PathBuf>,
    },
    UnlockRepo {
        descriptor: Option<RepositoryDescriptor>,
        method: UnlockMethod,
        slot_id: Option<u8>,
        secret: Option<Secret>,
        cloud: Option<CloudSecret>,
    },
    LockRepo {
        hard: bool,
    },
    GetStatus,
    ListSlots,
    EnrollFido2Slot {
        label: String,
        require_pin: bool,
        human: HumanProof,
    },
    EnrollBiometricSlot {
        label: String,
        human: HumanProof,
    },
    EnrollRecoverySlot {
        output: PathBuf,
        human: HumanProof,
    },
    RotateMasterPassword {
        slot_id: u8,
        new_password: Secret,
        advance_epoch: bool,
        human: HumanProof,
    },
    RevokeSlot {
        slot_id: u8,
        human: HumanProof,
    },
    CreateSnapshot {
        sources: Vec<PathBuf>,
        tags: Vec<String>,
        excludes: Vec<String>,
    },
    ListSnapshots {
        tag: Option<String>,
    },
    InspectSnapshot {
        snapshot_id: String,
    },
    InspectSnapshotFile {
        snapshot_id: String,
        path: String,
    },
    RestoreSnapshot {
        snapshot_id: String,
        target: PathBuf,
        includes: Vec<String>,
    },
    StartMediaStream {
        snapshot_id: String,
        virtual_path: String,
        ttl_minutes: u32,
    },
    StopMediaStream {
        stream_id: String,
    },
    ListStreams,
    MountRepo {
        snapshot_id: Option<String>,
        mountpoint: PathBuf,
        driver: MountDriver,
        hydration: MountHydrationMode,
        foreground: bool,
    },
    ListMounts,
    SetMountHydration {
        id: String,
        hydration: MountHydrationMode,
    },
    UnmountRepo {
        mountpoint: PathBuf,
    },
    CompactPacks {
        max_dead_ratio_milli: u16,
        nursery_only: bool,
        purge_epoch: Option<u32>,
        dry_run: bool,
    },
    VerifyRepo {
        mode: VerifyMode,
    },
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    AuthenticationFailed,
    HumanVerificationRequired,
    Locked,
    Transport,
    Integrity,
    InvalidRequest,
    Unavailable,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepositoryStatus {
    pub repo_id: String,
    pub descriptor: String,
    pub profile: StorageProfile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub unlocked: bool,
    pub origin: Option<UnlockOrigin>,
    pub repository: Option<RepositoryStatus>,
    pub active_epoch: Option<u32>,
    pub idle_auto_lock_seconds: Option<u64>,
    pub active_streams: usize,
    pub active_mounts: usize,
    pub biometric_enrolled: bool,
    pub lock_requires_human_credential: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlotInfo {
    pub id: u8,
    pub kind: SlotKind,
    pub label: String,
    pub created_unix: u64,
    pub require_pin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamInfo {
    pub id: String,
    pub url: String,
    pub expires_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountInfo {
    pub id: String,
    pub mountpoint: PathBuf,
    pub snapshot_id: Option<String>,
    pub driver: MountDriver,
    pub hydration: MountHydrationMode,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationInfo {
    pub snapshots: u64,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionInfo {
    pub candidate_packs: u64,
    pub rewritten_packs: u64,
    pub reclaimed_packs: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub phase: String,
    pub completed: u64,
    pub total: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonResponse {
    Ok,
    Error {
        code: ErrorCode,
        message: String,
    },
    Initialized {
        repo_uuid: String,
        recovery_slot: Option<u8>,
    },
    Status(DaemonStatus),
    Slots(Vec<SlotInfo>),
    SlotAdded {
        id: u8,
    },
    Snapshots(Vec<SnapshotSummary>),
    SnapshotCreated(SnapshotReport),
    Snapshot(Box<SnapshotEnvelope>),
    SnapshotFile(Box<FileEnvelopeEntry>),
    Restored {
        files: u64,
    },
    Stream(StreamInfo),
    Streams(Vec<StreamInfo>),
    Mount(MountInfo),
    Mounts(Vec<MountInfo>),
    Stopped,
    Verified(VerificationInfo),
    Compacted(CompactionInfo),
    Progress(ProgressEvent),
}
