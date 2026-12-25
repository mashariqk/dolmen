// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
#![forbid(unsafe_code)]

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};
use dolmen_daemon::*;
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use serde::Serialize;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "dolmen",
    version,
    about = "Zero-knowledge encrypted backup and media streaming"
)]
struct Cli {
    #[arg(long, global = true)]
    repo: Option<String>,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long, global = true)]
    secret_stdin: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init {
        #[arg(long, value_enum)]
        profile: Option<ProfileArg>,
        #[arg(long, value_enum, default_value = "aes-256-gcm")]
        cipher: CipherArg,
        #[arg(long)]
        export_recovery: Option<PathBuf>,
    },
    Unlock {
        #[arg(long, value_enum, default_value = "auto")]
        method: UnlockMethodArg,
        #[arg(long)]
        recovery_file: Option<PathBuf>,
    },
    Lock {
        #[arg(long)]
        hard: bool,
    },
    Status,
    #[command(subcommand)]
    Slot(SlotCommand),
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    Restore {
        snapshot_id: String,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        include: Vec<String>,
    },
    Stream {
        target: String,
        #[arg(long, value_enum)]
        open: Option<OpenArg>,
        #[arg(long, default_value_t = 120)]
        ttl_mins: u32,
    },
    Mount {
        snapshot_id: Option<String>,
        #[arg(long)]
        mountpoint: PathBuf,
        #[arg(long, value_enum, default_value = "auto")]
        driver: MountArg,
        #[arg(long)]
        metadata_only: bool,
        #[arg(long)]
        foreground: bool,
    },
    MountStatus,
    MountMode {
        id: String,
        #[arg(value_enum)]
        mode: MountModeArg,
    },
    Unmount {
        #[arg(long)]
        mountpoint: PathBuf,
    },
    Compact {
        #[arg(long, default_value_t = 0.25)]
        max_dead_ratio: f64,
        #[arg(long)]
        nursery_only: bool,
        #[arg(long)]
        purge_epoch: Option<u32>,
        #[arg(long)]
        dry_run: bool,
    },
    Verify {
        #[arg(long, conflicts_with_all = ["sample_pct", "full"])]
        metadata_only: bool,
        #[arg(long, conflicts_with = "full")]
        sample_pct: Option<u8>,
        #[arg(long)]
        full: bool,
    },
    Shutdown,
}

#[derive(Subcommand)]
enum SlotCommand {
    List,
    AddYubikey {
        #[arg(long)]
        label: String,
        #[arg(long)]
        require_pin: bool,
    },
    AddBiometric {
        #[arg(long)]
        label: String,
    },
    AddRecovery {
        #[arg(long)]
        output: PathBuf,
    },
    RotatePassword {
        #[arg(long)]
        advance_epoch: bool,
    },
    Revoke {
        #[arg(long)]
        slot: String,
    },
}

#[derive(Subcommand)]
enum SnapshotCommand {
    Create {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        exclude: Vec<String>,
    },
    List {
        #[arg(long)]
        tag: Option<String>,
    },
    Inspect {
        snapshot_id: String,
        subpath: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ProfileArg {
    SyncFolder,
    ObjectStore,
}

#[derive(Clone, Copy, ValueEnum)]
enum CipherArg {
    #[value(name = "aes-256-gcm")]
    Aes256Gcm,
    #[value(name = "xchacha20-poly1305")]
    Xchacha20Poly1305,
}

#[derive(Clone, Copy, ValueEnum)]
enum UnlockMethodArg {
    Auto,
    Password,
    Yubikey,
    Biometric,
    Recovery,
}

#[derive(Clone, Copy, ValueEnum)]
enum OpenArg {
    Vlc,
    Iina,
    Mpv,
    Default,
}

#[derive(Clone, Copy, ValueEnum)]
enum MountArg {
    Auto,
    Webdav,
    Nfs3,
    Fuse,
    Winfsp,
}

#[derive(Clone, Copy, ValueEnum)]
enum MountModeArg {
    SmartOnDemand,
    MetadataOnly,
}

#[derive(Debug, Error)]
enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error("{1}")]
    Response(ErrorCode, String),
    #[error("{0}")]
    Transport(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

#[tokio::main]
async fn main() {
    let code = match Cli::try_parse() {
        Ok(cli) => match run(cli).await {
            Ok(()) => 0,
            Err(error) => {
                let code = exit_code(&error);
                let _ = writeln!(std::io::stderr().lock(), "{error}");
                code
            }
        },
        Err(error) => {
            let _ = error.print();
            2
        }
    };
    std::process::exit(code);
}

async fn run(cli: Cli) -> Result<(), CliError> {
    let mut client = DaemonClient::connect_autostart()
        .await
        .map_err(|error| CliError::Transport(error.to_string()))?;
    let output = Output { json: cli.json };
    match cli.command {
        Command::Init {
            profile,
            cipher,
            export_recovery,
        } => {
            let raw = cli
                .repo
                .ok_or_else(|| CliError::Usage("init requires --repo <path-or-uri>".to_owned()))?;
            let profile = profile.map(storage_profile).unwrap_or_else(|| {
                if raw.contains("://") {
                    StorageProfile::ObjectStore
                } else {
                    StorageProfile::SyncFolder
                }
            });
            let descriptor = RepositoryDescriptor::parse(&raw, Some(profile))
                .map_err(|error| CliError::Usage(error.to_string()))?;
            let password = read_new_secret(
                cli.secret_stdin,
                "New master password: ",
                "Confirm master password: ",
            )?;
            let cloud = cloud_secret(&descriptor, cli.secret_stdin)?;
            let response = client
                .request(&DaemonRequest::InitRepo {
                    descriptor,
                    profile,
                    cipher: match cipher {
                        CipherArg::Aes256Gcm => FrameCipher::Aes256Gcm,
                        CipherArg::Xchacha20Poly1305 => FrameCipher::XChaCha20Poly1305,
                    },
                    password: Secret::new(password.to_string()),
                    cloud,
                    export_recovery,
                })
                .await
                .map_err(protocol)?;
            match checked(response)? {
                DaemonResponse::Initialized {
                    repo_uuid,
                    recovery_slot,
                } => output.emit(
                    &serde_json::json!({"repo_uuid": repo_uuid, "recovery_slot": recovery_slot}),
                    &format!("Initialized repository {repo_uuid}. Unlock state: Unlocked."),
                ),
                _ => Err(unexpected()),
            }
        }
        Command::Unlock {
            method,
            recovery_file,
        } => {
            let descriptor = cli
                .repo
                .as_deref()
                .map(|repo| RepositoryDescriptor::parse(repo, None))
                .transpose()
                .map_err(|error| CliError::Usage(error.to_string()))?;
            let method = unlock_method(method);
            let secret = match method {
                UnlockMethod::Yubikey => None,
                UnlockMethod::Biometric => None,
                UnlockMethod::Recovery => Some(if let Some(path) = recovery_file {
                    Zeroizing::new(std::fs::read_to_string(path)?)
                } else {
                    read_secret(cli.secret_stdin, "Recovery code: ")?
                }),
                UnlockMethod::Password => Some(read_secret(cli.secret_stdin, "Master password: ")?),
                UnlockMethod::Auto => {
                    let status = client
                        .request(&DaemonRequest::GetStatus)
                        .await
                        .map_err(protocol)?;
                    let biometric = matches!(
                        status,
                        DaemonResponse::Status(DaemonStatus {
                            biometric_enrolled: true,
                            lock_requires_human_credential: false,
                            ..
                        })
                    );
                    if biometric {
                        None
                    } else {
                        Some(read_secret(cli.secret_stdin, "Master password: ")?)
                    }
                }
            };
            let cloud = descriptor
                .as_ref()
                .map(|descriptor| cloud_secret(descriptor, cli.secret_stdin))
                .transpose()?
                .flatten();
            let response = client
                .request(&DaemonRequest::UnlockRepo {
                    descriptor,
                    method,
                    slot_id: None,
                    secret: secret.map(|secret| Secret::new(secret.to_string())),
                    cloud,
                })
                .await
                .map_err(protocol)?;
            match checked(response)? {
                DaemonResponse::Ok => {
                    output.emit(&serde_json::json!({"unlocked": true}), "Unlocked.")
                }
                _ => Err(unexpected()),
            }
        }
        Command::Lock { hard } => {
            checked(
                client
                    .request(&DaemonRequest::LockRepo { hard })
                    .await
                    .map_err(protocol)?,
            )?;
            output.emit(&serde_json::json!({"unlocked": false}), "Locked.")
        }
        Command::Status => match checked(
            client
                .request(&DaemonRequest::GetStatus)
                .await
                .map_err(protocol)?,
        )? {
            DaemonResponse::Status(status) => {
                let human = format_status(&status);
                output.emit(&status, &human)
            }
            _ => Err(unexpected()),
        },
        Command::Slot(command) => {
            slot_command(&mut client, command, &output, cli.secret_stdin).await
        }
        Command::Snapshot(command) => snapshot_command(&mut client, command, &output).await,
        Command::Restore {
            snapshot_id,
            target,
            include,
        } => {
            match checked(
                client
                    .request(&DaemonRequest::RestoreSnapshot {
                        snapshot_id,
                        target,
                        includes: include,
                    })
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::Restored { files } => output.emit(
                    &serde_json::json!({"files": files}),
                    &format!("Restored {files} files atomically."),
                ),
                _ => Err(unexpected()),
            }
        }
        Command::Stream {
            target,
            open,
            ttl_mins,
        } => {
            let (snapshot_id, virtual_path) = target.split_once(':').ok_or_else(|| {
                CliError::Usage("stream target must be <snapshot-id>:<virtual-path>".to_owned())
            })?;
            let response = client
                .request(&DaemonRequest::StartMediaStream {
                    snapshot_id: snapshot_id.to_owned(),
                    virtual_path: virtual_path.trim_start_matches('/').to_owned(),
                    ttl_minutes: ttl_mins,
                })
                .await
                .map_err(protocol)?;
            match checked(response)? {
                DaemonResponse::Stream(stream) => {
                    if let Some(open) = open {
                        open_player(open, &stream.url)?;
                    }
                    output.emit(&stream, &stream.url)
                }
                _ => Err(unexpected()),
            }
        }
        Command::Mount {
            snapshot_id,
            mountpoint,
            driver,
            metadata_only,
            foreground,
        } => {
            let mountpoint_for_unmount = mountpoint.clone();
            let response = checked(
                client
                    .request(&DaemonRequest::MountRepo {
                        snapshot_id,
                        mountpoint,
                        driver: match driver {
                            MountArg::Auto => MountDriver::Auto,
                            MountArg::Webdav => MountDriver::WebDav,
                            MountArg::Nfs3 => MountDriver::Nfs3,
                            MountArg::Fuse => MountDriver::Fuse,
                            MountArg::Winfsp => MountDriver::WinFsp,
                        },
                        hydration: if metadata_only {
                            MountHydrationMode::MetadataOnly
                        } else {
                            MountHydrationMode::SmartOnDemand
                        },
                        foreground,
                    })
                    .await
                    .map_err(protocol)?,
            )?;
            let result = match response {
                DaemonResponse::Mount(info) => {
                    let text = format!("Mounted {} at {}.", info.mountpoint.display(), info.url);
                    output.emit(&info, &text)
                }
                _ => Err(unexpected()),
            };
            if foreground {
                tokio::signal::ctrl_c().await?;
                checked(
                    client
                        .request(&DaemonRequest::UnmountRepo {
                            mountpoint: mountpoint_for_unmount,
                        })
                        .await
                        .map_err(protocol)?,
                )?;
            }
            result
        }
        Command::MountStatus => {
            match checked(
                client
                    .request(&DaemonRequest::ListMounts)
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::Mounts(mounts) => {
                    let human = mounts
                        .iter()
                        .map(|mount| {
                            format!(
                                "{}\t{:?}\t{:?}\t{}\t{}",
                                mount.id,
                                mount.driver,
                                mount.hydration,
                                mount.mountpoint.display(),
                                mount.url
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    output.emit(&mounts, &human)
                }
                _ => Err(unexpected()),
            }
        }
        Command::MountMode { id, mode } => {
            let hydration = match mode {
                MountModeArg::SmartOnDemand => MountHydrationMode::SmartOnDemand,
                MountModeArg::MetadataOnly => MountHydrationMode::MetadataOnly,
            };
            match checked(
                client
                    .request(&DaemonRequest::SetMountHydration { id, hydration })
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::Mount(info) => output.emit(&info, "Mount hydration updated."),
                _ => Err(unexpected()),
            }
        }
        Command::Unmount { mountpoint } => {
            checked(
                client
                    .request(&DaemonRequest::UnmountRepo { mountpoint })
                    .await
                    .map_err(protocol)?,
            )?;
            output.emit(&serde_json::json!({"mounted": false}), "Unmounted.")
        }
        Command::Compact {
            max_dead_ratio,
            nursery_only,
            purge_epoch,
            dry_run,
        } => {
            if !(0.0..=1.0).contains(&max_dead_ratio) {
                return Err(CliError::Usage(
                    "--max-dead-ratio must be between 0 and 1".to_owned(),
                ));
            }
            let milli = (max_dead_ratio * 1000.0).round() as u16;
            match checked(
                client
                    .request(&DaemonRequest::CompactPacks {
                        max_dead_ratio_milli: milli,
                        nursery_only,
                        purge_epoch,
                        dry_run,
                    })
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::Compacted(info) => output.emit(
                    &info,
                    &format!(
                        "Compaction candidates: {}. Rewritten: {}. Reclaimed: {}.",
                        info.candidate_packs, info.rewritten_packs, info.reclaimed_packs
                    ),
                ),
                _ => Err(unexpected()),
            }
        }
        Command::Verify {
            metadata_only,
            sample_pct,
            full,
        } => {
            let mode = if full {
                VerifyMode::Full
            } else if let Some(percent) = sample_pct {
                if !(1..=100).contains(&percent) {
                    return Err(CliError::Usage(
                        "--sample-pct must be between 1 and 100".to_owned(),
                    ));
                }
                VerifyMode::Sample(percent)
            } else {
                let _ = metadata_only;
                VerifyMode::MetadataOnly
            };
            match checked(
                client
                    .request(&DaemonRequest::VerifyRepo { mode })
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::Verified(info) => output.emit(
                    &info,
                    &format!(
                        "Verified {} snapshots, { } files, { } bytes.",
                        info.snapshots, info.files, info.bytes
                    ),
                ),
                _ => Err(unexpected()),
            }
        }
        Command::Shutdown => {
            checked(
                client
                    .request(&DaemonRequest::Shutdown)
                    .await
                    .map_err(protocol)?,
            )?;
            output.emit(
                &serde_json::json!({"shutdown": true}),
                "Daemon stopped and locked.",
            )
        }
    }
}

async fn slot_command(
    client: &mut DaemonClient,
    command: SlotCommand,
    output: &Output,
    stdin: bool,
) -> Result<(), CliError> {
    match command {
        SlotCommand::List => match checked(
            client
                .request(&DaemonRequest::ListSlots)
                .await
                .map_err(protocol)?,
        )? {
            DaemonResponse::Slots(slots) => {
                let human = slots
                    .iter()
                    .map(|slot| format!("{}\t{}\t{:?}", slot.id, slot.label, slot.kind))
                    .collect::<Vec<_>>()
                    .join("\n");
                output.emit(&slots, &human)
            }
            _ => Err(unexpected()),
        },
        SlotCommand::AddYubikey { label, require_pin } => {
            let human = human_proof(client, None, stdin).await?;
            match checked(client.request(&DaemonRequest::EnrollFido2Slot { label, require_pin, human }).await.map_err(protocol)?)? {
                DaemonResponse::SlotAdded { id } => output.emit(&serde_json::json!({"slot_id": id}), &format!("Enrolled security key as slot {id}. Enroll a separate off-site backup key too.")),
                _ => Err(unexpected()),
            }
        }
        SlotCommand::AddBiometric { label } => {
            let human = human_proof(client, None, stdin).await?;
            match checked(
                client
                    .request(&DaemonRequest::EnrollBiometricSlot { label, human })
                    .await
                    .map_err(protocol)?,
            )? {
                DaemonResponse::SlotAdded { id } => output.emit(
                    &serde_json::json!({"slot_id": id}),
                    &format!("Enrolled this device as slot {id}."),
                ),
                _ => Err(unexpected()),
            }
        }
        SlotCommand::AddRecovery { output: path } => {
            let human = human_proof(client, None, stdin).await?;
            match checked(client.request(&DaemonRequest::EnrollRecoverySlot { output: path, human }).await.map_err(protocol)?)? {
                DaemonResponse::SlotAdded { id } => output.emit(&serde_json::json!({"slot_id": id}), &format!("Created offline recovery slot {id}. Store the kit offline in two separate locations.")),
                _ => Err(unexpected()),
            }
        }
        SlotCommand::RotatePassword { advance_epoch } => {
            let slots = slots(client).await?;
            let slot = slots
                .iter()
                .find(|slot| slot.kind == SlotKind::MasterPassword)
                .ok_or_else(|| CliError::Usage("No master password slot is enrolled".to_owned()))?;
            let human = human_proof(client, Some(slot.id), stdin).await?;
            let new_password = read_new_secret(
                stdin,
                "New master password: ",
                "Confirm new master password: ",
            )?;
            checked(
                client
                    .request(&DaemonRequest::RotateMasterPassword {
                        slot_id: slot.id,
                        new_password: Secret::new(new_password.to_string()),
                        advance_epoch,
                        human,
                    })
                    .await
                    .map_err(protocol)?,
            )?;
            output.emit(
                &serde_json::json!({"rotated": true, "epoch_advanced": advance_epoch}),
                "Credential rotated. Existing packfiles were not re-encrypted.",
            )
        }
        SlotCommand::Revoke { slot } => {
            let slots = slots(client).await?;
            let target = resolve_slot(&slots, &slot)?;
            let human = human_proof(
                client,
                slots
                    .iter()
                    .filter(|candidate| candidate.id != target.id)
                    .find(|candidate| candidate.kind.is_human())
                    .map(|candidate| candidate.id),
                stdin,
            )
            .await?;
            checked(
                client
                    .request(&DaemonRequest::RevokeSlot {
                        slot_id: target.id,
                        human,
                    })
                    .await
                    .map_err(protocol)?,
            )?;
            output.emit(
                &serde_json::json!({"revoked": target.id}),
                &format!(
                    "Revoked slot {}. Existing packfiles were not re-encrypted.",
                    target.id
                ),
            )
        }
    }
}

async fn snapshot_command(
    client: &mut DaemonClient,
    command: SnapshotCommand,
    output: &Output,
) -> Result<(), CliError> {
    match command {
        SnapshotCommand::Create {
            sources,
            tag,
            exclude,
        } => {
            let progress = if std::io::stderr().is_terminal() {
                let bar = ProgressBar::new(0);
                bar.set_draw_target(ProgressDrawTarget::stderr());
                bar.set_style(
                    ProgressStyle::with_template("{msg} {pos}/{len}")
                        .map_err(|error| CliError::Usage(error.to_string()))?,
                );
                Some(bar)
            } else {
                None
            };
            let response = client
                .request_with_progress(
                    &DaemonRequest::CreateSnapshot {
                        sources,
                        tags: tag,
                        excludes: exclude,
                    },
                    |event| {
                        if let Some(bar) = &progress {
                            if let Some(total) = event.total {
                                bar.set_length(total);
                            }
                            bar.set_position(event.completed);
                            bar.set_message(event.phase);
                        }
                    },
                )
                .await
                .map_err(protocol)?;
            if let Some(bar) = &progress {
                bar.finish_and_clear();
            }
            match checked(response)? {
                DaemonResponse::SnapshotCreated(report) => output.emit(
                    &report,
                    &format!(
                        "Created snapshot {} with {} files and {} sealed packs.",
                        report.summary.id, report.summary.file_count, report.sealed_packs
                    ),
                ),
                _ => Err(unexpected()),
            }
        }
        SnapshotCommand::List { tag } => match checked(
            client
                .request(&DaemonRequest::ListSnapshots { tag })
                .await
                .map_err(protocol)?,
        )? {
            DaemonResponse::Snapshots(snapshots) => {
                let human = snapshots
                    .iter()
                    .map(|snapshot| {
                        format!(
                            "{}\t{}\t{} files\t{} bytes",
                            snapshot.id,
                            snapshot.created_unix,
                            snapshot.file_count,
                            snapshot.logical_bytes
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                output.emit(&snapshots, &human)
            }
            _ => Err(unexpected()),
        },
        SnapshotCommand::Inspect {
            snapshot_id,
            subpath,
        } => match checked(
            client
                .request(&DaemonRequest::InspectSnapshot { snapshot_id })
                .await
                .map_err(protocol)?,
        )? {
            DaemonResponse::Snapshot(manifest) => {
                let files = manifest
                    .entries
                    .iter()
                    .filter(|file| {
                        subpath.as_ref().is_none_or(|path| {
                            file.path == *path || file.path.starts_with(&format!("{path}/"))
                        })
                    })
                    .collect::<Vec<_>>();
                let human = files
                    .iter()
                    .map(|file| format!("{}\t{} bytes", file.path, file.size))
                    .collect::<Vec<_>>()
                    .join("\n");
                output.emit(
                    &serde_json::json!({"id": manifest.id_hex(), "files": files}),
                    &human,
                )
            }
            _ => Err(unexpected()),
        },
    }
}

async fn human_proof(
    client: &mut DaemonClient,
    preferred: Option<u8>,
    stdin: bool,
) -> Result<HumanProof, CliError> {
    let slots = slots(client).await?;
    let slot = preferred
        .and_then(|id| {
            slots
                .iter()
                .find(|slot| slot.id == id && slot.kind.is_human())
        })
        .or_else(|| {
            slots
                .iter()
                .find(|slot| slot.kind == SlotKind::MasterPassword)
        })
        .or_else(|| {
            slots
                .iter()
                .find(|slot| slot.kind == SlotKind::Fido2HmacSecret)
        })
        .ok_or_else(|| {
            CliError::Response(
                ErrorCode::HumanVerificationRequired,
                "A master password or security key is required for this change.".to_owned(),
            )
        })?;
    if slot.kind == SlotKind::MasterPassword {
        Ok(HumanProof {
            slot_id: slot.id,
            secret: Some(Secret::new(
                read_secret(stdin, "Confirm master password: ")?.to_string(),
            )),
        })
    } else {
        Ok(HumanProof {
            slot_id: slot.id,
            secret: None,
        })
    }
}

async fn slots(client: &mut DaemonClient) -> Result<Vec<SlotInfo>, CliError> {
    match checked(
        client
            .request(&DaemonRequest::ListSlots)
            .await
            .map_err(protocol)?,
    )? {
        DaemonResponse::Slots(slots) => Ok(slots),
        _ => Err(unexpected()),
    }
}

fn resolve_slot(slots: &[SlotInfo], value: &str) -> Result<SlotInfo, CliError> {
    if let Ok(id) = value.parse::<u8>() {
        return slots
            .iter()
            .find(|slot| slot.id == id)
            .cloned()
            .ok_or_else(|| CliError::Usage("Slot not found".to_owned()));
    }
    slots
        .iter()
        .find(|slot| slot.label.eq_ignore_ascii_case(value))
        .cloned()
        .ok_or_else(|| CliError::Usage("Slot not found".to_owned()))
}

fn cloud_secret(
    descriptor: &RepositoryDescriptor,
    stdin: bool,
) -> Result<Option<CloudSecret>, CliError> {
    if matches!(descriptor.location, RepositoryLocation::Local(_)) {
        return Ok(None);
    }
    let access = read_secret(stdin, "Cloud access key ID or username: ")?;
    let secret = read_secret(stdin, "Cloud secret key: ")?;
    Ok(Some(CloudSecret {
        access_id: Secret::new(access.to_string()),
        secret: Secret::new(secret.to_string()),
    }))
}

fn read_new_secret(
    stdin: bool,
    prompt: &str,
    confirmation: &str,
) -> Result<Zeroizing<String>, CliError> {
    let first = read_secret(stdin, prompt)?;
    if first.is_empty() {
        return Err(CliError::Usage("Secret cannot be empty".to_owned()));
    }
    if !stdin {
        let second = read_secret(false, confirmation)?;
        if first != second {
            return Err(CliError::Usage(
                "Password confirmation did not match".to_owned(),
            ));
        }
    }
    Ok(first)
}

fn read_secret(stdin_pipe: bool, prompt: &str) -> Result<Zeroizing<String>, CliError> {
    let mut value = if stdin_pipe {
        let mut value = Zeroizing::new(String::new());
        std::io::stdin().read_line(&mut value)?;
        value
    } else {
        Zeroizing::new(rpassword::prompt_password(prompt).map_err(|error| {
            CliError::Usage(format!("Could not read secret from the terminal: {error}"))
        })?)
    };
    value.retain(|character| !matches!(character, '\t' | '\r' | '\n'));
    Ok(value)
}

fn checked(response: DaemonResponse) -> Result<DaemonResponse, CliError> {
    if let DaemonResponse::Error { code, message } = response {
        let guidance = match code {
            ErrorCode::AuthenticationFailed | ErrorCode::Locked => "Unlock failed. Check the selected repository and credential, then try again.".to_owned(),
            ErrorCode::HumanVerificationRequired => "Confirm a master password or registered security key before changing security settings.".to_owned(),
            ErrorCode::Integrity => "Dolmen could not verify encrypted data. Restore from an immutable copy and run verify again.".to_owned(),
            _ => message,
        };
        return Err(CliError::Response(code, guidance));
    }
    Ok(response)
}

fn protocol(error: DaemonError) -> CliError {
    CliError::Transport(format!("Could not communicate with dolmend: {error}"))
}

fn unexpected() -> CliError {
    CliError::Transport("dolmend returned an unexpected response".to_owned())
}

fn exit_code(error: &CliError) -> i32 {
    match error {
        CliError::Usage(_) => 2,
        CliError::Response(code, _) => match code {
            ErrorCode::AuthenticationFailed | ErrorCode::Locked => 3,
            ErrorCode::HumanVerificationRequired => 4,
            ErrorCode::Transport | ErrorCode::Unavailable | ErrorCode::Shutdown => 5,
            ErrorCode::Integrity => 6,
            ErrorCode::InvalidRequest => 2,
        },
        CliError::Transport(_) | CliError::Io(_) => 5,
    }
}

struct Output {
    json: bool,
}

impl Output {
    fn emit<T: Serialize>(&self, value: &T, human: &str) -> Result<(), CliError> {
        let encoded = if self.json {
            serde_json::to_string_pretty(value)
                .map_err(|error| CliError::Transport(error.to_string()))?
        } else {
            human.to_owned()
        };
        writeln!(std::io::stdout().lock(), "{encoded}")?;
        Ok(())
    }
}

fn format_status(status: &DaemonStatus) -> String {
    let state = if status.unlocked {
        "Unlocked"
    } else {
        "Locked"
    };
    let repository = status
        .repository
        .as_ref()
        .map(|repository| format_home(&repository.descriptor))
        .unwrap_or_else(|| "No repository selected".to_owned());
    format!(
        "{state}\nRepository: {repository}\nActive epoch: {}\nIdle auto-lock: {} seconds\nActive streams: {}\nActive mounts: {}",
        status
            .active_epoch
            .map_or_else(|| "-".to_owned(), |epoch| epoch.to_string()),
        status
            .idle_auto_lock_seconds
            .map_or_else(|| "-".to_owned(), |seconds| seconds.to_string()),
        status.active_streams,
        status.active_mounts,
    )
}

fn format_home(path: &str) -> String {
    let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) else {
        return path.to_owned();
    };
    let home = home.to_string_lossy().into_owned();
    if path == home {
        return "~".to_owned();
    }
    let separator = if home.ends_with('/') || home.ends_with('\\') {
        ""
    } else {
        std::path::MAIN_SEPARATOR_STR
    };
    let prefix = format!("{home}{separator}");
    path.strip_prefix(&prefix)
        .map(|suffix| format!("~/{suffix}"))
        .unwrap_or_else(|| path.to_owned())
}

fn storage_profile(value: ProfileArg) -> StorageProfile {
    match value {
        ProfileArg::SyncFolder => StorageProfile::SyncFolder,
        ProfileArg::ObjectStore => StorageProfile::ObjectStore,
    }
}

fn unlock_method(value: UnlockMethodArg) -> UnlockMethod {
    match value {
        UnlockMethodArg::Auto => UnlockMethod::Auto,
        UnlockMethodArg::Password => UnlockMethod::Password,
        UnlockMethodArg::Yubikey => UnlockMethod::Yubikey,
        UnlockMethodArg::Biometric => UnlockMethod::Biometric,
        UnlockMethodArg::Recovery => UnlockMethod::Recovery,
    }
}

fn open_player(open: OpenArg, url: &str) -> Result<(), CliError> {
    validate_loopback_url(url)?;
    let mut command = match open {
        OpenArg::Vlc => std::process::Command::new("vlc"),
        OpenArg::Iina => std::process::Command::new("iina"),
        OpenArg::Mpv => std::process::Command::new("mpv"),
        OpenArg::Default => default_opener()?,
    };
    command
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    drop(command.spawn()?);
    Ok(())
}

fn validate_loopback_url(url: &str) -> Result<(), CliError> {
    let remainder = url
        .strip_prefix("http://127.0.0.1:")
        .ok_or_else(|| CliError::Usage("Only loopback media URLs can be opened".to_owned()))?;
    let (port, path) = remainder
        .split_once('/')
        .ok_or_else(|| CliError::Usage("Media URL is missing its capability path".to_owned()))?;
    port.parse::<u16>()
        .map_err(|_| CliError::Usage("Media URL has an invalid port".to_owned()))?;
    if path.is_empty()
        || path.chars().any(char::is_whitespace)
        || (!path.starts_with("stream/") && !path.starts_with("dav/"))
    {
        return Err(CliError::Usage("Media URL has an invalid path".to_owned()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn default_opener() -> Result<std::process::Command, CliError> {
    Ok(std::process::Command::new("open"))
}

#[cfg(target_os = "windows")]
fn default_opener() -> Result<std::process::Command, CliError> {
    let mut command = std::process::Command::new("rundll32");
    command.arg("url.dll,FileProtocolHandler");
    Ok(command)
}

#[cfg(target_os = "linux")]
fn default_opener() -> Result<std::process::Command, CliError> {
    Ok(std::process::Command::new("xdg-open"))
}
