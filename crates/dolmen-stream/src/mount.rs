// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::path::{Path, PathBuf};

#[cfg(unix)]
use dolmen_storage::canonical_restore_root;

use crate::error::Result;
#[cfg(any(windows, target_os = "macos"))]
use crate::error::StreamError;

pub struct OsMount {
    target: PathBuf,
    kind: OsMountKind,
}

enum OsMountKind {
    #[cfg(windows)]
    WindowsDrive,
    #[cfg(target_os = "macos")]
    UnixDirectory,
    #[cfg(target_os = "linux")]
    Gio,
}

impl Drop for OsMount {
    fn drop(&mut self) {
        match self.kind {
            #[cfg(windows)]
            OsMountKind::WindowsDrive => {
                #[cfg(windows)]
                {
                    let _ = std::process::Command::new("net")
                        .arg("use")
                        .arg(&self.target)
                        .args(["/delete", "/y"])
                        .status();
                }
            }
            #[cfg(target_os = "macos")]
            OsMountKind::UnixDirectory => {
                #[cfg(unix)]
                {
                    let _ = std::process::Command::new("umount")
                        .arg(&self.target)
                        .status();
                }
            }
            #[cfg(target_os = "linux")]
            OsMountKind::Gio => {
                #[cfg(target_os = "linux")]
                {
                    let _ = std::process::Command::new("gio")
                        .arg("mount")
                        .arg("-u")
                        .arg(&self.target)
                        .status();
                }
            }
        }
    }
}

pub fn mount_webdav_os(target: &Path, url: &str) -> Result<Option<OsMount>> {
    #[cfg(windows)]
    {
        let target_text = target
            .to_str()
            .ok_or(StreamError::InvalidRequest)?
            .to_owned();
        let valid_drive = target_text.len() == 2
            && target_text
                .chars()
                .next()
                .is_some_and(|letter| letter.is_ascii_alphabetic())
            && target_text.ends_with(':');
        let valid_unc = target_text.starts_with(r"\\");
        if !valid_drive && !valid_unc {
            return Err(StreamError::InvalidRequest);
        }
        let status = std::process::Command::new("net")
            .arg("use")
            .arg(target)
            .arg(url)
            .args(["/persistent:no"])
            .status();
        match status {
            Ok(status) if status.success() => {
                return Ok(Some(OsMount {
                    target: target.to_owned(),
                    kind: OsMountKind::WindowsDrive,
                }));
            }
            _ => return Err(StreamError::Unsupported),
        }
    }
    #[cfg(target_os = "macos")]
    {
        let target = canonical_restore_root(target).map_err(|_| StreamError::InvalidRequest)?;
        let status = std::process::Command::new("mount_webdav")
            .arg("-S")
            .arg(url)
            .arg(&target)
            .status()?;
        if !status.success() {
            return Err(StreamError::Unsupported);
        }
        Ok(Some(OsMount {
            target,
            kind: OsMountKind::UnixDirectory,
        }))
    }
    #[cfg(target_os = "linux")]
    {
        let target = canonical_restore_root(target).map_err(|_| StreamError::InvalidRequest)?;
        let endpoint = url.replacen("http://", "dav://", 1);
        let mounted = std::process::Command::new("gio")
            .arg("mount")
            .arg(&endpoint)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if mounted {
            return Ok(Some(OsMount {
                target,
                kind: OsMountKind::Gio,
            }));
        }
    }
    #[cfg(target_os = "linux")]
    {
        Ok(None)
    }
}
