// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::path::{Path, PathBuf};

use dolmen_storage::canonical_source;
use zeroize::Zeroizing;

use crate::error::{DaemonError, Result};

pub const MAX_IPC_FRAME: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RuntimePaths {
    pub directory: PathBuf,
    pub endpoint: String,
    pub cookie: PathBuf,
}

impl RuntimePaths {
    pub fn current() -> Result<Self> {
        #[cfg(unix)]
        {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/run"))
                })
                .ok_or(DaemonError::Protocol)?;
            let directory = base.join("dolmen");
            create_runtime_dir(&directory)?;
            let endpoint = directory
                .join("dolmend.sock")
                .to_string_lossy()
                .into_owned();
            Ok(Self {
                cookie: directory.join("ipc.cookie"),
                directory,
                endpoint,
            })
        }
        #[cfg(windows)]
        {
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .ok_or(DaemonError::Protocol)?;
            let directory = base.join("Dolmen").join("run");
            create_runtime_dir(&directory)?;
            let canonical = std::fs::canonicalize(&directory)?;
            let digest = blake3::hash(canonical.to_string_lossy().as_bytes()).to_hex();
            let shard = digest.as_str().get(..16).ok_or(DaemonError::Protocol)?;
            Ok(Self {
                cookie: directory.join("ipc.cookie"),
                directory,
                endpoint: format!(r"\\.\pipe\dolmen-{shard}"),
            })
        }
    }

    pub fn cache_directory() -> Result<PathBuf> {
        #[cfg(target_os = "macos")]
        let directory = std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|home| home.join("Library").join("Caches").join("Dolmen"))
            .ok_or(DaemonError::Transport)?;
        #[cfg(all(unix, not(target_os = "macos")))]
        let directory = std::env::var_os("XDG_CACHE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
            .map(|base| base.join("dolmen"))
            .ok_or(DaemonError::Transport)?;
        #[cfg(windows)]
        let directory = std::env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .map(|base| base.join("Dolmen").join("cache"))
            .ok_or(DaemonError::Transport)?;
        create_runtime_dir(&directory).map_err(|_| DaemonError::Transport)?;
        Ok(directory)
    }

    pub fn read_cookie(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.cookie.exists() {
            let mut cookie = Zeroizing::new(vec![0_u8; 32]);
            getrandom::fill(&mut cookie)?;
            write_cookie(&self.cookie, &cookie)?;
            return Ok(cookie);
        }
        canonical_source(&self.cookie).map_err(|_| DaemonError::Protocol)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let metadata = std::fs::metadata(&self.cookie)?;
            if metadata.permissions().mode() & 0o777 != 0o600
                || metadata.uid() != std::fs::metadata(&self.directory)?.uid()
            {
                return Err(DaemonError::Protocol);
            }
        }
        let cookie = Zeroizing::new(std::fs::read(&self.cookie)?);
        if cookie.len() != 32 {
            return Err(DaemonError::Protocol);
        }
        Ok(cookie)
    }

    pub fn owner_matches(&self, uid: u32) -> Result<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(std::fs::metadata(&self.directory)?.uid() == uid)
        }
        #[cfg(windows)]
        {
            let _ = uid;
            Ok(true)
        }
    }
}

fn create_runtime_dir(path: &Path) -> Result<()> {
    if path.exists() {
        canonical_source(path).map_err(|_| DaemonError::Protocol)?;
    }
    std::fs::create_dir_all(path)?;
    canonical_source(path).map_err(|_| DaemonError::Protocol)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_cookie(path: &Path, cookie: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(path)?;
    file.write_all(cookie)?;
    file.sync_all()?;
    Ok(())
}
