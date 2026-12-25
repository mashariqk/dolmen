// SPDX-License-Identifier: Apache-2.0 AND LicenseRef-MITNC-1.1
// Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE

use std::path::{Component, Path, PathBuf};

use crate::error::{Result, StorageError};

pub fn canonical_source(path: &Path) -> Result<PathBuf> {
    validate_raw(path)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(StorageError::PathIsolation);
    }
    let canonical = std::fs::canonicalize(path)?;
    validate_canonical(&canonical)?;
    Ok(canonical)
}

pub fn canonical_restore_root(path: &Path) -> Result<PathBuf> {
    validate_raw(path)?;
    if path.exists() {
        let metadata = std::fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(StorageError::PathIsolation);
        }
    } else {
        create_private_dir_all(path)?;
    }
    let canonical = std::fs::canonicalize(path)?;
    validate_canonical(&canonical)?;
    Ok(canonical)
}

pub fn safe_virtual_path(path: &str) -> Result<PathBuf> {
    let candidate = Path::new(path);
    let mut output = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(value) => output.push(value),
            _ => return Err(StorageError::PathIsolation),
        }
    }
    if output.as_os_str().is_empty() {
        return Err(StorageError::PathIsolation);
    }
    validate_raw(&output)?;
    Ok(output)
}

pub fn validate_raw(path: &Path) -> Result<()> {
    for component in path.components() {
        if let Component::Normal(value) = component {
            let text = value.to_string_lossy();
            if text == ".dolmen-staging"
                || text.ends_with(".sock")
                || text.ends_with(".key")
                || is_sqlite_sidecar(&text)
            {
                return Err(StorageError::PathIsolation);
            }
        }
    }
    #[cfg(unix)]
    if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
        return Err(StorageError::PathIsolation);
    }
    Ok(())
}

pub fn validate_canonical(path: &Path) -> Result<()> {
    validate_raw(path)
}

pub fn create_private_dir_all(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn atomic_secret_write(path: &Path, bytes: &[u8]) -> Result<()> {
    validate_raw(path)?;
    let parent = path.parent().ok_or(StorageError::PathIsolation)?;
    if !parent.exists() {
        create_private_dir_all(parent)?;
    }
    validate_canonical(&std::fs::canonicalize(parent)?)?;
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(StorageError::PathIsolation);
    }
    let unique = dolmen_format::encode_hex(&dolmen_format::random_id()?);
    let temporary = path.with_extension(format!("dolmen-tmp-{unique}"));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        use std::io::Write;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        replace_file(&temporary, path, &unique)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn replace_file(temporary: &Path, destination: &Path, unique: &str) -> Result<()> {
    if !destination.exists() {
        std::fs::rename(temporary, destination)?;
        return Ok(());
    }
    if !std::fs::metadata(destination)?.is_file() {
        return Err(StorageError::PathIsolation);
    }
    let backup = destination.with_extension(format!("dolmen-backup-{unique}"));
    std::fs::rename(destination, &backup)?;
    if let Err(error) = std::fs::rename(temporary, destination) {
        let _ = std::fs::rename(&backup, destination);
        return Err(error.into());
    }
    std::fs::remove_file(backup)?;
    Ok(())
}

fn is_sqlite_sidecar(name: &str) -> bool {
    name.ends_with(".db-wal")
        || name.ends_with(".db-shm")
        || name.ends_with(".sqlite-wal")
        || name.ends_with(".sqlite-shm")
}
