//! Atomic filesystem helpers for keys, state, and verified artifacts.

use crate::error::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Write `bytes` to `path` by replacing it with a synced temporary file.
///
/// # Errors
///
/// Returns [`crate::Error::Io`] when the file cannot be written or renamed.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    reject_symlink(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = sibling_temp(path);
    {
        let mut file = create_new_file(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    sync_parent(path)?;
    Ok(())
}

/// Create a new file for writing, refusing to follow a symlink at `path`.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink or directory, or [`Error::Io`]
/// when the file cannot be created.
pub fn create_new_file(path: &Path) -> Result<File> {
    create_exclusive_file(path, true)
}

/// Create a download partial with exclusive create and default permissions.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink or directory, or [`Error::Io`]
/// when the file cannot be created.
pub fn create_download_file(path: &Path) -> Result<File> {
    create_exclusive_file(path, false)
}

/// Open an existing partial for append, or create it when missing.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink or directory, or [`Error::Io`]
/// when the file cannot be opened.
pub fn open_partial_append(path: &Path) -> Result<File> {
    crate::fsutil::reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(Error::Path(path.to_path_buf())),
        Ok(_) => OpenOptions::new()
            .append(true)
            .open(path)
            .map_err(Into::into),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => create_download_file(path),
        Err(err) => Err(err.into()),
    }
}

fn create_exclusive_file(path: &Path, private: bool) -> Result<File> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(Error::Path(path.to_path_buf()));
        }
        Ok(_) => fs::remove_file(path)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(options.open(path)?)
}

/// Truncate a partial download to the last checkpointed length.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink or directory, or [`Error::Io`]
/// when the file cannot be truncated.
pub fn truncate_partial(path: &Path, len: u64) -> Result<()> {
    reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(Error::Path(path.to_path_buf())),
        Ok(_) => {
            let file = OpenOptions::new().write(true).open(path)?;
            file.set_len(len)?;
            file.sync_all()?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Reject a destination that is a symlink or a directory.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` exists and is not a regular file.
pub fn reject_non_file_dest(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || meta.is_dir() => {
            Err(Error::Path(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Reject an existing symlink so later writes cannot escape the intended path.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink.
pub fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Error::Path(path.to_path_buf())),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Flush a file and its parent directory after a verified rename.
///
/// # Errors
///
/// Returns [`crate::Error::Io`] when the path cannot be synced.
pub fn sync_path(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    sync_parent(path)?;
    Ok(())
}

fn sibling_temp(path: &Path) -> std::path::PathBuf {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".syncbox-tmp");
    std::path::PathBuf::from(tmp)
}

fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}
