//! Atomic filesystem helpers for keys, state, and verified artifacts.

use crate::error::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

/// Maximum size accepted for KDL control files such as config, state, and checkpoints.
pub const MAX_CONTROL_FILE_BYTES: u64 = 64 * 1024;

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
    replace_file(&tmp, path)?;
    sync_parent(path)?;
    Ok(())
}

/// Replace `dest` with `src` after both paths have been checked.
///
/// # Errors
///
/// Returns [`Error::Path`] when either path is a symlink or directory, or [`Error::Io`]
/// when the rename cannot complete.
pub fn replace_file(src: &Path, dest: &Path) -> Result<()> {
    reject_symlink(src)?;
    reject_non_file_dest(dest)?;
    let rename_err = match fs::rename(src, dest) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    reject_symlink(src)?;
    match fs::symlink_metadata(src) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) | Err(_) => return Err(rename_err.into()),
    }
    reject_non_file_dest(dest)?;
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_file() => fs::remove_file(dest)?,
        Ok(_) => return Err(Error::Path(dest.to_path_buf())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    fs::rename(src, dest)?;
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
    reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(Error::Path(path.to_path_buf())),
        Ok(meta) => {
            reject_shared_inode(path, &meta)?;
            let file = open_append(path)?;
            finish_open_unshared(file, path)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => create_download_file(path),
        Err(err) => Err(err.into()),
    }
}

/// Open a regular file for reading without following a symlink.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` is a symlink or not a regular file, or [`Error::Io`]
/// when the file cannot be opened.
pub fn open_read_regular(path: &Path) -> Result<File> {
    reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(Error::Path(path.to_path_buf())),
        Ok(_) => {
            let mut options = OpenOptions::new();
            options.read(true);
            apply_file_flags(&mut options);
            finish_open(options.open(path)?, path)
        }
        Err(err) => Err(err.into()),
    }
}

/// Open a small regular file without following a symlink.
///
/// # Errors
///
/// Returns [`Error::Path`], [`Error::Config`], or [`Error::Io`].
pub fn open_limited(path: &Path, max_bytes: u64) -> Result<File> {
    let file = open_read_regular(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::Path(path.to_path_buf()));
    }
    if meta.len() > max_bytes {
        return Err(Error::Config(format!(
            "{} exceeds {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(file)
}

/// Read a control file after rejecting symlinks and oversized content.
///
/// # Errors
///
/// Returns [`Error::Path`], [`Error::Config`], or [`Error::Io`].
pub fn read_control_file(path: &Path) -> Result<String> {
    let file = open_limited(path, MAX_CONTROL_FILE_BYTES)?;
    read_capped_string(file, path, MAX_CONTROL_FILE_BYTES)
}

/// Read at most `max_bytes` from `file`, rejecting growth past that cap.
///
/// # Errors
///
/// Returns [`Error::Config`] or [`Error::Io`].
pub(crate) fn read_capped(mut file: File, path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let limit = max_bytes.saturating_add(1);
    Read::by_ref(&mut file)
        .take(limit)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(Error::Config(format!(
            "{} exceeds {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn read_capped_string(file: File, path: &Path, max_bytes: u64) -> Result<String> {
    let bytes = read_capped(file, path, max_bytes)?;
    String::from_utf8(bytes)
        .map_err(|_| Error::Config(format!("{} is not valid UTF-8", path.display())))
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
    apply_file_flags(&mut options);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    finish_open_unshared(options.open(path)?, path)
}

fn open_append(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.append(true);
    apply_file_flags(&mut options);
    options.open(path).map_err(Into::into)
}

fn open_write(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true);
    apply_file_flags(&mut options);
    options.open(path).map_err(Into::into)
}

fn apply_file_flags(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = options;
}

fn apply_dir_flags(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = options;
}

fn finish_open(file: File, path: &Path) -> Result<File> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::Path(path.to_path_buf()));
    }
    Ok(file)
}

fn finish_open_unshared(file: File, path: &Path) -> Result<File> {
    let file = finish_open(file, path)?;
    reject_shared_inode(path, &file.metadata()?)?;
    Ok(file)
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
        Ok(meta) => {
            reject_shared_inode(path, &meta)?;
            let file = finish_open_unshared(open_write(path)?, path)?;
            file.set_len(len)?;
            file.sync_all()?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

/// Reject a regular file that shares its inode with another directory entry.
///
/// # Errors
///
/// Returns [`Error::Path`] when the file has more than one hard link.
pub fn reject_shared_inode(path: &Path, meta: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(Error::Path(path.to_path_buf()));
        }
    }
    let _ = (path, meta);
    Ok(())
}

/// Restrict an existing regular file to owner-only permissions without following a symlink.
///
/// # Errors
///
/// Returns [`Error::Path`] or [`Error::Io`] when the file cannot be opened or chmodded.
pub fn restrict_owner_only(path: &Path) -> Result<()> {
    let file = open_read_regular(path)?;
    reject_shared_inode(path, &file.metadata()?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    let _ = file;
    Ok(())
}

/// Reject a destination that is a symlink or not a regular file.
///
/// # Errors
///
/// Returns [`Error::Path`] when `path` exists and is not a regular file.
pub fn reject_non_file_dest(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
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
    open_read_regular(path)?.sync_all()?;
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
        open_directory(parent)?.sync_all()?;
    }
    Ok(())
}

fn open_directory(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    apply_dir_flags(&mut options);
    let file = options.open(path)?;
    if !file.metadata()?.is_dir() {
        return Err(Error::Path(path.to_path_buf()));
    }
    Ok(file)
}
