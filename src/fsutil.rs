//! Atomic filesystem helpers for keys, state, and verified artifacts.

use crate::error::Result;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

/// Write `bytes` to `path` by replacing it with a synced temporary file.
///
/// # Errors
///
/// Returns [`crate::Error::Io`] when the file cannot be written or renamed.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = sibling_temp(path);
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    sync_parent(path)?;
    Ok(())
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
