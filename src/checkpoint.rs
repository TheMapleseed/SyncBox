//! Download checkpoints so an interrupted HTTP/3 transfer can resume.

use crate::error::{Error, Result};
use crate::hash::{sha256_from_hex, sha256_hex};
use crate::metadata::Release;
use kdl::{KdlDocument, KdlNode, KdlValue};
use std::fs;
use std::path::{Path, PathBuf};

/// Bytes already stored for a signed release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadCheckpoint {
    /// Signed sequence number of the release being fetched.
    pub seq: i64,
    /// Signed SHA-256 of the complete artifact.
    pub sha256: [u8; 32],
    /// Signed size of the complete artifact.
    pub size: u64,
    /// Bytes already written to the partial file.
    pub written: u64,
}

/// Path of the checkpoint file for a download destination.
#[must_use]
pub fn checkpoint_path(dest: &Path) -> PathBuf {
    let mut path = dest.as_os_str().to_os_string();
    path.push(".syncbox-checkpoint.kdl");
    PathBuf::from(path)
}

/// Load a checkpoint when it still matches the signed release.
///
/// # Errors
///
/// Returns [`Error::Config`] when the checkpoint file is malformed.
pub fn load_checkpoint(dest: &Path, release: &Release) -> Result<Option<DownloadCheckpoint>> {
    let path = checkpoint_path(dest);
    crate::fsutil::reject_symlink(&path)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let text = crate::fsutil::read_control_file(&path)?;
    let doc: KdlDocument = text
        .parse()
        .map_err(|err| Error::Config(format!("invalid checkpoint KDL: {err}")))?;
    let node = doc
        .get("checkpoint")
        .ok_or_else(|| Error::Config("checkpoint file missing checkpoint node".into()))?;
    let seq = required_i64(node, "seq")?;
    let size = required_u64(node, "size")?;
    let written = required_u64(node, "written")?;
    let sha = node
        .get("sha256")
        .and_then(KdlValue::as_string)
        .ok_or_else(|| Error::Config("checkpoint missing sha256".into()))?;
    let checkpoint = DownloadCheckpoint {
        seq,
        sha256: sha256_from_hex(sha)?,
        size,
        written,
    };
    if checkpoint.seq != release.seq
        || checkpoint.sha256 != release.sha256
        || checkpoint.size != release.size
        || checkpoint.written > checkpoint.size
    {
        return Ok(None);
    }
    Ok(Some(checkpoint))
}

/// Persist how many verified prefix bytes are already on disk.
///
/// # Errors
///
/// Returns [`Error::Io`] when the checkpoint cannot be written.
pub fn save_checkpoint(dest: &Path, release: &Release, written: u64) -> Result<()> {
    let mut doc = KdlDocument::new();
    let mut node = KdlNode::new("checkpoint");
    node.insert("seq", i128::from(release.seq));
    node.insert("sha256", sha256_hex(&release.sha256).as_str());
    node.insert("size", i128::from(release.size));
    node.insert("written", i128::from(written));
    doc.nodes_mut().push(node);
    crate::fsutil::atomic_write(&checkpoint_path(dest), doc.to_string().as_bytes())
}

/// Remove the checkpoint after a completed or discarded download.
pub fn clear_checkpoint(dest: &Path) {
    let _ = fs::remove_file(checkpoint_path(dest));
}

fn required_i64(node: &KdlNode, key: &str) -> Result<i64> {
    let value = node
        .get(key)
        .and_then(KdlValue::as_integer)
        .ok_or_else(|| Error::Config(format!("checkpoint missing {key}")))?;
    i64::try_from(value).map_err(|_| Error::Config(format!("checkpoint {key} out of range")))
}

fn required_u64(node: &KdlNode, key: &str) -> Result<u64> {
    let value = required_i64(node, key)?;
    u64::try_from(value)
        .map_err(|_| Error::Config(format!("checkpoint {key} must be non-negative")))
}
