//! Local anti-rollback state persisted as KDL.

use crate::error::{Error, Result};
use crate::hash::{sha256_from_hex, sha256_hex};
use crate::metadata::Release;
use kdl::{KdlDocument, KdlNode, KdlValue};
use std::fs;
use std::path::Path;

/// Highest signed sequence accepted by this client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenState {
    /// Last accepted BEP 44 sequence number.
    pub seq: i64,
    /// Version string from that release.
    pub version: String,
    /// SHA-256 of that release.
    pub sha256: [u8; 32],
}

/// Load previously accepted release state.
///
/// # Errors
///
/// Returns [`Error::Config`] when the state file is malformed.
pub fn load_state(path: impl AsRef<Path>) -> Result<Option<SeenState>> {
    let path = path.as_ref();
    crate::fsutil::reject_symlink(path)?;
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let text = crate::fsutil::read_control_file(path)?;
    let doc: KdlDocument = text
        .parse()
        .map_err(|err| Error::Config(format!("invalid state KDL: {err}")))?;
    let node = doc
        .get("seen")
        .ok_or_else(|| Error::Config("state file missing seen node".into()))?;
    let seq = node
        .get("seq")
        .and_then(KdlValue::as_integer)
        .ok_or_else(|| Error::Config("state file missing seq".into()))?;
    let seq = i64::try_from(seq).map_err(|_| Error::Config("state seq out of range".into()))?;
    if seq < 1 {
        return Err(Error::Config("state seq must be positive".into()));
    }
    let version = node
        .get("version")
        .and_then(KdlValue::as_string)
        .ok_or_else(|| Error::Config("state file missing version".into()))?
        .to_owned();
    let sha = node
        .get("sha256")
        .and_then(KdlValue::as_string)
        .ok_or_else(|| Error::Config("state file missing sha256".into()))?;
    Ok(Some(SeenState {
        seq,
        version,
        sha256: sha256_from_hex(sha)?,
    }))
}

/// Persist the accepted release so later checks can reject rollbacks.
///
/// # Errors
///
/// Returns [`Error::Io`] when the state file cannot be written.
pub fn save_state(path: impl AsRef<Path>, release: &Release) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut doc = KdlDocument::new();
    let mut node = KdlNode::new("seen");
    node.insert("seq", i128::from(release.seq));
    node.insert("version", release.version.as_str());
    node.insert("sha256", sha256_hex(&release.sha256).as_str());
    doc.nodes_mut().push(node);
    crate::fsutil::atomic_write(path, doc.to_string().as_bytes())?;
    Ok(())
}

/// Reject a DHT record whose sequence is older than local state.
///
/// Equal sequence numbers are accepted only when the digest and version match,
/// which covers republished copies of the same release.
///
/// # Errors
///
/// Returns [`Error::Rollback`] or [`Error::Verify`] on downgrade or equivocation.
pub fn enforce_rollback(state: Option<&SeenState>, release: &Release) -> Result<()> {
    let Some(state) = state else {
        return Ok(());
    };
    if release.seq < state.seq {
        return Err(Error::Rollback {
            seen: state.seq,
            received: release.seq,
        });
    }
    if release.seq == state.seq
        && (release.sha256 != state.sha256 || release.version != state.version)
    {
        return Err(Error::Verify(
            "DHT returned a different artifact for an already accepted sequence".into(),
        ));
    }
    Ok(())
}
