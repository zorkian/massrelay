//! The durable record of a handed-over install that may disrupt access.
//!
//! Before the finishing process changes the service's registration it writes, durably, what
//! it is about to replace ([`Intent`]), and it holds the [`Lease`] for as long as it runs. The
//! record is removed only once the new service, or the previous one put back, is verified.
//! A record without a live holder of the lease is an install that ended part way: its process
//! was killed, or the machine restarted. `installer::recover` then puts the previous
//! registration back. The record names no secret: the account's password stays with Windows.

use std::{
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

use crate::background_service as service;

const INTENT: &str = "install-intent.json";
const LEASE: &str = "install-intent.lock";
const FORMAT: &str = "massrelay-install-intent/1";

/// What a handed-over install is about to replace, and how its result is to be verified.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Intent {
    format: String,
    /// The release that wrote this, which is the one that can act on it.
    version: String,
    /// The registration found and the one to be written, as the platform records them.
    pub saved: service::Saved,
    /// The peers that reached the device before anything was changed.
    pub peers: crate::update::Access,
}

impl Intent {
    pub(crate) fn new(saved: service::Saved, peers: crate::update::Access) -> Self {
        Self {
            format: FORMAT.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            saved,
            peers,
        }
    }

    /// Bind the registration the caller recorded to the independently armed worker.
    pub(crate) fn digest(&self) -> Result<String> {
        use sha2::{Digest as _, Sha256};

        Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(self)?)))
    }
}

/// Held by the one process that may change or restore the registration for an intent. The
/// operating system lets go of it when that process ends in any way, a restart included.
pub(crate) struct Lease(#[allow(dead_code)] File);

/// Take the lease of the profile in `state_dir`, or `None` if a live process holds it.
pub(crate) fn lease(state_dir: &Path) -> Result<Option<Lease>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_dir.join(LEASE))
        .context("open the install lease")?;
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(Lease(file))),
        Err(error) if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Ok(None)
        }
        Err(error) => Err(error).context("take the install lease"),
    }
}

/// Read the witness list for a service starting during an install.
pub(crate) fn startup_access(state_dir: &Path) -> Option<crate::update::Access> {
    let intent: Intent = crate::storage::load(state_dir, INTENT).ok()?;
    (intent.format == FORMAT).then_some(intent.peers)
}

/// Whether an install's record is waiting to be finished or undone.
pub(crate) fn pending(state_dir: &Path) -> Result<bool> {
    Ok(state_dir.join(INTENT).try_exists()?)
}

/// The record, read under the lease.
pub(crate) fn load(state_dir: &Path, _lease: &Lease) -> Result<Option<Intent>> {
    if !pending(state_dir)? {
        return Ok(None);
    }
    let intent: Intent = crate::storage::load(state_dir, INTENT)?;
    ensure!(
        intent.format == FORMAT,
        "{} was written by another version of massrelay ({}); it was left as it is",
        state_dir.join(INTENT).display(),
        crate::visible(&intent.version)
    );
    Ok(Some(intent))
}

/// Write the record so that it survives a crash, or fail, before anything is changed.
pub(crate) fn record(state_dir: &Path, _lease: &Lease, intent: &Intent) -> Result<()> {
    crate::storage::save_control_marker(state_dir, INTENT, intent)
        .context("record the install durably before changing the service")
}

/// Remove the record, durably: what it described is settled.
pub(crate) fn clear(state_dir: &Path, _lease: &Lease) -> Result<()> {
    match fs::remove_file(state_dir.join(INTENT)) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove the install record"),
    }
    #[cfg(unix)]
    File::open(state_dir)
        .and_then(|dir| dir.sync_all())
        .context("make the install record's removal durable")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_holder_at_a_time_and_the_record_outlives_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let held = lease(dir.path())?.context("a free lease")?;
        // Another holder, as a recovery started while the install still runs, is turned away.
        assert!(lease(dir.path())?.is_none());
        assert!(!pending(dir.path())?);
        assert_eq!(load(dir.path(), &held)?, None);

        let intent = Intent::new(
            service::Saved::example(),
            crate::update::Access::one("peer"),
        );
        record(dir.path(), &held, &intent)?;
        // The process ends without settling it, as one that is killed does.
        drop(held);
        assert!(pending(dir.path())?);
        let next = lease(dir.path())?.context("the lease is free once its holder is gone")?;
        assert_eq!(load(dir.path(), &next)?, Some(intent));
        clear(dir.path(), &next)?;
        assert!(!pending(dir.path())?);
        clear(dir.path(), &next)?;
        Ok(())
    }

    #[test]
    fn a_record_from_another_format_is_not_acted_on() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let held = lease(dir.path())?.context("a free lease")?;
        let mut intent = Intent::new(service::Saved::example(), crate::update::Access::default());
        intent.format = "massrelay-install-intent/0".into();
        record(dir.path(), &held, &intent)?;
        assert!(load(dir.path(), &held).is_err());
        assert!(pending(dir.path())?);
        Ok(())
    }
}
