//! Tie maintenance completion to an inbound session on the new runtime.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::connection_log::Direction;
use crate::private::runtime::{self, ControlReply, ControlRequest, StatusView};
use crate::wire::Service;

/// Preserve the peer routes in use before maintenance. When no peer had an
/// active session, any previously authorized peer can qualify the replacement.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Access {
    pub(crate) active: Vec<String>,
    pub(crate) eligible: Vec<String>,
}

impl Access {
    pub(crate) fn is_empty(&self) -> bool {
        self.active.is_empty() && self.eligible.is_empty()
    }

    pub(crate) fn retain_active(&mut self, active: Vec<String>) {
        self.active.extend(active);
        self.active.sort_unstable();
        self.active.dedup();
    }

    #[cfg(test)]
    pub(crate) fn one(peer: &str) -> Self {
        Self {
            active: vec![peer.into()],
            eligible: Vec::new(),
        }
    }
}

pub(super) fn peers(status: &StatusView) -> Access {
    let mut active = status
        .connections
        .iter()
        .filter(|entry| entry.direction == Direction::Inbound && entry.service == Service::Shell)
        .map(|entry| entry.key.clone())
        .collect::<Vec<_>>();
    active.sort_unstable();
    active.dedup();
    let eligible = status
        .peers
        .iter()
        .filter(|peer| {
            let explicitly = status.grants.contains(&(peer.key.clone(), Service::Shell));
            let excluded = status
                .exclusions
                .contains(&(peer.key.clone(), Service::Shell));
            peer.member
                && peer.paired
                && (explicitly || (status.defaults.contains(&Service::Shell) && !excluded))
        })
        .map(|peer| peer.key.clone())
        .collect();
    Access { active, eligible }
}

pub(super) async fn status(profile: &Path) -> Result<StatusView> {
    match runtime::command(profile, ControlRequest::Status).await? {
        ControlReply::Status(status) => Ok(status),
        _ => bail!("the runtime did not return its status"),
    }
}

pub(super) async fn wait(
    profile: &Path,
    access: &Access,
    limit: Duration,
    interval: Duration,
) -> bool {
    if access.active.is_empty() {
        return wait_for(profile, &access.eligible, limit, interval).await;
    }
    let mut checks = tokio::task::JoinSet::new();
    for peer in &access.active {
        let profile = profile.to_path_buf();
        let peer = peer.clone();
        checks.spawn(async move { wait_for(&profile, &[peer], limit, interval).await });
    }
    while let Some(result) = checks.join_next().await {
        if !matches!(result, Ok(true)) {
            return false;
        }
    }
    true
}

async fn wait_for(profile: &Path, peers: &[String], limit: Duration, interval: Duration) -> bool {
    let observed = async {
        if runtime::witness(profile, peers.to_vec()).await.is_ok() {
            return;
        }
        // A rolled-back 0.5.x service cannot accept the witness request. Its
        // authenticated status still records established shell and SSH sessions.
        loop {
            if let Ok(status) = status(profile).await
                && status.connections.iter().any(|entry| {
                    entry.direction == Direction::Inbound
                        && entry.service == Service::Shell
                        && peers.contains(&entry.key)
                })
            {
                return;
            }
            tokio::time::sleep(interval).await;
        }
    };
    timeout(limit, observed).await.is_ok()
}
