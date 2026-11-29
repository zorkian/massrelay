//! Explicit consent for commands that deliberately remove access, wherever they are run.

use std::io::{self, BufRead, IsTerminal, Write};

use anyhow::{Context, Result, ensure};

pub(crate) fn busy(command: &str, connections: usize, exposures: usize) -> String {
    format!(
        "There are active sessions or temporary exposures ({connections} connections, \
         {exposures} exposures). Nothing was changed. Rerun 'massrelay {command} --force' \
         to allow the command to disconnect them."
    )
}

pub(crate) fn check_activity(
    command: &str,
    status: &crate::private::runtime::StatusView,
) -> Result<()> {
    let (connections, exposures) = status.activity.map_or(
        (status.connections.len(), status.exposures.len()),
        |activity| {
            (
                activity.connections.max(status.connections.len()),
                activity.exposures,
            )
        },
    );
    ensure!(
        connections == 0 && exposures == 0,
        "{}",
        busy(command, connections, exposures)
    );
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) async fn check_profile(dir: &std::path::Path, command: &str) -> Result<()> {
    let profile = dir.join(crate::private::cli::DIR_NAME);
    if !profile.is_dir() || crate::private::cli::claim_owner(dir).is_ok() {
        return Ok(());
    }
    let status = profile_status(dir, command).await?;
    check_activity(command, &status)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
async fn profile_status(
    dir: &std::path::Path,
    command: &str,
) -> Result<crate::private::runtime::StatusView> {
    crate::update::activity_status(dir).await.with_context(|| {
        format!(
            "could not check for active sessions. Nothing was changed. \
             Rerun 'massrelay {command} --force' if you accept the risk of disconnection"
        )
    })
}

/// Older runtimes cannot keep admission reserved across a native service operation.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) async fn check_reservation(dir: &std::path::Path, command: &str) -> Result<()> {
    let status = profile_status(dir, command).await?;
    check_activity(command, &status)?;
    ensure!(
        status.activity.is_some(),
        "the running version cannot reserve an idle service. Nothing was changed. \
         Upgrade it first, or rerun 'massrelay {command} --force' to allow disconnection"
    );
    Ok(())
}

/// Hold admission across a native service operation instead of racing a status snapshot.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) async fn protect_idle(
    dir: &std::path::Path,
    command: &str,
    expected: u32,
) -> Result<tokio::net::TcpStream> {
    use crate::private::runtime::{self, ControlReply, ControlRequest, UpdateReply, UpdateRequest};
    let profile = dir.join(crate::private::cli::DIR_NAME);
    let (socket, reply) = runtime::request(&profile, ControlRequest::Update(UpdateRequest::ProtectIdle))
        .await
        .with_context(|| format!(
            "could not reserve an idle service. Nothing was changed. Update the running service, or rerun 'massrelay {command} --force' if it may disconnect sessions"
        ))?;
    match reply {
        ControlReply::Update(UpdateReply::Held { identity, .. }) if identity.pid == expected => {
            Ok(socket)
        }
        ControlReply::Update(UpdateReply::Busy {
            connections,
            exposures,
            held: false,
        }) => {
            anyhow::bail!("{}", busy(command, connections, exposures))
        }
        _ => anyhow::bail!(
            "could not reserve the installed service for {command}. Nothing was changed"
        ),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) async fn stop(dir: &std::path::Path, force: bool) -> Result<()> {
    use crate::update::Manager;
    if !force {
        check_profile(dir, "stop").await?;
    }
    let host = crate::update::installed_service(dir)?;
    let _maintenance = crate::installer::intent::lease(dir)?
        .context("another maintenance operation is running for this profile")?;
    ensure!(
        !crate::installer::install_pending(dir)?
            && !dir.join(crate::update::JOURNAL).try_exists()?,
        "finish pending maintenance before stopping the service. Run 'massrelay install' to recover an interrupted install or 'massrelay update' to recover an interrupted update"
    );
    if !force && matches!(host.service().state()?, Manager::Running(_)) {
        check_reservation(dir, "stop").await?;
    }
    require(
        &format!(
            "Stopping the background service for {} ends its sessions. Peers can reach it again after it starts.",
            dir.display(),
        ),
        force,
    )?;
    let _idle = if force {
        None
    } else {
        match host.service().state()? {
            Manager::Running(pid) => Some(protect_idle(dir, "stop", pid).await?),
            Manager::Stopped => return Ok(()),
            Manager::Pending(state) => anyhow::bail!("the service is {state}. Nothing was changed"),
        }
    };
    crate::background_service::control(dir, crate::ServiceAction::Stop)
}

/// Explain what a command takes away, and return only once that is accepted: by its
/// `--force`, or by an answer typed at a terminal. Call it before changing anything.
pub(crate) fn require(consequence: &str, force: bool) -> Result<()> {
    // An answer counts only from someone who can have read the question.
    let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
    confirm(
        consequence,
        force,
        terminal,
        &mut io::stdin().lock(),
        &mut io::stderr().lock(),
    )
}

/// Input is read only to answer the question.
fn confirm(
    consequence: &str,
    force: bool,
    terminal: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    // Nothing in a name or path may restyle the terminal or overwrite the explanation.
    writeln!(output, "{}", crate::visible(consequence)).context("explain the change")?;
    output.flush().context("explain the change")?;
    if force {
        return Ok(());
    }
    ensure!(
        terminal,
        "Nothing was changed: there is no terminal to confirm on. To accept this, run the \
         command again with --force"
    );
    write!(output, "Proceed? [y/N] ").context("ask for confirmation")?;
    output.flush().context("ask for confirmation")?;
    let mut answer = String::new();
    input.read_line(&mut answer).context("read the answer")?;
    let answer = answer.trim();
    ensure!(
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
        "cancelled. Nothing was changed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the change would be made, and how much of the input was left unread.
    fn answered(force: bool, terminal: bool, input: &str) -> (bool, usize) {
        let mut unread = input.as_bytes();
        let result = confirm("consequence", force, terminal, &mut unread, &mut Vec::new());
        (result.is_ok(), unread.len())
    }

    #[test]
    fn access_is_removed_only_with_explicit_consent() {
        for accepted in ["y\n", "Y\r\n", " yes \n", "YES"] {
            assert!(answered(false, true, accepted).0, "{accepted:?}");
        }
        for declined in ["", "\n", "n\n", "no\n", "yess\n", "ok\n", "\ny\n"] {
            assert!(!answered(false, true, declined).0, "{declined:?}");
        }
        // Without a terminal nothing piped in counts as an answer, or is consumed.
        assert_eq!(answered(false, false, "y\n"), (false, 2));
        // --force needs no terminal and leaves the input alone.
        assert_eq!(answered(true, false, "n\n"), (true, 2));
        assert_eq!(answered(true, true, "n\n"), (true, 2));
        // One line answers; what was typed after it stays.
        assert_eq!(answered(false, true, "y\nnext\n"), (true, 5));
    }
}
