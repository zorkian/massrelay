//! `massrelay install` and `massrelay uninstall`.
//!
//! Each first reads what it would change and prints it, and changes nothing until that is
//! confirmed. Every step leaves alone what is already as it should be, so a command that
//! failed partway can be run again. The steps belong to `background_service`, `ssh_install`
//! (this account's OpenSSH client) and `host_ssh` (the system's SSH server).
//!
//! An install can be asked for in a session that depends on MassRelay: its shell, or an SSH
//! login it carries. Any session with a sign of remote access is taken to depend on the
//! running service, since what carries it cannot always be told. A service that is already
//! exactly as the install would make it is then left running. A restart is made only where
//! the registration it replaces can be put back to start the carrying runtime again, and then
//! by a separate process of the platform's own kind, as `update` uses, which makes only what
//! was confirmed ([`Handoff`]), counts the new service only once it answers, and otherwise
//! puts the previous one back and checks that it answers. Steps that need this terminal stay
//! in the session: a password, and outside Windows the system SSH server, since `sudo` asks
//! there and reloading that server ends no login and is undone unless the server answers.
//! On Windows, where restarting that server ends SSH logins, a session that may be one hands
//! that over too.

use std::io::{self, BufRead, IsTerminal as _, Write};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

#[cfg(windows)]
use crate::windows_service::InstallOptions;
use crate::{private::cli, ssh_install};

pub(crate) mod intent;

use crate::{
    background_service as service, host_ssh,
    private::runtime::{self, Identity},
    update::{self, say},
};

/// Set for the process that finishes an install alone. Outside Windows its value is the
/// approval; Windows hands that over, with any password, on the process's input.
pub(crate) const QUEUED: &str = "MASSRELAY_QUEUED_INSTALL";

/// How long the finishing process leaves the command that queued it to say so, before it may
/// cut the session carrying those words.
const HANDOFF_GRACE: Duration = Duration::from_secs(3);

/// How a service manager's registration shows that what it started serves: `serves`, given
/// the program when it has to be that one. Only a finishing process, which no one watches,
/// asks this; another command has `None`.
pub(crate) type Verify<'a> = Option<&'a dyn Fn(Option<&Path>) -> Result<()>>;

/// What the process finishing a confirmed install is given.
pub(crate) struct Handoff {
    /// `Plan::approval` of what was confirmed.
    pub approval: String,
    /// The account's password, when Windows is to register the service. It passes through
    /// the pipe between the two processes only.
    #[cfg(windows)]
    pub password: Option<crate::windows_service::Secret>,
}

#[derive(clap::Args)]
pub struct Confirmation {
    /// Make the listed changes without MassRelay asking. Password and operating system
    /// prompts still apply.
    #[arg(short, long)]
    pub yes: bool,
    /// Allow the command to disconnect active sessions.
    #[arg(long)]
    pub force: bool,
}

impl Confirmation {
    /// Show `changes` and return only if they are to be made.
    fn ask(&self, changes: &str) -> Result<()> {
        // An answer counts only from someone who can have read the question.
        let terminal = io::stdin().is_terminal() && io::stdout().is_terminal();
        confirm(
            changes,
            self.yes,
            terminal,
            &mut io::stdin().lock(),
            &mut io::stdout().lock(),
        )
    }
}

/// Input is read only to answer the question: otherwise it belongs to what follows, such as
/// `--password-stdin`.
fn confirm(
    changes: &str,
    yes: bool,
    terminal: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    writeln!(output, "{changes}").context("show the changes")?;
    output.flush().context("show the changes")?;
    if yes {
        return Ok(());
    }
    ensure!(
        terminal,
        "nothing was changed: there is no terminal to confirm on. To make these changes, run \
         the command again with --yes"
    );
    write!(output, "Proceed? [y/N] ")?;
    output.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer).context("read the answer")?;
    let answer = answer.trim();
    ensure!(
        answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
        "cancelled; nothing was changed"
    );
    Ok(())
}

/// The changes under their headings, one to a line.
fn listing(introduction: &str, sections: &[(&str, String)]) -> String {
    let mut text = format!("{}\n", crate::visible(introduction));
    for (heading, changes) in sections {
        text.push_str(&format!("\n{heading}\n"));
        for line in changes.lines() {
            // Nothing in a path may restyle the terminal or overwrite what is shown.
            text.push_str(&format!("  {}\n", crate::visible(line)));
        }
    }
    text
}

/// Everything an install would do.
struct Plan {
    daemon: service::InstallPlan,
    client: String,
    /// Or why system SSH cannot be set up here.
    host: Result<host_ssh::InstallPlan, String>,
}

impl Plan {
    /// Look, changing nothing. With `host_done`, system SSH was dealt with before a handoff
    /// and is not looked at again.
    fn read(dir: &Path, daemon: service::InstallPlan, host_done: bool) -> Result<Self> {
        let client = ssh_install::describe_register(dir)?;
        // A device without a usable system SSH server still gets the rest. Any other refusal,
        // such as a configuration that is unsafe or unclear, stops the install here.
        let host = if host_done {
            Err(String::new())
        } else {
            match host_ssh::plan_install(dir) {
                Ok(plan) => Ok(plan),
                Err(error) if error.is::<host_ssh::Unavailable>() => Err(format!("{error:#}")),
                Err(error) => return Err(error),
            }
        };
        Ok(Self {
            daemon,
            client,
            host,
        })
    }

    /// What ties a finishing process to a confirmation: a digest of what it is left to do.
    /// Outside Windows system SSH is not part of that, being set up before the handoff.
    fn approval(&self) -> String {
        let host = cfg!(windows).then(|| match &self.host {
            Ok(plan) => plan.approval(),
            Err(reason) => reason.clone(),
        });
        let daemon = self.daemon.approval();
        digest(
            [env!("CARGO_PKG_VERSION"), &daemon, &self.client]
                .into_iter()
                .chain(host.as_deref()),
        )
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ApprovedInstall {
    approval: String,
    active: Vec<String>,
    #[serde(default)]
    force: bool,
}

fn digest<'a>(parts: impl Iterator<Item = &'a str>) -> String {
    let mut digest = Sha256::new();
    for part in parts {
        // Lengths keep one part from passing for the start of the next.
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part);
    }
    format!("{:x}", digest.finalize())
}

/// What an install has found about the session asking for it.
#[derive(Clone, Copy)]
struct Asked {
    /// No sign of remote access: a local console.
    independent: bool,
    /// How the session is known to depend on MassRelay: through an SSH login it carries
    /// (`Some(true)`), or as a shell of its runtime.
    carried_ssh: Option<bool>,
    /// A running service has to be taken to carry the session.
    carrier: bool,
    /// That service is left running as it is.
    kept: bool,
    /// System SSH is to be set up.
    host: bool,
}

/// Whether the install has to be finished by another process, which neither the service's
/// restart nor the end of this session reaches: when the service carrying the session, or
/// that may carry it, restarts, and on Windows, where restarting the system's server ends
/// every SSH login, when the session may be one.
fn handed_over(asked: Asked, windows: bool) -> bool {
    let exposed = !asked.independent && asked.carried_ssh != Some(false);
    (asked.carrier && !asked.kept) || (windows && exposed && asked.host)
}

pub async fn install(
    dir: &Path,
    confirmation: Confirmation,
    #[cfg(windows)] options: InstallOptions,
) -> Result<()> {
    // Before anything else reads standard input: a process an install queued waits there.
    let handoff = handoff()?;
    ensure!(
        cli::profile_exists(dir),
        "no device profile in {}; run 'massrelay create' or 'massrelay join' first",
        dir.display()
    );
    let dir = ssh_install::canonical(dir)?;
    if handoff.is_some() {
        // Outside Windows the approval is a variable, which any shell can set: only the
        // service manager's own job may act on it. Windows hands it over on a pipe that the
        // queuing command alone could write to.
        #[cfg(unix)]
        service::managed(&dir)?.verify_install_worker()?;
        ensure!(
            carried(&dir, "install").await?.is_none(),
            "the process that was to finish the install still depends on MassRelay; it \
             changed nothing"
        );
        tokio::time::sleep(HANDOFF_GRACE).await;
    }
    let daemon = service::plan_install(
        &dir,
        #[cfg(windows)]
        options,
    )?;
    match handoff {
        Some(handoff) => finish(&dir, Plan::read(&dir, daemon, cfg!(unix))?, handoff).await,
        None => confirmed(&dir, daemon, confirmation).await,
    }
}

#[cfg(windows)]
fn handoff() -> Result<Option<Handoff>> {
    service::handoff()
}

#[cfg(unix)]
fn handoff() -> Result<Option<Handoff>> {
    match std::env::var(QUEUED) {
        Ok(approval) => Ok(Some(Handoff { approval })),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context(QUEUED),
    }
}

/// Show the plan, and once it is confirmed carry it out or hand it over.
async fn confirmed(
    dir: &Path,
    mut daemon: service::InstallPlan,
    confirmation: Confirmation,
) -> Result<()> {
    let session = carried(dir, "install").await?;
    // A session with any sign of remote access may be carried by the running service even
    // where that cannot be told, as in a terminal multiplexer, or once the shell's variables
    // are gone. Doubt counts as remote.
    let independent = session.is_none() && crate::remote_safety::is_independent().unwrap_or(false);
    if install_pending(dir)? {
        if !independent {
            let service = service::managed(dir)?;
            update::recovery::resume_install(dir, &service)?;
            bail!(
                "recovery for an interrupted install is queued. Check install.log and run \
                 'massrelay install' after recovery finishes"
            );
        }
        match recover(dir, None).await? {
            Recovered::InProgress => bail!(
                "an earlier install, or its recovery, is still running for this profile. \
                 Nothing was changed; run 'massrelay install' again once it has finished"
            ),
            // What was shown may have been what the recovery changed.
            Recovered::Nothing | Recovered::Restored => bail!(
                "an earlier install was interrupted; the previous service is registered \
                 again and answers. Nothing else was changed. Run 'massrelay install' again"
            ),
        }
    }
    let carrier = match &session {
        Some(session) => Some(session.runtime.clone()),
        None if daemon.registers_new() => None,
        None => running_service(dir).await?,
    };
    if let Some(runtime) = &carrier {
        // Keeps the service, or restarts it only where the registration it replaces can be
        // put back to serve again, or refuses.
        daemon.carried_by(runtime)?;
    }
    if !confirmation.force && carrier.is_some() && !daemon.keeps() {
        crate::access_confirmation::check_running_activity(dir, "install").await?;
        if session.is_some() {
            bail!("{}", crate::access_confirmation::busy("install", 1, 0));
        }
    }
    let plan = Plan::read(dir, daemon, false)?;
    let separate = handed_over(
        Asked {
            independent,
            carried_ssh: session.as_ref().map(|session| session.ssh),
            carrier: carrier.is_some(),
            kept: plan.daemon.keeps(),
            host: plan.host.is_ok(),
        },
        cfg!(windows),
    );
    let approval = plan.approval();
    let host_changes = match &plan.host {
        Ok(plan) => plan.to_string(),
        Err(reason) => format!(
            "unavailable, so nothing is changed here: {reason}\n\
             run 'massrelay install' again once that is corrected"
        ),
    };
    let mut sections = vec![
        ("Background service", plan.daemon.to_string()),
        (
            "OpenSSH aliases for this account's connections to peers",
            plan.client.clone(),
        ),
        (
            "Inbound SSH to this device through the system server",
            host_changes,
        ),
    ];
    if separate {
        let order = if cfg!(windows) {
            "After you confirm, and give any password asked for, a separate process makes all \
             of these changes"
        } else {
            "Inbound SSH is set up first, here. Then a separate process installs the service \
             and the aliases"
        };
        sections.push((
            "This session may depend on MassRelay, and may end during these changes",
            format!(
                "{order}, whether or not this session is still open. If the restarted \
                 service does not answer, or peers that reach it now cannot reach it again, \
                 it puts the previous one back and checks the same of that\n\
                 Reconnect afterwards. Its log: {}",
                plan.daemon.log()
            ),
        ));
    }
    confirmation.ask(&listing(
        &format!("Installing MassRelay for {} will:", dir.display()),
        &sections,
    ))?;

    ensure!(
        carried(dir, "install").await? == session,
        "what this session depends on changed after the changes were shown; nothing was \
         changed. Run 'massrelay install' again"
    );
    // A session that goes away must not stop a change to the system's server half way.
    #[cfg(unix)]
    if !independent {
        // SAFETY: ignoring a signal installs no handler.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    }
    let _maintenance =
        intent::lease(dir)?.context("another maintenance operation is running for this profile")?;
    ensure!(
        !dir.join(update::JOURNAL).try_exists()? && !install_pending(dir)?,
        "finish pending maintenance recovery before installing"
    );
    if !separate {
        let check = Checks {
            dir,
            peers: &update::Access::default(),
        };
        let installed =
            tokio::task::block_in_place(|| plan.daemon.apply(&|program| check.answers(program)))?;
        return connect(dir, &installed, plan.host, confirmation.force);
    }
    let active = if carrier.is_some() {
        update::access_peers(dir).await?.active
    } else {
        Vec::new()
    };
    let approval = serde_json::to_string(&ApprovedInstall {
        approval,
        active,
        force: confirmation.force,
    })?;
    // Reloading the system's server ends no login outside Windows, and is undone unless the
    // server answers again. `sudo` may have to ask here.
    #[cfg(unix)]
    set_up_host(plan.host, confirmation.force).context(
        "system SSH access to this device is not set up, so the service and aliases were left \
         as they were. Correct this and run 'massrelay install' again",
    )?;
    let log = plan.daemon.queue(&approval).context(
        "the install was not handed over, so the service and aliases were left as they were",
    )?;
    say(format!(
        "Queued. A separate process is finishing the install; this session may now end.\n\
         Reconnect afterwards.\n\
         Install log     {}",
        crate::visible(&log)
    ));
    Ok(())
}

/// The installed service's runtime, if the service manager runs one, as its authenticated
/// control channel names it.
async fn running_service(dir: &Path) -> Result<Option<Identity>> {
    let host = update::installed_service(dir)?;
    match host.service().state()? {
        update::Manager::Running(pid) => {
            let runtime = tokio::time::timeout(
                crate::wire::RPC_TIMEOUT,
                update::identify(&dir.join(cli::DIR_NAME)),
            )
            .await
            .context("identify the running service before installing")??;
            ensure!(
                runtime.pid == pid,
                "the runtime answering for this profile is not the one the service manager \
                 runs, so the running service could not be verified. Nothing was changed"
            );
            Ok(Some(runtime))
        }
        update::Manager::Stopped => Ok(None),
        update::Manager::Pending(state) => bail!(
            "the service is {state}; retry once it is running normally or stopped. Nothing \
             was changed"
        ),
    }
}

/// In the process an install queued: make what was confirmed, if it is still what an install
/// would do.
async fn finish(dir: &Path, plan: Plan, handoff: Handoff) -> Result<()> {
    let mut plan = plan;
    // Held until this process ends, which a recovery waits for.
    let lease = intent::lease(dir)?.context(
        "another install or its recovery is running for this profile; nothing was changed",
    )?;
    ensure!(
        !dir.join(update::JOURNAL).try_exists()?,
        "an update is pending for this profile; run 'massrelay update' to finish recovery"
    );
    if let Some(earlier) = intent::load(dir, &lease)? {
        tokio::task::block_in_place(|| {
            settle(
                dir,
                &earlier,
                &Checks {
                    dir,
                    peers: &earlier.peers,
                },
            )
        })
        .context(
            "an earlier install was interrupted, and its previous service could not be put back",
        )?;
        intent::clear(dir, &lease)?;
        bail!(
            "an earlier install was interrupted; its previous service was put back and \
             answers. Nothing else was changed. Run 'massrelay install' again"
        );
    }
    // Outside Windows only a restart is handed over, and this rechecks that the registration
    // it would put back still serves the runtime. On Windows, so does a passwordless handoff
    // that keeps the service, or one that registers a running service again.
    #[cfg(unix)]
    let check_running = true;
    #[cfg(windows)]
    let check_running = {
        plan.daemon.stores_password(handoff.password.is_some());
        handoff.password.is_none() || plan.daemon.found_running()
    };
    let mut baseline = None;
    if check_running {
        let runtime = tokio::time::timeout(
            crate::wire::RPC_TIMEOUT,
            update::identify(&dir.join(cli::DIR_NAME)),
        )
        .await
        .context("identify the running MassRelay service")??;
        plan.daemon.carried_by(&runtime)?;
        baseline = Some(runtime.pid);
    }
    let approved: ApprovedInstall = serde_json::from_str(&handoff.approval)
        .context("read the handoff's confirmed install plan")?;
    ensure!(
        plan.approval() == approved.approval,
        "what this install would do is no longer what was confirmed, so nothing was changed. \
         Run 'massrelay install' again"
    );
    // The peers that reach the running service now, before anything is changed: the new
    // service, or the previous one put back, counts only once they can reach it again. A
    // service that was not running, or that is kept, has no access to lose.
    let _idle = if !approved.force
        && !plan.daemon.keeps()
        && let Some(pid) = baseline
    {
        Some(crate::access_confirmation::protect_idle(dir, "install", pid).await?)
    } else {
        None
    };
    let mut peers = if baseline.is_some() && !plan.daemon.keeps() {
        update::access_peers(dir).await.context(
            "find which peers reach this device before restarting its service. Nothing was \
             changed",
        )?
    } else {
        update::Access::default()
    };
    peers.retain_active(approved.active);
    let check = Checks { dir, peers: &peers };
    // Waiting for the runtime to answer blocks.
    let installed = tokio::task::block_in_place(|| {
        if plan.daemon.keeps() {
            return plan.daemon.finish(
                #[cfg(windows)]
                handoff,
                &|program| check.serves(program),
            );
        }
        // Before the registration is touched: what it replaces, durably, and a recovery that
        // puts that back if this process ends before it settles the change either way.
        let intent = intent::Intent::new(plan.daemon.saved()?, peers.clone());
        intent::record(dir, &lease, &intent)?;
        // Only a service that ran has access to lose. A first registration that is cut short
        // is undone by the next install from a local console.
        let service = service::managed(dir);
        let armed = match &service {
            _ if baseline.is_none() => Ok(()),
            Ok(service) => std::env::current_exe()
                .context("find this program for recovery")
                .and_then(|helper| update::recovery::arm_install(dir, service, &helper, &intent)),
            Err(error) => Err(anyhow::anyhow!("{error:#}")),
        };
        if let Err(error) = armed {
            return Err(also_settle(
                error.context("arm recovery before changing the service. Nothing was changed"),
                intent::clear(dir, &lease),
            ));
        }
        let finished = plan.daemon.finish(
            #[cfg(windows)]
            handoff,
            &|program| check.serves(program),
        );
        // A failure was undone here already, unless that failed too: the record stays until
        // what is registered is the previous service, answering.
        let settled = match &finished {
            Ok(_) => Ok(()),
            Err(_) => settle(dir, &intent, &check),
        };
        let disarmed = settled.and_then(|()| {
            intent::clear(dir, &lease)?;
            match &service {
                Ok(service) if baseline.is_some() => update::recovery::disarm_install(dir, service),
                _ => Ok(()),
            }
        });
        match (finished, disarmed) {
            (Ok(installed), Ok(())) => Ok(installed),
            (Ok(_), Err(error)) => Err(error.context(
                "the new service answers, but its install record could not be closed; \
                 recovery may put the previous service back. Run 'massrelay install' again",
            )),
            (Err(error), disarmed) => Err(also_settle(error, disarmed)),
        }
    })?;
    #[cfg(unix)]
    register(dir, &installed)?;
    #[cfg(windows)]
    connect(dir, &installed, plan.host, approved.force)?;
    say("MassRelay installation finished.");
    Ok(())
}

/// How a finishing or recovering process counts a service: it answers, as `program` when
/// that is given, and the peers that reached the device before reach it again.
struct Checks<'a> {
    dir: &'a Path,
    peers: &'a update::Access,
}

impl Checks<'_> {
    fn answers(&self, program: Option<&Path>) -> Result<()> {
        let host = update::installed_service(self.dir)?;
        serves(host.as_ref(), program, update::Timing::default())
    }

    fn peers(&self) -> Result<()> {
        if self.peers.is_empty() {
            return Ok(());
        }
        let host = update::installed_service(self.dir)?;
        update::verify_access(host.as_ref(), self.peers, update::Timing::default())
            .map_err(|why| anyhow::anyhow!("peers could not reach the device: {why}"))
    }

    fn serves(&self, program: Option<&Path>) -> Result<()> {
        self.answers(program)?;
        self.peers()
    }
}

/// Restore a working local service before waiting for peers to return. An absent peer
/// keeps recovery pending while the restored service continues to serve.
fn settle(dir: &Path, intent: &intent::Intent, check: &Checks) -> Result<()> {
    service::restore(dir, &intent.saved, &|program| check.answers(program))?;
    check.peers()
}

/// `error`, and what also went wrong while settling after it.
fn also_settle(error: anyhow::Error, then: Result<()>) -> anyhow::Error {
    match then {
        Ok(()) => error,
        Err(other) => error.context(format!(
            "its install record was kept for recovery: {other:#}"
        )),
    }
}

/// What `recover` found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Recovered {
    /// No install was left unfinished.
    Nothing,
    /// The install, or another recovery, is still running.
    InProgress,
    /// The previous service is registered again, as it was enabled, and answers.
    Restored,
}

/// Whether an install of the profile in `state_dir` left a record to recover.
pub(crate) fn install_pending(state_dir: &Path) -> Result<bool> {
    intent::pending(state_dir)
}

/// Undo an install whose finishing process ended before it settled the change, as a killed
/// process or a restart leaves it: put the previous registration back, as it was enabled,
/// and count that only once it answers and the peers recorded reach it. Can be run again.
pub(crate) async fn recover(state_dir: &Path, recorded_digest: Option<&str>) -> Result<Recovered> {
    let dir = ssh_install::canonical(state_dir)?;
    let Some(lease) = intent::lease(&dir)? else {
        return Ok(Recovered::InProgress);
    };
    let Some(intent) = intent::load(&dir, &lease)? else {
        if let Ok(service) = service::managed(&dir) {
            update::recovery::disarm_install(&dir, &service)?;
        }
        return Ok(Recovered::Nothing);
    };
    if let Some(expected) = recorded_digest {
        ensure!(
            intent.digest()? == expected,
            "the interrupted install record differs from the registered recovery plan"
        );
    }
    tokio::task::block_in_place(|| {
        settle(
            &dir,
            &intent,
            &Checks {
                dir: &dir,
                peers: &intent.peers,
            },
        )
    })
    .context(
        "the interrupted install's previous service could not be put back; its record was kept",
    )?;
    intent::clear(&dir, &lease)?;
    if let Ok(service) = service::managed(&dir) {
        update::recovery::disarm_install(&dir, &service)?;
    }
    say("The interrupted install's previous service was put back and answers.");
    Ok(Recovered::Restored)
}

/// What follows the service: this account's aliases, then system SSH.
fn connect(
    dir: &Path,
    installed: &Path,
    host: Result<host_ssh::InstallPlan, String>,
    force: bool,
) -> Result<()> {
    register(dir, installed)?;
    set_up_host(host, force).context(
        "the background service is installed, but system SSH access to this device is not \
         set up. Correct this and run 'massrelay install' again",
    )
}

fn register(dir: &Path, installed: &Path) -> Result<()> {
    ensure!(
        installed == dir,
        "{} was replaced while it was being installed",
        dir.display()
    );
    ssh_install::register(installed)
}

fn set_up_host(host: Result<host_ssh::InstallPlan, String>, force: bool) -> Result<()> {
    match host {
        Ok(plan) => plan.apply_with_force(force),
        Err(reason) => {
            say(format!(
                "Inbound SSH setup is unavailable: {}",
                crate::visible(&reason)
            ));
            Ok(())
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ApprovedUninstall {
    approval: String,
    force: bool,
}

pub async fn uninstall(dir: &Path, confirmation: Confirmation) -> Result<()> {
    let handoff = handoff()?;
    let dir = ssh_install::canonical(dir)?;
    let authorized = match handoff {
        Some(handoff) => {
            #[cfg(unix)]
            service::managed(&dir)?.verify_install_worker()?;
            #[cfg(windows)]
            ensure!(
                handoff.password.is_none(),
                "unexpected uninstall handoff password"
            );
            tokio::time::sleep(HANDOFF_GRACE).await;
            Some(serde_json::from_str::<ApprovedUninstall>(
                &handoff.approval,
            )?)
        }
        None => None,
    };
    let force = authorized
        .as_ref()
        .map_or(confirmation.force, |approved| approved.force);
    if !force {
        crate::access_confirmation::check_profile(&dir, "uninstall").await?;
    }
    let daemon = service::plan_uninstall(&dir)?;
    // A Unix requester completes privileged SSH cleanup before handing off. Its worker
    // checks the outstanding daemon and alias plans and never needs a sudo terminal.
    let host = if cfg!(windows) || authorized.is_none() {
        Some(host_ssh::plan_uninstall(&dir)?)
    } else {
        None
    };
    #[cfg(windows)]
    if !force && host.as_ref().is_some_and(|plan| plan.may_restart()) {
        crate::remote_safety::require_idle_sshd("uninstall")?;
    }
    let client = ssh_install::plan_uninstall(&dir)?;
    let description = listing(
        &format!(
            "Uninstalling MassRelay for {} can disconnect peers and remove their way back in. \
             It keeps enrollment, device keys, logs and the program. It will:",
            dir.display()
        ),
        &[
            ("Background service", daemon.to_string()),
            (
                "Inbound SSH to this device through the system server",
                host.as_ref()
                    .map_or_else(|| "completed".into(), ToString::to_string),
            ),
            (
                "OpenSSH aliases for this account's connections to peers",
                client.to_string(),
            ),
        ],
    );
    let approval = if cfg!(windows) {
        digest([env!("CARGO_PKG_VERSION"), description.as_str()].into_iter())
    } else {
        digest(
            [
                env!("CARGO_PKG_VERSION"),
                &daemon.to_string(),
                &client.to_string(),
            ]
            .into_iter(),
        )
    };
    if let Some(authorized) = &authorized {
        ensure!(
            authorized.approval == approval,
            "the uninstall plan changed after confirmation. Nothing was changed. Run 'massrelay uninstall' again"
        );
    } else {
        confirmation.ask(&description)?;
    }

    let _maintenance = intent::lease(&dir)?
        .context("another maintenance operation is running for this profile")?;
    ensure!(
        !install_pending(&dir)? && !dir.join(update::JOURNAL).try_exists()?,
        "finish pending maintenance recovery before uninstalling"
    );

    let profile = dir.join(cli::DIR_NAME);
    // A stale marker alone does not imply that a runtime is live.
    let mut owner = if profile.is_dir() {
        cli::claim_owner(&dir).ok()
    } else {
        None
    };
    let running = profile.is_dir() && owner.is_none();
    #[cfg(not(windows))]
    let separate = running;
    #[cfg(windows)]
    let separate = running
        || (host.as_ref().is_some_and(|plan| plan.may_restart())
            && !crate::remote_safety::is_independent().unwrap_or(false));
    if authorized.is_none() && separate {
        if running {
            ensure!(
                running_service(&dir).await?.is_some(),
                "this profile is in use by a runtime that is not the installed service. Nothing was changed"
            );
            if !force {
                crate::access_confirmation::check_running_activity(&dir, "uninstall").await?;
            }
        }
        let program = std::env::current_exe()?.canonicalize()?;
        #[cfg(unix)]
        {
            let parent = program
                .parent()
                .context("the MassRelay executable has no directory")?;
            update::check_ancestry(parent)?;
            update::check_program(&program)?;
        }
        let receipt = serde_json::to_string(&ApprovedUninstall { approval, force })?;
        let service = service::managed(&dir)?;
        #[cfg(unix)]
        if let Some(host) = host {
            host.apply_with_force(force)
                .context("system SSH cleanup failed; the background service was left running")?;
        }
        let log = service
            .queue_uninstall(&program, &receipt)
            .context("could not queue removal of the background service")?;
        say(format!(
            "Uninstall queued. A separate process will remove access for this profile. {log}"
        ));
        return Ok(());
    }

    let _idle = if running {
        ensure!(
            authorized.is_some(),
            "the uninstall worker is required to stop a live service"
        );
        let runtime = running_service(&dir)
            .await?
            .context("this profile is in use by a runtime that is not the installed service")?;
        if force {
            None
        } else {
            Some(crate::access_confirmation::protect_idle(&dir, "uninstall", runtime.pid).await?)
        }
    } else {
        None
    };
    if let Ok(service) = service::managed(&dir) {
        update::recovery::remove(&dir, &service)?;
    }
    daemon.apply().context(
        "the background service was not removed. Correct this and run 'massrelay uninstall' again",
    )?;
    if running {
        owner = Some(cli::claim_owner(&dir).context(
            "the service was removed, but another runtime took ownership before SSH cleanup",
        )?);
    }
    let result = both(
        host.map_or(Ok(()), |plan| plan.apply_with_force(force))
            .context("system SSH access to this device was not removed completely"),
        client
            .apply()
            .context("this account's OpenSSH aliases were not removed completely"),
    )
    .context("run 'massrelay uninstall' again to finish");
    drop(owner);
    result
}

/// A session that depends on the profile's runtime, which replacing its service ends.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Carried {
    runtime: Identity,
    /// An SSH login the runtime carries to the system's server, which also ends with that
    /// server. Otherwise the runtime's own shell.
    ssh: bool,
}

/// How this command's session depends on the profile in `state_dir`, if it does.
async fn carried(state_dir: &Path, action: &str) -> Result<Option<Carried>> {
    let profile = state_dir.join(cli::DIR_NAME);
    let shell = std::env::var(crate::private::HOST_ENV)
        .ok()
        .and_then(|value| value.parse::<u32>().ok());
    async {
        if let Some(runtime) = runtime::local_ssh_tunnel(&profile).await? {
            return Ok(Some(Carried { runtime, ssh: true }));
        }
        if let Some(pid) = shell
            && profile.join(runtime::CONTROL.marker).try_exists()?
        {
            let identity =
                tokio::time::timeout(crate::wire::RPC_TIMEOUT, crate::update::identify(&profile))
                    .await
                    .context("identify the running MassRelay service")??;
            if identity.pid == pid {
                return Ok(Some(Carried {
                    runtime: identity,
                    ssh: false,
                }));
            }
        }
        anyhow::Ok(None)
    }
    .await
    .with_context(|| {
        format!(
            "cannot tell whether this session depends on MassRelay; run 'massrelay {action}' \
             from a local terminal"
        )
    })
}

/// Whether `runtime` is this very program, as `binary`, serving normally.
pub(crate) fn is_this_program(runtime: &Identity, binary: &Path) -> bool {
    let same = || {
        let running = Path::new(runtime.executable.as_deref()?)
            .canonicalize()
            .ok()?;
        Some(running == binary.canonicalize().ok()?)
    };
    !runtime.held && runtime.version == env!("CARGO_PKG_VERSION") && same() == Some(true)
}

/// Wait until the installed service answers: the service manager's process, on the profile's
/// authenticated control channel. With `program`, it has to be running that very program.
pub(crate) fn serves(
    host: &dyn update::Host,
    program: Option<&Path>,
    timing: update::Timing,
) -> Result<()> {
    let runtime = update::await_service(host, timing)?;
    if let Some(program) = program {
        ensure!(
            is_this_program(&runtime, program),
            "the service answers as MassRelay {} from {}, not as {} from {}",
            crate::visible(&runtime.version),
            crate::visible(
                runtime
                    .executable
                    .as_deref()
                    .unwrap_or("an unnamed program")
            ),
            env!("CARGO_PKG_VERSION"),
            program.display()
        );
    }
    Ok(())
}

/// Why an install refuses a session of a runtime that its service does not run.
pub(crate) const NOT_THE_SERVICE: &str = "this session depends on a MassRelay runtime that \
    is not this profile's installed service (such as 'massrelay run'), which an install would \
    have to stop, ending the session. Nothing was changed. Run 'massrelay install' from a \
    local terminal or another kind of remote session";

/// Report every failure of two independent steps.
fn both(first: Result<()>, second: Result<()>) -> Result<()> {
    match (first, second) {
        (Err(first), Err(second)) => bail!("{first:#}; {second:#}"),
        (first, second) => first.and(second),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the changes would be made, and how much of the input was left unread.
    fn answered(yes: bool, terminal: bool, input: &str) -> (bool, usize) {
        let mut unread = input.as_bytes();
        let result = confirm("changes", yes, terminal, &mut unread, &mut Vec::new());
        (result.is_ok(), unread.len())
    }

    #[test]
    fn a_restart_or_a_server_restart_that_could_end_the_session_is_handed_over() {
        let local = Asked {
            independent: true,
            carried_ssh: None,
            carrier: false,
            kept: false,
            host: true,
        };
        let shell = Asked {
            independent: false,
            carried_ssh: Some(false),
            carrier: true,
            kept: true,
            ..local
        };
        let login = Asked {
            carried_ssh: Some(true),
            ..shell
        };
        // A remote session whose carrier cannot be told, such as one in a multiplexer.
        let unknown = Asked {
            carried_ssh: None,
            ..shell
        };
        for windows in [false, true] {
            // A local console makes every change itself, as does any session that the
            // changes cannot end.
            assert!(!handed_over(local, windows));
            assert!(!handed_over(shell, windows));
            assert!(!handed_over(
                Asked {
                    host: false,
                    ..login
                },
                windows
            ));
            // A restart of the service that carries, or may carry, the session.
            for session in [shell, login, unknown] {
                assert!(handed_over(
                    Asked {
                        kept: false,
                        ..session
                    },
                    windows
                ));
            }
        }
        // Reloading the server ends no login outside Windows, where restarting it does.
        for session in [
            login,
            unknown,
            Asked {
                carrier: false,
                ..unknown
            },
        ] {
            assert!(!handed_over(session, false));
            assert!(handed_over(session, true));
        }
    }

    #[test]
    fn changes_are_made_only_when_confirmed() {
        for accepted in ["y\n", "Y\r\n", " yes \n", "YES"] {
            assert!(answered(false, true, accepted).0, "{accepted:?}");
        }
        for declined in ["", "\n", "n\n", "no\n", "yess\n", "ok\n", "\ny\n"] {
            assert!(!answered(false, true, declined).0, "{declined:?}");
        }
        // Without a terminal nothing piped in counts as an answer, or is consumed.
        assert_eq!(answered(false, false, "y\n"), (false, 2));
        // --yes leaves all of the input, such as a password, for what follows.
        assert_eq!(answered(true, false, "secret\n"), (true, 7));
        assert_eq!(answered(true, true, "secret\n"), (true, 7));
        // One line answers; what was typed after it stays.
        assert_eq!(answered(false, true, "y\nsecret\n"), (true, 7));
    }
}
