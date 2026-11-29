//! A worker owned by the OS waits for the updater's lock. If the updater exits
//! after switching, or a reboot releases that lock, the worker finishes recovery.

use super::*;

#[cfg(unix)]
const READY: &str = "ready.json";
const CANDIDATE: &str = "candidate-process.json";
const INTENT: &str = "recovery-intent.json";
const DIRECTORY: &str = ".massrelay-recovery";
const MODE: &str = "recover";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Intent {
    state_dir: PathBuf,
    installed: PathBuf,
    previous_pid: u32,
    previous_version: String,
    previous_sha256: String,
    candidate_version: String,
    candidate_sha256: String,
    endpoint: String,
    peers: Access,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
enum Armed {
    Update(Intent),
    Install {
        state_dir: PathBuf,
        record_sha256: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Candidate {
    intent: Intent,
    stamp: String,
}

/// Older drivers can restore the executable before the helper acquires the staging
/// lock. Record the running generation while the replacement image is still on disk.
fn observe_candidate(host: &dyn Host, dir: &Path, intent: &Intent) -> Result<()> {
    let Some(journal) = Journal::load(&intent.state_dir)? else {
        return Ok(());
    };
    if journal.phase != Phase::Switching || !intent.matches(&journal) {
        return Ok(());
    }
    let Some(pid) = host
        .service()
        .candidate_pid()?
        .filter(|pid| *pid != intent.previous_pid)
    else {
        return Ok(());
    };
    let stamp = host.service().failed_candidate_identity(pid)?;
    if recorded_candidate(dir, intent).as_deref() == Some(stamp.as_str()) {
        return Ok(());
    }
    if has_digest(&intent.installed, &intent.candidate_sha256)
        && host.service().launches(&intent.installed)?
        && host.service().failed_candidate_identity(pid)? == stamp
    {
        save_record(
            dir,
            host.service(),
            CANDIDATE,
            &Candidate {
                intent: intent.clone(),
                stamp,
            },
        )?;
    }
    Ok(())
}

fn recorded_candidate(dir: &Path, intent: &Intent) -> Option<String> {
    let candidate = crate::storage::load::<Candidate>(dir, CANDIDATE).ok()?;
    (candidate.intent == *intent).then_some(candidate.stamp)
}

impl Intent {
    fn matches(&self, journal: &Journal) -> bool {
        journal.installed == self.installed
            && journal.previous_version == self.previous_version
            && journal.previous_sha256 == self.previous_sha256
            && journal.candidate_version == self.candidate_version
            && journal.candidate_sha256 == self.candidate_sha256
            && journal.endpoint == self.endpoint
    }
}

#[cfg(unix)]
#[derive(Serialize, Deserialize)]
struct Ready {
    pid: u32,
    plan_sha256: String,
}

#[cfg(unix)]
impl Ready {
    fn plan_digest(plan: &Armed) -> Result<String> {
        sha256_reader(serde_json::to_vec(plan)?.as_slice())
    }

    fn wait(dir: &Path, service: &dyn Service, plan: &Armed) -> Result<()> {
        let digest = Self::plan_digest(plan)?;
        let deadline = Instant::now() + MANAGER_LIMIT;
        let timing = Timing::default();
        loop {
            let ready = crate::storage::load::<Self>(dir, READY).ok();
            let pid = service.recovery_worker_pid()?;
            if pid != 0 && ready.is_some_and(|ack| ack.pid == pid && ack.plan_sha256 == digest) {
                return Ok(());
            }
            ensure!(
                Instant::now() < deadline,
                "the recovery worker did not confirm this plan"
            );
            timing.pause();
        }
    }

    fn record(dir: &Path, plan: &Armed) -> Result<()> {
        crate::storage::save_control_marker(
            dir,
            READY,
            &Self {
                pid: std::process::id(),
                plan_sha256: Self::plan_digest(plan)?,
            },
        )
    }
}

fn save_record(
    dir: &Path,
    service: &dyn Service,
    name: &str,
    record: &impl Serialize,
) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    service.seal_recovery_file(file.path())?;
    serde_json::to_writer(file.as_file_mut(), record)?;
    file.as_file().sync_all()?;
    replace_file(&file.into_temp_path(), &dir.join(name))?;
    sync_dir(dir)?;
    Ok(())
}

fn directory(state_dir: &Path, service: &dyn Service, prepare: bool) -> Result<PathBuf> {
    Ok(service
        .recovery_directory(prepare)?
        .unwrap_or_else(|| state_dir.join(DIRECTORY)))
}

fn staging_for(installed: &Path) -> Result<PathBuf> {
    Ok(installed
        .parent()
        .context("the installed program has no directory")?
        .join(STAGING))
}

fn helper_name() -> &'static str {
    if cfg!(windows) {
        "recovery-helper.exe"
    } else {
        "recovery-helper"
    }
}

fn save_helper(service: &dyn Service, state_dir: &Path, plan: &Armed, source: &Path) -> Result<()> {
    let dir = directory(state_dir, service, true)?;
    #[cfg(unix)]
    check_ancestry(state_dir)?;
    service.trusts(state_dir)?;
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(&dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error).context("create the private recovery directory"),
    }
    Staging::check(&dir)?;
    service.trusts(&dir)?;
    check_program(source)?;
    service.trusts(source)?;
    let helper = dir.join(helper_name());
    let already_copied = match fs::symlink_metadata(&helper) {
        Ok(_) => {
            regular(&helper)?;
            service.trusts(&helper)?;
            sha256_file(&helper)? == sha256_file(source)?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error).context("inspect the recovery program"),
    };
    if !already_copied {
        let mut staged = tempfile::NamedTempFile::new_in(&dir)?;
        let mut input = File::open(source)?;
        io::copy(&mut input, staged.as_file_mut())?;
        staged
            .as_file()
            .set_permissions(input.metadata()?.permissions())?;
        staged.as_file().sync_all()?;
        service.trusts(staged.path())?;
        service.seal_recovery_file(staged.path())?;
        replace_file(&staged.into_temp_path(), &helper)?;
    }
    save_record(&dir, service, INTENT, plan)?;
    let armed = service.arm_recovery(&helper, &dir.join(INTENT));
    #[cfg(unix)]
    let armed = armed.and_then(|()| Ready::wait(&dir, service, plan));
    if let Err(error) = armed {
        return match clear_intent(&dir) {
            Ok(()) => Err(error),
            Err(cleanup) => Err(error.context(cleanup)),
        };
    }
    Ok(())
}

pub(crate) fn remove(state_dir: &Path, service: &dyn Service) -> Result<()> {
    let dir = directory(state_dir, service, false)?;
    let intent = dir.join(INTENT);
    if fs::symlink_metadata(&intent).is_ok() {
        bail!("a recovery worker still has an intent for this profile");
    }
    service.remove_recovery(&dir.join(helper_name()), &intent)
}

pub(crate) fn arm_install(
    state_dir: &Path,
    service: &dyn Service,
    source: &Path,
    record: &crate::installer::intent::Intent,
) -> Result<()> {
    let state_dir = state_dir.canonicalize()?;
    let plan = Armed::Install {
        state_dir: state_dir.clone(),
        record_sha256: record.digest()?,
    };
    save_helper(service, &state_dir, &plan, source)
}

pub(crate) fn resume_install(state_dir: &Path, service: &dyn Service) -> Result<()> {
    let state_dir = state_dir.canonicalize()?;
    let dir = directory(&state_dir, service, false)?;
    Staging::check(&dir)?;
    service.trusts(&dir)?;
    let intent = dir.join(INTENT);
    let helper = dir.join(helper_name());
    regular(&intent)?;
    regular(&helper)?;
    service.trusts(&intent)?;
    service.trusts(&helper)?;
    let plan: Armed = crate::storage::load(&dir, INTENT)?;
    ensure!(
        matches!(&plan, Armed::Install { state_dir: recorded, .. } if *recorded == state_dir),
        "the recovery intent belongs to a different maintenance operation"
    );
    service.arm_recovery(&helper, &intent)?;
    #[cfg(unix)]
    Ready::wait(&dir, service, &plan)?;
    Ok(())
}

pub(crate) fn disarm_install(state_dir: &Path, service: &dyn Service) -> Result<()> {
    let state_dir = state_dir.canonicalize()?;
    let dir = directory(&state_dir, service, false)?;
    if let Ok(Armed::Install {
        state_dir: recorded,
        ..
    }) = crate::storage::load::<Armed>(&dir, INTENT)
    {
        ensure!(
            recorded == state_dir,
            "the recovery intent names another profile"
        );
        clear_intent(&dir)?;
        service.disarm_recovery()?;
    }
    Ok(())
}

pub(super) fn arm(host: &dyn Host, state_dir: &Path, journal: &Journal, pid: u32) -> Result<()> {
    let source = std::env::current_exe().context("find the recovery worker executable")?;
    arm_from(host, state_dir, journal, pid, &source)
}

pub(super) fn arm_from(
    host: &dyn Host,
    state_dir: &Path,
    journal: &Journal,
    pid: u32,
    source: &Path,
) -> Result<()> {
    save_helper(
        host.service(),
        state_dir,
        &Armed::Update(Intent {
            state_dir: state_dir.to_path_buf(),
            installed: journal.installed.clone(),
            previous_pid: pid,
            previous_version: journal.previous_version.clone(),
            previous_sha256: journal.previous_sha256.clone(),
            candidate_version: journal.candidate_version.clone(),
            candidate_sha256: journal.candidate_sha256.clone(),
            endpoint: journal.endpoint.clone(),
            peers: journal.witnesses.clone(),
        }),
        source,
    )
}

/// The previous updater runs the downloaded executable's self-check before it
/// arms its journal. Register recovery there so the old updater can hand off
/// without having to know the new worker protocol.
pub(super) async fn arm_legacy_driver(state_dir: &Path, endpoint: &str) -> Result<()> {
    let source = std::env::current_exe()?.canonicalize()?;
    let Some(dir) = source
        .parent()
        .filter(|dir| dir.file_name() == Some(STAGING.as_ref()))
    else {
        return Ok(());
    };
    if source.file_name()
        != Some(
            if cfg!(windows) {
                "candidate.exe"
            } else {
                "candidate"
            }
            .as_ref(),
        )
    {
        return Ok(());
    }

    let state_dir = state_dir.canonicalize()?;
    let identity = identify(&state_dir.join(cli::DIR_NAME)).await?;
    let previous = Version::parse(&identity.version).context("read the installed version")?;
    if previous >= Version::parse("0.6.0").expect("valid first recovery-worker version") {
        return Ok(());
    }
    let installed = PathBuf::from(
        identity
            .executable
            .context("the running service has no executable path")?,
    );
    let host = live(&state_dir)?;
    ensure!(
        identity.endpoint == endpoint
            && host.service().state()? == Manager::Running(identity.pid)
            && host.service().launches(&installed)?
            && staging_for(&installed)?.canonicalize()? == dir,
        "could not tie the staged update to its running service"
    );
    host.service().rollback_controllable()?;
    Staging::check(dir)?;
    host.service().trusts(dir)?;
    let lock_path = dir.join("lock");
    regular(&lock_path)?;
    host.service().trusts(&lock_path)?;
    let lock = fs::OpenOptions::new().write(true).open(&lock_path)?;
    match fs2::FileExt::try_lock_exclusive(&lock) {
        Ok(()) => bail!("the installed updater is not holding the staging lock"),
        Err(error) if contended(&error) => {}
        Err(error) => return Err(error).context("check who holds the staging lock"),
    };
    let peers = access_peers(&state_dir).await?;
    let endpoint = endpoint.to_owned();
    blocking(move || {
        save_helper(
            host.service(),
            &state_dir,
            &Armed::Update(Intent {
                state_dir: state_dir.clone(),
                previous_sha256: sha256_file(&installed)?,
                installed,
                previous_pid: identity.pid,
                previous_version: identity.version,
                candidate_version: env!("CARGO_PKG_VERSION").into(),
                candidate_sha256: sha256_file(&source)?,
                endpoint,
                peers,
            }),
            &source,
        )
    })
    .await?
}

fn contended(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::WouldBlock
        || error.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}

fn clear_intent(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Err(error) = fs::remove_file(dir.join(READY))
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error).context("remove the finished readiness acknowledgement");
    }
    if let Err(error) = fs::remove_file(dir.join(CANDIDATE))
        && error.kind() != io::ErrorKind::NotFound
    {
        return Err(error).context("remove the finished process record");
    }
    match fs::remove_file(dir.join(INTENT)) {
        Ok(()) => sync_dir(dir).context("record that recovery finished"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove the finished recovery intent"),
    }
}

pub(super) fn requested() -> bool {
    std::env::var_os(QUEUED).is_some_and(|mode| mode == MODE)
        || (cfg!(windows)
            && std::env::current_exe()
                .ok()
                .is_some_and(|path| path.file_name() == Some(helper_name().as_ref())))
}

pub(super) async fn run(state_dir: &Path) -> Result<i32> {
    let host = live(state_dir)?;
    let state_dir = state_dir.to_path_buf();
    host.service().verify_recovery_worker()?;
    let dir = directory(&state_dir, host.service(), false)?.canonicalize()?;
    let executable = std::env::current_exe()?.canonicalize()?;
    ensure!(
        executable == dir.join(helper_name()),
        "run the registered recovery worker"
    );
    Staging::check(&dir)?;
    host.service().trusts(&executable)?;
    let intent_file = dir.join(INTENT);
    match fs::symlink_metadata(&intent_file) {
        Ok(_) => regular(&intent_file)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error).context("inspect the recovery intent"),
    }
    host.service().trusts(&intent_file)?;
    let armed = crate::storage::load::<Armed>(&dir, INTENT)?;
    #[cfg(unix)]
    {
        let valid = match &armed {
            Armed::Install {
                state_dir: recorded,
                ..
            } => *recorded == state_dir,
            Armed::Update(record) => {
                record.state_dir == state_dir && host.service().launches(&record.installed)?
            }
        };
        ensure!(
            valid,
            "the recovery worker does not belong to this registered service"
        );
        Ready::record(&dir, &armed)?;
    }
    let intent = match armed {
        Armed::Install {
            state_dir: recorded,
            record_sha256,
        } => {
            ensure!(
                recorded == state_dir,
                "the recovery intent names another profile"
            );
            loop {
                match crate::installer::recover(&state_dir, Some(&record_sha256)).await? {
                    crate::installer::Recovered::InProgress => {
                        tokio::time::sleep(Timing::default().poll).await;
                    }
                    crate::installer::Recovered::Nothing
                    | crate::installer::Recovered::Restored => {
                        return Ok(0);
                    }
                }
            }
        }
        Armed::Update(intent) => intent,
    };
    #[cfg(windows)]
    ensure!(
        intent.state_dir == state_dir && host.service().launches(&intent.installed)?,
        "the recovery worker does not belong to this registered service"
    );
    let interrupt = Interrupts::listen().context("listen for recovery interruption")?;
    let recovered = blocking(move || {
        let timing = Timing::default();
        let (_maintenance, staging) = loop {
            if interrupt.interrupted() {
                return Ok(None);
            }
            // This observation must not depend on acquiring the old updater's lock.
            let _ = observe_candidate(host.as_ref(), &dir, &intent);
            if host.service().update_in_progress()? {
                std::thread::sleep(timing.poll);
                continue;
            }
            let Some(maintenance) = crate::installer::intent::lease(&state_dir)? else {
                std::thread::sleep(timing.poll);
                continue;
            };
            match Staging::open(&intent.installed, &state_dir, &|path| {
                host.service().trusts(path)
            }) {
                Ok(staging) => break (maintenance, staging),
                Err(error) if error.downcast_ref::<io::Error>().is_some_and(contended) => {
                    std::thread::sleep(timing.poll);
                }
                Err(error) => return Err(error),
            }
        };
        if crate::storage::load::<Armed>(&dir, INTENT)
            .is_ok_and(|current| current != Armed::Update(intent.clone()))
        {
            return Ok(None);
        }
        let Some(mut journal) = Journal::load(&state_dir)? else {
            clear_intent(&dir)?;
            host.service().disarm_recovery()?;
            return Ok(None);
        };
        ensure!(
            intent.matches(&journal),
            "the pending update is for another recovery worker"
        );
        if journal.phase == Phase::Switching && journal.retired_pid.is_none() {
            journal.retired_pid = Some(intent.previous_pid);
            journal.witnesses.clone_from(&intent.peers);
            journal.failed_candidate = recorded_candidate(&dir, &intent);
            journal.record(&state_dir, Phase::Switching)?;
        }
        let result = recover_locked(
            host.as_ref(),
            &state_dir,
            staging,
            journal,
            timing,
            interrupt.as_ref(),
        )?;
        // recover_locked consumed the staging lock. Retake it before
        // disarming so this worker cannot erase a newer updater's intent.
        if let Ok(_closed) = Staging::open(&intent.installed, &state_dir, &|path| {
            host.service().trusts(path)
        }) && Journal::load(&state_dir)?.is_none()
            && crate::storage::load::<Armed>(&dir, INTENT)
                .is_ok_and(|current| current == Armed::Update(intent))
        {
            clear_intent(&dir)?;
            host.service().disarm_recovery()?;
        }
        Ok::<_, anyhow::Error>(Some(result))
    })
    .await??;
    if let Some(result) = recovered {
        say(result);
    }
    Ok(0)
}

/// An old updater only understands local Identify. Its replacement reports
/// health through that channel once the already-authorized peers can return.
/// The saved recovery intent binds this to the staged release and profile.
pub(super) fn legacy_peers(profile: &Path, endpoint: &str) -> Option<Access> {
    let state_dir = profile.parent()?.canonicalize().ok()?;
    let journal = Journal::load(&state_dir).ok()??;
    if journal.phase != Phase::Switching
        || journal.retired_pid.is_some()
        || journal.endpoint != endpoint
        || journal.candidate_version != env!("CARGO_PKG_VERSION")
        || std::env::current_exe().ok()?.canonicalize().ok()?
            != journal.installed.canonicalize().ok()?
    {
        return None;
    }
    #[cfg(windows)]
    let staged = {
        let service = crate::background_service::managed(&state_dir).ok()?;
        let dir = directory(&state_dir, &service, false).ok()?;
        service.trusts(&dir).ok()?;
        dir
    };
    #[cfg(unix)]
    let staged = state_dir.join(DIRECTORY);
    Staging::check(&staged).ok()?;
    regular(&staged.join(INTENT)).ok()?;
    let Armed::Update(intent) = crate::storage::load(&staged, INTENT).ok()? else {
        return None;
    };
    (intent.state_dir == state_dir && intent.matches(&journal) && !intent.peers.is_empty())
        .then_some(intent.peers)
}
