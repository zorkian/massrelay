//! The update's recovery worker as a Task Scheduler task: registering it, proving that it
//! runs, disabling it and removing it. What it is and why is in `recovery_task`.

use std::mem::ManuallyDrop;

use windows::{
    Win32::{
        Foundation::{RPC_E_CHANGED_MODE, VARIANT_FALSE},
        System::{
            Com::{
                CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
                CoTaskMemFree, CoUninitialize,
            },
            TaskScheduler::{
                IExecAction, IRegisteredTask, ITaskDefinition, ITaskFolder, ITaskService,
                TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_CREATE_OR_UPDATE,
                TASK_DONT_ADD_PRINCIPAL_ACE, TASK_LOGON_S4U, TASK_LOGON_TYPE,
                TASK_RUNLEVEL_HIGHEST, TASK_RUNLEVEL_TYPE, TaskScheduler,
            },
            Variant::{VARIANT, VT_BSTR, VariantClear},
        },
    },
    core::{BSTR, Interface as _},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_ALREADY_EXISTS, ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0,
        WAIT_TIMEOUT,
    },
    Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, TOKEN_ELEVATION, TOKEN_GROUPS,
        TOKEN_INFORMATION_CLASS, TokenElevation, TokenGroups,
    },
    Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS, OPEN_EXISTING,
    },
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        SystemInformation::GetSystemTimeAsFileTime,
        Threading::{
            GetCurrentProcessId, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
            QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
    UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath},
};

use super::super::recovery_task::{self as task, ACK, Ack, Definition, HELPER};
use super::*;

/// The well-known group in every token of a batch logon, which is what Task Scheduler gives an
/// S4U task.
const BATCH: &str = "S-1-5-3";
/// A token group that is in force (`SE_GROUP_ENABLED`, in `winnt.h`).
const GROUP_ENABLED: u32 = 0x4;
/// `HRESULT_FROM_WIN32` of the errors Task Scheduler reports for a task that does not exist.
const NO_TASK: [u32; 2] = [0x8007_0002, 0x8007_0003];
const ELEVATION_REQUIRED: &str = "restoring the service may need to stop and start it, \
    which needs administrator rights. Run the command from an elevated MassRelay shell or \
    PowerShell under the account the service runs as. Nothing was changed";

impl Managed {
    fn task_name(&self) -> String {
        task::task_name(&self.name)
    }

    /// The SID of the account the service runs as.
    fn service_account(&self) -> Result<String> {
        service_account_sid(&config(&self.open(SERVICE_QUERY_CONFIG)?)?.account)
    }

    /// The directory that holds this profile's recovery helper, its intent and the worker's
    /// acknowledgement: `%ProgramData%\MassRelay\Recovery\SERVICE`. Each directory down to it
    /// that is missing is created with the administrators' permissions, readable by this
    /// account. Refused unless this process is elevated, and if any account but the
    /// administrators and the system could change it or any directory above it.
    pub(crate) fn configured_recovery_dir(&self) -> Result<PathBuf> {
        let [.., dir] = task::recovery_dirs(&program_data()?, &self.name);
        Ok(dir)
    }

    pub(crate) fn seal_recovery_file(&self, path: &Path) -> Result<()> {
        let configured = self.configured_recovery_dir()?.canonicalize()?;
        ensure!(
            path.parent()
                .context("the recovery file has no parent")?
                .canonicalize()?
                == configured,
            "the recovery file is outside the protected worker directory"
        );
        admin_only(&configured, Role::Staging)?;
        protect(path, &Account::current()?)
    }

    pub(crate) fn recovery_dir(&self) -> Result<PathBuf> {
        ensure!(is_administrator()?, ELEVATION_REQUIRED);
        protected_dir(&self.name)
    }

    /// Register this profile's recovery worker to run `helper`, which reads `intent` beside
    /// it, both in `recovery_dir`, and start it. Returns once the worker has said that it
    /// runs as the task, and can stop and start the service and replace its program. The
    /// caller holds what keeps any worker from acting until it is done (the staging lock or
    /// maintenance lease), so a worker already running is left to run.
    pub(crate) fn arm_recovery(&self, helper: &Path, intent: &Path) -> Result<()> {
        let dir = self.recovery_dir()?;
        let helper = in_recovery_dir(&dir, helper, HELPER)?;
        let intent_name = intent
            .file_name()
            .and_then(OsStr::to_str)
            .context("the recovery intent has no file name")?;
        let intent = in_recovery_dir(&dir, intent, intent_name)?;
        for path in [&helper, &intent] {
            admin_only(path, Role::Program)?;
        }
        let account = Account::current()?;
        ensure!(
            self.service_account()? == account.sid,
            "the service {} runs as another account. Run 'massrelay update' as that account. \
             Nothing was changed",
            self.name
        );
        let helper_text = super::super::plain(&helper)?;
        let system_dir = super::super::plain(&system_directory()?)?;
        let definition = Definition {
            service: &self.name,
            account: &account.sid,
            helper: &helper_text,
            state_dir: &self.dir,
            system_dir: &system_dir,
        };

        let scheduler = Scheduler::connect()?;
        let name = self.task_name();
        let armed_at = now();
        let already_running = match scheduler.task(&name)? {
            Some(existing) => {
                ensure!(
                    Registered::read(&existing)?.ours,
                    "a scheduled task named {name} exists that massrelay update did not \
                     register, so it was left as it is. Nothing was changed"
                );
                // SAFETY: a live COM interface; no flags.
                unsafe { existing.GetInstances(0)?.Count()? > 0 }
            }
            None => false,
        };
        let registered = scheduler.register(&name, &definition)?;
        let armed = check_registered(&registered, &definition)
            .and_then(|()| await_worker(&registered, &dir, &definition, armed_at, already_running));
        if armed.is_err() {
            // Nothing is left to start on its own. A refusal of the update clears its intent.
            // SAFETY: a live COM interface.
            let _ = unsafe { registered.SetEnabled(VARIANT_FALSE) };
        }
        armed.context("could not arm recovery of the update. Nothing was changed")
    }

    /// For the worker, before it acts: refuse unless this process is what the profile's task
    /// runs, from `recovery_dir`, and can do what recovery does. Either way, say so to whatever
    /// is arming it, in the acknowledgement beside the helper.
    pub(crate) fn verify_recovery_worker(&self) -> Result<()> {
        let dir = self.recovery_dir()?;
        let executable = env::current_exe()?;
        let executable = in_recovery_dir(&dir, &executable, HELPER)
            .context("run the registered recovery worker")?;
        let this = Process::open(
            // SAFETY: reads this process's ID.
            unsafe { GetCurrentProcessId() },
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
        )?
        .context("open this process")?;
        let checked = self.check_worker(&this, &executable);
        let ack = Ack {
            pid: this.pid,
            created: this.created,
            refused: checked.as_ref().err().map(|error| format!("{error:#}")),
        };
        let written = write_ack(&dir, &ack);
        checked?;
        written
    }

    fn check_worker(&self, this: &Process, executable: &Path) -> Result<()> {
        admin_only(executable, Role::Program)?;
        let account = self.service_account()?;
        let helper = super::super::plain(executable)?;
        let definition = Definition {
            service: &self.name,
            account: &account,
            helper: &helper,
            state_dir: &self.dir,
            system_dir: "",
        };
        let scheduler = Scheduler::connect()?;
        let name = self.task_name();
        let registered = scheduler
            .task(&name)?
            .with_context(|| format!("there is no scheduled task {name}"))?;
        ensure!(
            Registered::read(&registered)?.is(&definition)?,
            "the scheduled task {name} does not run this recovery worker"
        );
        let token = this.token()?;
        ensure!(
            token.user == account,
            "the recovery worker runs as another account than the service"
        );
        ensure!(
            token.batch,
            "the recovery worker was not started by Task Scheduler (its logon is not a batch \
             logon)"
        );
        ensure!(token.elevated, "the recovery worker is not elevated");
        let parent = parent_of(this.pid)?;
        let scheduler = schedule_service_process()?;
        ensure!(
            parent != 0 && parent == scheduler,
            "the recovery worker was not started by the Task Scheduler service (its parent is \
             process {parent}, the service's is {scheduler})"
        );
        self.can_recover()
    }

    /// Open, and close again, everything a recovery uses, with the rights it uses them with:
    /// the service, to read and start it; its process, to end a failed one; and the installed
    /// program and its directory, to put the previous release back.
    fn can_recover(&self) -> Result<()> {
        let service = self
            .open(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START)
            .context("the recovery worker may not start the service")?;
        let pid = process_status(&service)?.dwProcessId;
        if pid != 0 {
            Process::open(pid, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION)
                .context("the recovery worker may not end a failed service")?;
        }
        let program = registered_program(&config(&service)?.command)?;
        let directory = program
            .parent()
            .context("the installed program has no directory")?;
        open_for(&program, DELETE, 0)
            .context("the recovery worker may not replace the installed program")?;
        open_for(directory, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS)
            .context("the recovery worker may not write beside the installed program")?;
        Ok(())
    }

    /// Disable the profile's worker, so that nothing runs until the next update arms it.
    /// Refused while the update journal exists.
    pub(crate) fn disarm_recovery(&self) -> Result<()> {
        ensure!(
            !Path::new(&self.dir)
                .join(crate::update::JOURNAL)
                .try_exists()?,
            "the update is unfinished, so its recovery stays registered"
        );
        let scheduler = Scheduler::connect()?;
        let name = self.task_name();
        let Some(registered) = scheduler.task(&name)? else {
            return Ok(());
        };
        ensure!(
            Registered::read(&registered)?.ours,
            "a scheduled task named {name} exists that massrelay update did not register, so \
             it was left as it is"
        );
        // SAFETY: a live COM interface.
        unsafe { registered.SetEnabled(VARIANT_FALSE) }.context("disable the recovery worker")?;
        Ok(())
    }

    /// For uninstall: remove the profile's worker, if it is the task that runs `helper` for
    /// this profile, as the service's account, and nothing is left for it to do. Refused while
    /// `intent` or the update journal exists, or an instance runs.
    pub(crate) fn remove_recovery(&self, helper: &Path, intent: &Path) -> Result<()> {
        for unfinished in [
            intent.to_path_buf(),
            Path::new(&self.dir).join(crate::update::JOURNAL),
        ] {
            ensure!(
                fs::symlink_metadata(&unfinished)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound),
                "{} exists, so the recovery worker still has work and was not removed",
                unfinished.display()
            );
        }
        let scheduler = Scheduler::connect()?;
        let name = self.task_name();
        let Some(registered) = scheduler.task(&name)? else {
            return Ok(());
        };
        let helper = match helper.parent().map(Path::canonicalize) {
            Some(Ok(dir)) => dir.join(helper.file_name().context("no helper file name")?),
            _ => helper.to_path_buf(),
        };
        let expected = Definition {
            service: &self.name,
            account: &self.service_account()?,
            helper: &super::super::plain(&helper)?,
            state_dir: &self.dir,
            system_dir: "",
        };
        ensure!(
            Registered::read(&registered)?.is(&expected)?,
            "the scheduled task {name} does not run this profile's recovery worker, so it was \
             left as it is"
        );
        // SAFETY: a live COM interface; no flags.
        ensure!(
            unsafe { registered.GetInstances(0)?.Count()? } == 0,
            "the recovery worker is running, so it was not removed. Run uninstall again once it \
             has finished"
        );
        // SAFETY: a live COM interface; the name is the task's in the root folder.
        unsafe { scheduler.folder.DeleteTask(&BSTR::from(name.as_str()), 0) }
            .context("remove the recovery worker's scheduled task")?;
        Ok(())
    }
}

/// The protected directory of the service `service`, `recovery_dirs`, with each directory
/// down to it that is missing created with the administrators' permissions, readable by
/// this account. Refused if any account but the administrators and the system could change
/// it or any directory above it. Only an elevated process can create one.
pub(super) fn protected_dir(service: &str) -> Result<PathBuf> {
    let account = Account::current()?;
    let protected = Descriptor::parse(&task::protected_sddl(&account.sid))?;
    let dirs = task::recovery_dirs(&program_data()?, service);
    for dir in &dirs {
        create_protected(dir, &protected)?;
    }
    let [.., dir] = dirs;
    admin_only(&dir, Role::Staging)?;
    Ok(dir)
}

/// Give `path`, a file in a protected directory, that directory's security of its own, as
/// it is created (`task::protected_sddl`), and refuse it unless only administrators and the
/// system can then change it.
pub(super) fn protect(path: &Path, account: &Account) -> Result<()> {
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        SetFileSecurityW,
    };

    let descriptor = Descriptor::parse(&task::protected_sddl(&account.sid))?;
    let name = wide(path)?;
    // SAFETY: the name and security descriptor are live for the call.
    ensure!(
        unsafe {
            SetFileSecurityW(
                name.as_ptr(),
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor.0,
            )
        } != 0,
        "protect {}: {}",
        path.display(),
        io::Error::last_os_error()
    );
    admin_only(path, Role::Program)
}

/// `path`, which must be the regular file `name` in `dir`, reached without a link.
pub(super) fn in_recovery_dir(dir: &Path, path: &Path, name: &str) -> Result<PathBuf> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("find {}", path.display()))?;
    ensure!(
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "{} must be a regular file",
        path.display()
    );
    let resolved = super::super::plain(&path.canonicalize()?)?;
    let expected = dir.join(name);
    ensure!(
        path.file_name() == Some(name.as_ref())
            && resolved.eq_ignore_ascii_case(&super::super::plain(&expected)?),
        "{} must be {}, where only administrators can change it",
        path.display(),
        expected.display()
    );
    Ok(expected)
}

/// Refuse `path` if anyone but the administrators and the system could change it or any
/// directory above it, or if it is reached through a link. `leaf` is what it is: a program
/// or file the worker reads, whose directory Windows also loads DLLs from, or a directory
/// whose contents the worker runs or reads.
pub(super) fn admin_only(path: &Path, leaf: Role) -> Result<()> {
    for (depth, part) in path.ancestors().enumerate() {
        let role = match (depth, leaf) {
            (0, role) => role,
            (1, Role::Program) => Role::Staging,
            _ => Role::Ancestor,
        };
        // A drive's root has no entry of its own to be a reparse point.
        if part.parent().is_some() {
            let attributes = fs::symlink_metadata(part)
                .with_context(|| format!("find {}", part.display()))?
                .file_attributes();
            ensure!(
                attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "{} is a link or mount point, which the recovery worker does not run through",
                part.display()
            );
        }
        if let Some(sid) = task::unelevated_writer(&security(part)?, role) {
            bail!(
                "{} can change {}, so an elevated recovery worker may not run or read anything \
                 there. If it is not MassRelay's, remove it from an elevated PowerShell and run \
                 again. Nothing was changed",
                describe(sid),
                part.display()
            );
        }
    }
    Ok(())
}

/// Create the directory `path` with `descriptor`, unless something is there already, which
/// is then left to `admin_only` to judge, never taken over.
pub(super) fn create_protected(path: &Path, descriptor: &Descriptor) -> Result<()> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = wide(path)?;
    // SAFETY: the name is NUL-terminated and the descriptor is live.
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
        let code = last_error();
        if code != ERROR_ALREADY_EXISTS {
            return Err(os_error(code).context(format!("create {}", path.display())));
        }
    }
    Ok(())
}

/// The machine's shared program data directory, `%ProgramData%`, from the shell rather than
/// from the environment.
pub(super) fn program_data() -> Result<PathBuf> {
    let mut path = null_mut();
    // SAFETY: a known folder ID, no flags and no token; `path` receives a string freed below.
    let result = unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, null_mut(), &mut path) };
    // SAFETY: `path` is null or the NUL-terminated string just allocated.
    let text = unsafe { text(path) };
    // SAFETY: allocated by SHGetKnownFolderPath, even on failure, and not used again.
    unsafe { CoTaskMemFree(Some(path.cast_const().cast())) };
    ensure!(
        result >= 0,
        "find the ProgramData directory: {}",
        windows::core::Error::from(windows::core::HRESULT(result))
    );
    Ok(PathBuf::from(super::super::plain(
        &PathBuf::from(text).canonicalize()?,
    )?))
}

/// Wait for the worker's acknowledgement, starting it unless an instance runs already.
fn await_worker(
    registered: &IRegisteredTask,
    dir: &Path,
    definition: &Definition,
    armed_at: u64,
    already_running: bool,
) -> Result<()> {
    if !already_running {
        // SAFETY: a live COM interface; an empty variant passes no parameters.
        unsafe { registered.Run(&VARIANT::default()) }.context("start the recovery worker")?;
    }
    let deadline = Instant::now() + crate::update::MANAGER_LIMIT;
    let mut last = None;
    loop {
        // Anything that is not a whole acknowledgement may still become one.
        if let Ok(ack) = Ack::parse(&fs::read_to_string(dir.join(ACK)).unwrap_or_default())
            && ack.answers(armed_at, already_running)
        {
            if let Some(reason) = ack.refused {
                bail!("the recovery worker refused to run: {reason}");
            }
            match confirm(&ack, definition) {
                Ok(()) => return Ok(()),
                Err(error) => last = Some(error),
            }
        }
        if Instant::now() >= deadline {
            // SAFETY: a live COM interface.
            let result = unsafe { registered.LastTaskResult() }.unwrap_or(0x0004_1303);
            let seconds = crate::update::MANAGER_LIMIT.as_secs();
            return Err(match last {
                Some(error) => error.context(format!(
                    "the recovery worker did not keep running: {}",
                    task::explain_result(result)
                )),
                None => anyhow!(
                    "the recovery worker did not report within {seconds} seconds: {}",
                    task::explain_result(result)
                ),
            });
        }
        thread::sleep(POLL);
    }
}

/// Check, from outside, the process that acknowledged: still the same process and alive,
/// running the helper, as the account, in a batch logon, elevated.
fn confirm(ack: &Ack, definition: &Definition) -> Result<()> {
    let process = Process::open(
        ack.pid,
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
    )?
    .context("the recovery worker ended after it started")?;
    ensure!(
        process.created == ack.created,
        "the recovery worker ended after it started"
    );
    ensure!(
        process.alive()?,
        "the recovery worker ended after it started"
    );
    ensure!(
        process.image()?.eq_ignore_ascii_case(definition.helper),
        "process {} is not the recovery worker",
        ack.pid
    );
    let token = process.token()?;
    ensure!(
        token.user == definition.account && token.batch,
        "process {} is not the recovery worker's task",
        ack.pid
    );
    ensure!(
        token.elevated,
        "the recovery worker that is running is not elevated. Run 'massrelay update' again \
         once it has ended"
    );
    Ok(())
}

/// Write the acknowledgement beside the helper, whole: a new file renamed into place.
fn write_ack(dir: &Path, ack: &Ack) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .context("write the recovery worker's acknowledgement")?;
    io::Write::write_all(file.as_file_mut(), ack.render().as_bytes())?;
    file.as_file().sync_all()?;
    file.persist(dir.join(ACK))
        .map_err(|error| error.error)
        .context("write the recovery worker's acknowledgement")?;
    Ok(())
}

/// The program a service command line starts: the quoted path at its start.
fn registered_program(command: &str) -> Result<PathBuf> {
    command
        .strip_prefix('"')
        .and_then(|rest| rest.split_once('"'))
        .map(|(program, _)| PathBuf::from(program))
        .context("the service's command line does not start with its program")
}

/// Open `path` with `access` and close it again, for the access check alone.
fn open_for(path: &Path, access: u32, flags: u32) -> Result<()> {
    let name = wide(path)?;
    // SAFETY: the path is NUL-terminated; nothing else is passed.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            flags | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error()).with_context(|| format!("open {}", path.display()));
    }
    // SAFETY: a new handle owned here.
    unsafe { CloseHandle(handle) };
    Ok(())
}

/// A security descriptor made from SDDL.
pub(super) struct Descriptor(pub(super) *mut c_void);

impl Descriptor {
    pub(super) fn parse(sddl: &str) -> Result<Self> {
        let text = wide(sddl)?;
        let mut descriptor = null_mut();
        // SAFETY: `text` is NUL-terminated and the output is writable.
        ensure!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    text.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            } != 0,
            "read the security descriptor {sddl:?}: {}",
            io::Error::last_os_error()
        );
        Ok(Self(descriptor))
    }

    fn security(&self, what: &str) -> Result<Security> {
        read_security(Path::new(what), |owner, dacl, descriptor| {
            let (mut present, mut defaulted) = (0, 0);
            // SAFETY: a valid descriptor; the outputs point into it, and `read_security`
            // frees the copy made here.
            unsafe {
                if GetSecurityDescriptorOwner(self.0, owner, &mut defaulted) == 0
                    || GetSecurityDescriptorDacl(self.0, &mut present, dacl, &mut defaulted) == 0
                {
                    return last_error();
                }
                if present == 0 {
                    *dacl = null_mut();
                }
            }
            *descriptor = null_mut();
            0
        })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

/// Now, as a `FILETIME` in 100-nanosecond units.
pub(super) fn now() -> u64 {
    let mut time = FILETIME::default();
    // SAFETY: `time` is writable.
    unsafe { GetSystemTimeAsFileTime(&mut time) };
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}

/// The process of the Task Scheduler service.
pub(super) fn schedule_service_process() -> Result<u32> {
    let manager = manager(SC_MANAGER_CONNECT)?;
    let service = open(&manager, &wide("Schedule")?, SERVICE_QUERY_STATUS)?
        .context("Task Scheduler is not installed")?;
    Ok(process_status(&service)?.dwProcessId)
}

/// The process that created `pid`.
pub(super) fn parent_of(pid: u32) -> Result<u32> {
    // SAFETY: plain arguments; the snapshot is closed below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    ensure!(
        snapshot != INVALID_HANDLE_VALUE,
        "list processes: {}",
        io::Error::last_os_error()
    );
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut parent = None;
    // SAFETY: the snapshot is open and `entry` is writable with its size set.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        if entry.th32ProcessID == pid {
            parent = Some(entry.th32ParentProcessID);
            break;
        }
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: the snapshot is open and not used again.
    unsafe { CloseHandle(snapshot) };
    parent.with_context(|| format!("process {pid} is not listed"))
}

/// One process, held open, with its creation time.
pub(super) struct Process {
    pub(super) handle: HANDLE,
    pub(super) pid: u32,
    pub(super) created: u64,
}

impl Drop for Process {
    fn drop(&mut self) {
        // SAFETY: the handle is open and not used again.
        unsafe { CloseHandle(self.handle) };
    }
}

impl Process {
    /// Its handle, which the caller then owns.
    pub(super) fn into_handle(self) -> HANDLE {
        ManuallyDrop::new(self).handle
    }
}

/// What a process's token says about it.
pub(super) struct Token {
    pub(super) user: String,
    pub(super) batch: bool,
    pub(super) elevated: bool,
}

impl Process {
    /// `None` if no process has the ID `pid`. `access` must include query access.
    pub(super) fn open(pid: u32, access: u32) -> Result<Option<Self>> {
        // SAFETY: plain arguments; a null handle reports failure.
        let handle = unsafe { OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return match last_error() {
                ERROR_INVALID_PARAMETER => Ok(None),
                code => Err(os_error(code).context(format!("open process {pid}"))),
            };
        }
        let mut process = Self {
            handle,
            pid,
            created: 0,
        };
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: the handle has query access and the times are writable.
        ensure!(
            unsafe { GetProcessTimes(handle, created, exited, kernel, user) } != 0,
            "read when process {pid} started: {}",
            io::Error::last_os_error()
        );
        process.created =
            u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
        Ok(Some(process))
    }

    /// Whether it still runs. Needs synchronize access.
    pub(super) fn alive(&self) -> Result<bool> {
        // SAFETY: the handle is open.
        match unsafe { WaitForSingleObject(self.handle, 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => bail!(
                "wait for process {}: {}",
                self.pid,
                io::Error::last_os_error()
            ),
        }
    }

    /// The drive-letter path of its executable.
    pub(super) fn image(&self) -> Result<String> {
        let mut buffer = vec![0u16; 32_768];
        let mut len = buffer.len() as u32;
        // SAFETY: the handle has query access and the buffer is writable for `len` units.
        ensure!(
            unsafe {
                QueryFullProcessImageNameW(
                    self.handle,
                    PROCESS_NAME_WIN32,
                    buffer.as_mut_ptr(),
                    &mut len,
                )
            } != 0,
            "find the executable of process {}: {}",
            self.pid,
            io::Error::last_os_error()
        );
        Ok(String::from_utf16_lossy(&buffer[..len as usize]))
    }

    pub(super) fn token(&self) -> Result<Token> {
        let mut token = null_mut();
        // SAFETY: the handle has query access; `token` is closed below.
        ensure!(
            unsafe { OpenProcessToken(self.handle, TOKEN_QUERY, &mut token) } != 0,
            "read the token of process {}: {}",
            self.pid,
            io::Error::last_os_error()
        );
        let read = (|| {
            let user = token_information(token, TokenUser)?;
            // SAFETY: the buffer holds a TOKEN_USER, whose SID points into it.
            let user = sid_text(unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid })?;
            let groups = token_information(token, TokenGroups)?;
            let mut batch = false;
            // SAFETY: the buffer holds a TOKEN_GROUPS with `GroupCount` entries, whose SIDs
            // point into it.
            unsafe {
                let groups = &*groups.as_ptr().cast::<TOKEN_GROUPS>();
                let entries =
                    std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize);
                for entry in entries {
                    if entry.Attributes & GROUP_ENABLED != 0 && sid_text(entry.Sid)? == BATCH {
                        batch = true;
                    }
                }
            }
            let elevation = token_information(token, TokenElevation)?;
            // SAFETY: the buffer holds a TOKEN_ELEVATION.
            let elevated =
                unsafe { (*elevation.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated } != 0;
            Ok(Token {
                user,
                batch,
                elevated,
            })
        })();
        // SAFETY: opened above and not used again.
        unsafe { CloseHandle(token) };
        read
    }
}

/// One class of information about an open token, in a buffer aligned for its structure.
fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>> {
    let mut needed = 0u32;
    // SAFETY: a size query; nothing is written but `needed`.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut needed) };
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: the buffer is writable for at least `needed` bytes.
    ensure!(
        unsafe {
            GetTokenInformation(
                token,
                class,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } != 0,
        "read a process token: {}",
        io::Error::last_os_error()
    );
    Ok(buffer)
}

// ----------------------------------------------------------- task scheduler

/// COM on this thread, for as long as this is kept.
struct Com {
    uninitialize: bool,
}

impl Com {
    fn init() -> Result<Self> {
        // SAFETY: no reserved pointer; the matching uninitialize is in `drop`.
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if result.is_ok() {
            return Ok(Self { uninitialize: true });
        }
        // The thread already has COM in another model, which serves as well.
        ensure!(
            result == RPC_E_CHANGED_MODE,
            "start COM for Task Scheduler: {}",
            windows::core::Error::from(result)
        );
        Ok(Self {
            uninitialize: false,
        })
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.uninitialize {
            // SAFETY: matches the successful initialize in `init`.
            unsafe { CoUninitialize() };
        }
    }
}

/// A string `VARIANT`, freed when dropped.
struct Text(VARIANT);

impl Text {
    fn new(text: &str) -> Self {
        let mut variant = VARIANT::default();
        // SAFETY: a zeroed VARIANT is empty; this makes it own a BSTR, which `VariantClear`
        // frees.
        unsafe {
            let inner = &mut *variant.Anonymous.Anonymous;
            inner.vt = VT_BSTR;
            inner.Anonymous.bstrVal = ManuallyDrop::new(BSTR::from(text));
        }
        Self(variant)
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        // SAFETY: a VARIANT made by `new`.
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

/// Task Scheduler's root folder. Declared before `_com`, so it is released first.
pub(super) struct Scheduler {
    pub(super) folder: ITaskFolder,
    #[cfg(test)]
    service: ITaskService,
    _com: Com,
}

impl Scheduler {
    pub(super) fn connect() -> Result<Self> {
        let com = Com::init()?;
        // SAFETY: COM is initialized on this thread.
        let service: ITaskService =
            unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }
                .context("open Task Scheduler")?;
        let local = VARIANT::default();
        // SAFETY: empty variants connect to this computer as this account.
        unsafe { service.Connect(&local, &local, &local, &local) }
            .context("connect to Task Scheduler")?;
        // SAFETY: a connected service.
        let folder = unsafe { service.GetFolder(&BSTR::from(r"\")) }
            .context("open Task Scheduler's root folder")?;
        Ok(Self {
            folder,
            #[cfg(test)]
            service,
            _com: com,
        })
    }

    pub(super) fn task(&self, name: &str) -> Result<Option<IRegisteredTask>> {
        // SAFETY: a live folder.
        match unsafe { self.folder.GetTask(&BSTR::from(name)) } {
            Ok(task) => Ok(Some(task)),
            Err(error) if NO_TASK.contains(&(error.code().0 as u32)) => Ok(None),
            Err(error) => Err(error).with_context(|| format!("read the scheduled task {name}")),
        }
    }

    /// Create or replace the task, with its own security descriptor.
    fn register(&self, name: &str, definition: &Definition) -> Result<IRegisteredTask> {
        self.register_xml(name, &definition.xml()?, &definition.sddl())
    }

    /// Create or replace the task `xml` defines, with the security descriptor `sddl`.
    pub(super) fn register_xml(
        &self,
        name: &str,
        xml: &str,
        sddl: &str,
    ) -> Result<IRegisteredTask> {
        let (empty, sddl) = (VARIANT::default(), Text::new(sddl));
        // SAFETY: a live folder; an empty user takes the XML's principal, and an S4U logon
        // stores no password.
        unsafe {
            self.folder.RegisterTask(
                &BSTR::from(name),
                &BSTR::from(xml),
                TASK_CREATE_OR_UPDATE.0 | TASK_DONT_ADD_PRINCIPAL_ACE.0,
                &empty,
                &empty,
                TASK_LOGON_S4U,
                &sddl.0,
            )
        }
        .with_context(|| format!("register the scheduled task {name}"))
    }

    /// A definition parsed and validated by Task Scheduler, registered nowhere.
    #[cfg(test)]
    fn parse(&self, xml: &str) -> Result<ITaskDefinition> {
        // SAFETY: a connected service; no flags.
        let definition = unsafe { self.service.NewTask(0) }?;
        // SAFETY: a live definition.
        unsafe { definition.SetXmlText(&BSTR::from(xml)) }
            .context("Task Scheduler refused the definition")?;
        Ok(definition)
    }
}

/// What a registered task runs, and as whom.
pub(super) struct Registered {
    pub(super) ours: bool,
    /// Every action's type, path and arguments.
    actions: Vec<(TASK_ACTION_TYPE, String, String)>,
    user: String,
    logon: TASK_LOGON_TYPE,
    level: TASK_RUNLEVEL_TYPE,
}

impl Registered {
    pub(super) fn read(task: &IRegisteredTask) -> Result<Self> {
        // SAFETY: a live task.
        Self::of(&unsafe { task.Definition() }?)
    }

    fn of(definition: &ITaskDefinition) -> Result<Self> {
        let mut description = BSTR::new();
        let mut user = BSTR::new();
        let (mut logon, mut level) = (TASK_LOGON_TYPE::default(), TASK_RUNLEVEL_TYPE::default());
        let mut count = 0;
        let mut actions = Vec::new();
        // SAFETY: live interfaces; every output is writable.
        unsafe {
            definition
                .RegistrationInfo()?
                .Description(&mut description)?;
            let principal = definition.Principal()?;
            principal.UserId(&mut user)?;
            principal.LogonType(&mut logon)?;
            principal.RunLevel(&mut level)?;
            let collection = definition.Actions()?;
            collection.Count(&mut count)?;
            for index in 1..=count {
                let action = collection.get_Item(index)?;
                let mut kind = TASK_ACTION_TYPE::default();
                action.Type(&mut kind)?;
                let (mut path, mut arguments) = (BSTR::new(), BSTR::new());
                if kind == TASK_ACTION_EXEC {
                    let exec: IExecAction = action.cast()?;
                    exec.Path(&mut path)?;
                    exec.Arguments(&mut arguments)?;
                }
                actions.push((kind, path.to_string(), arguments.to_string()));
            }
        }
        Ok(Self {
            ours: description.to_string().ends_with(task::MARKER),
            actions,
            user: user.to_string(),
            logon,
            level,
        })
    }

    /// Whether its one action runs `command` with `arguments`.
    fn runs_program(&self, command: &str, arguments: &str) -> bool {
        matches!(
            &self.actions[..],
            [(TASK_ACTION_EXEC, path, given)]
                if path.eq_ignore_ascii_case(command) && given == arguments
        )
    }

    /// Whether it is the task `definition` describes: one `massrelay update` registered, that
    /// runs the helper with an S4U logon of the account, elevated.
    fn is(&self, definition: &Definition) -> Result<bool> {
        self.is_program(
            &definition.command()?,
            &definition.arguments()?,
            definition.account,
        )
    }

    /// Whether it is a task `massrelay update` registered that runs `command` with
    /// `arguments` alone, with an S4U logon of `account`, elevated.
    pub(super) fn is_program(&self, command: &str, arguments: &str, account: &str) -> Result<bool> {
        Ok(self.ours
            && self.runs_program(command, arguments)
            && self.user_is(account)?
            && self.logon == TASK_LOGON_S4U
            && self.level == TASK_RUNLEVEL_HIGHEST)
    }

    /// Whether it runs as the account `sid`. Task Scheduler may give the account by name.
    fn user_is(&self, sid: &str) -> Result<bool> {
        Ok(if self.user.starts_with("S-1-") {
            self.user.eq_ignore_ascii_case(sid)
        } else {
            service_account_sid(&self.user)? == sid
        })
    }
}

/// Refuse a registration that is not the task `definition` describes, or whose security lets
/// anyone but the administrators and the system change it.
fn check_registered(task: &IRegisteredTask, definition: &Definition) -> Result<()> {
    ensure!(
        Registered::read(task)?.is(definition)?,
        "Task Scheduler did not register the recovery worker as it was defined"
    );
    check_task_security(task, "the elevated recovery worker's task")
}

/// Refuse `task`, `what`, if its security lets anyone but the administrators and the system
/// change it.
pub(super) fn check_task_security(task: &IRegisteredTask, what: &str) -> Result<()> {
    // SAFETY: a live task.
    let sddl = unsafe {
        task.GetSecurityDescriptor((OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) as i32)
    }
    .with_context(|| format!("read the security of {what}"))?;
    let security = Descriptor::parse(&sddl.to_string())?.security(what)?;
    if let Some(sid) = task::unelevated_writer(&security, Role::Program) {
        bail!("{} could change {what}", describe(sid));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition<'a>(
        account: &'a str,
        helper: &'a str,
        dir: &'a str,
        system: &'a str,
    ) -> Definition<'a> {
        Definition {
            service: "MassRelay-0123456789abcdef",
            account,
            helper,
            state_dir: dir,
            system_dir: system,
        }
    }

    /// Task Scheduler itself parses the definition, without registering anything, and reads
    /// back the principal and action that arming and the worker check.
    #[test]
    fn task_scheduler_accepts_the_definition_as_written() -> Result<()> {
        let account = Account::current()?;
        let system = super::super::super::plain(&system_directory()?)?;
        let helper = r"C:\ProgramData\MassRelay\Recovery\A&B (x)\recovery-helper.exe";
        let definition = definition(&account.sid, helper, r"C:\Users\A&B (x)\massrelay", &system);
        let scheduler = Scheduler::connect()?;
        let parsed = Registered::of(&scheduler.parse(&definition.xml()?)?)?;
        assert!(parsed.is(&definition)?);
        // Another helper, or another profile's, is not this task.
        let other = Definition {
            helper: r"C:\ProgramData\MassRelay\Recovery\B\recovery-helper.exe",
            ..definition
        };
        assert!(!parsed.is(&other)?);
        let other = Definition {
            state_dir: r"C:\Users\other",
            ..definition
        };
        assert!(!parsed.is(&other)?);
        Ok(())
    }

    #[test]
    fn neither_the_task_nor_the_recovery_directory_can_be_changed_unelevated() -> Result<()> {
        let account = Account::current()?;
        let task = definition(&account.sid, r"C:\h.exe", r"C:\s", r"C:\w");
        let security = Descriptor::parse(&task.sddl())?.security("the task")?;
        assert_eq!(task::unelevated_writer(&security, Role::Program), None);
        let security = Descriptor::parse(&task::protected_sddl(&account.sid))?.security("a dir")?;
        assert_eq!(task::unelevated_writer(&security, Role::Staging), None);
        // The account reads it, so the update's own checks of the account's paths pass.
        assert_eq!(
            super::super::super::untrusted(&security, Role::Staging, &account.sid),
            None
        );
        Ok(())
    }

    /// Only an elevated process can create the protected directory, which is then as
    /// `admin_only` requires; a temporary directory in the account's profile never is.
    #[test]
    fn a_protected_directory_is_made_only_elevated_and_only_it_passes() -> Result<()> {
        let temp = tempfile::tempdir()?;
        assert!(admin_only(temp.path(), Role::Staging).is_err());
        let account = Account::current()?;
        let protected = Descriptor::parse(&task::protected_sddl(&account.sid))?;
        let dir = temp.path().join("protected");
        let created = create_protected(&dir, &protected);
        if !is_administrator()? {
            // Not even created with another owner.
            assert!(created.is_err());
            assert!(!dir.exists());
            return Ok(());
        }
        created?;
        // Its own security is right, though the account's profile above it is not.
        let security = security(&dir)?;
        assert_eq!(security.owner, super::super::super::ADMINISTRATORS);
        assert_eq!(task::unelevated_writer(&security, Role::Staging), None);
        assert!(admin_only(&dir, Role::Staging).is_err());
        // What is there already is left as it is.
        create_protected(&dir, &protected)?;
        let plain = temp.path().join("plain");
        fs::create_dir(&plain)?;
        create_protected(&plain, &protected)?;
        assert_ne!(security_of(&plain)?, super::super::super::ADMINISTRATORS);
        Ok(())
    }

    fn security_of(path: &Path) -> Result<String> {
        Ok(security(path)?.owner)
    }

    /// What Windows itself keeps in the system directory is a place only administrators
    /// change.
    #[test]
    fn the_system_directory_is_only_the_administrators() -> Result<()> {
        let system = system_directory()?;
        admin_only(&system.join("cmd.exe"), Role::Program)?;
        let data = program_data()?;
        // ProgramData itself is a fine ancestor, but anyone may add files to it.
        admin_only(&data, Role::Ancestor)?;
        assert!(admin_only(&data, Role::Staging).is_err());
        Ok(())
    }

    /// This test process is not a scheduled task: the worker's checks refuse it, and what it
    /// knows of itself is what arming checks from outside.
    #[test]
    fn a_process_that_task_scheduler_did_not_start_is_not_the_worker() -> Result<()> {
        // SAFETY: reads this process's ID.
        let pid = unsafe { GetCurrentProcessId() };
        let this = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE)?
            .context("open this process")?;
        assert!(this.alive()?);
        let image = super::super::super::plain(&env::current_exe()?.canonicalize()?)?;
        assert!(this.image()?.eq_ignore_ascii_case(&image));
        let token = this.token()?;
        assert_eq!(token.user, Account::current()?.sid);
        assert_eq!(token.elevated, is_administrator()?);
        // Tests are run from a console or a service, never as a batch logon.
        assert!(!token.batch);
        assert_ne!(parent_of(pid)?, 0);
        assert_ne!(parent_of(pid)?, schedule_service_process()?);
        let again = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?.context("reopen")?;
        assert_eq!(again.created, this.created);
        assert!(this.created <= now());
        Ok(())
    }

    #[test]
    fn an_acknowledgement_replaces_the_last_one_whole() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let first = Ack {
            pid: 1,
            created: 2,
            refused: Some("no".into()),
        };
        write_ack(dir.path(), &first)?;
        let second = Ack {
            pid: 3,
            created: 4,
            refused: None,
        };
        write_ack(dir.path(), &second)?;
        assert_eq!(
            Ack::parse(&fs::read_to_string(dir.path().join(ACK))?)?,
            second
        );
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn the_registered_program_is_the_quoted_start_of_the_command_line() -> Result<()> {
        assert_eq!(
            registered_program(r#""C:\Program Files\m.exe" --state-dir "C:\s" service X"#)?,
            PathBuf::from(r"C:\Program Files\m.exe")
        );
        assert!(registered_program(r"C:\m.exe service").is_err());
        assert!(registered_program(r#""C:\m.exe"#).is_err());
        Ok(())
    }
}
