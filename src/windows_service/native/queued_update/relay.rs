//! The handoff relay: how a queued update or install is created when this session's job
//! object forbids leaving it. Why, and what each side checks, is in `handoff_relay`.

use std::{io::Read as _, sync::mpsc};

use windows::{Win32::System::Variant::VARIANT, core::BSTR};
use windows_sys::Win32::{
    Foundation::{
        DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
        ERROR_PIPE_LISTENING,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{
            ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
            GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_READMODE_BYTE,
            PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, SetNamedPipeHandleState,
        },
        Threading::{
            PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            PROCESS_TERMINATE,
        },
    },
};

use super::super::super::{
    handoff_relay::{self as wire, HELD, RELAY, Reply, Request},
    recovery_task as task,
};
use super::super::recovery::{
    Descriptor, Process, Registered, Scheduler, admin_only, check_task_security, in_recovery_dir,
    now, parent_of, program_data, protect, protected_dir, schedule_service_process,
};
use super::*;

const NOT_ELEVATED: &str = "only an elevated command can do that. Run it from an elevated \
    PowerShell on this device, or a MassRelay shell opened with --elevated. Nothing was \
    changed";
/// How long the relay is given to end once it has answered, before its task is removed.
const RELAY_EXIT: u32 = 10_000;

/// Whether Windows refused `launch` only because this process is in a job that it may not
/// leave.
pub(super) fn breakaway_denied(launch: &Launch, refused: &anyhow::Error) -> Result<bool> {
    let denied = refused
        .downcast_ref::<io::Error>()
        .and_then(io::Error::raw_os_error)
        == Some(ERROR_ACCESS_DENIED as i32);
    if launch.flags & CREATE_BREAKAWAY_FROM_JOB == 0 || !denied {
        return Ok(false);
    }
    let mut member = 0;
    // SAFETY: the pseudo-handle of this process; a null job asks about any job.
    ensure!(
        unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut member) } != 0,
        "check this process's job membership: {}",
        io::Error::last_os_error()
    );
    Ok(member != 0)
}

/// Whether this process is a handoff relay, which it knows by its file name.
pub(super) fn is_relay() -> bool {
    env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.eq_ignore_ascii_case(RELAY))
        })
        .unwrap_or(false)
}

/// In a handoff relay, start the process that the command that queued it asks for, and end;
/// anywhere else, return at once.
pub(super) fn serve_if_relay() -> Result<()> {
    if !is_relay() {
        return Ok(());
    }
    serve().context("the handoff relay did not start the queued process")?;
    std::process::exit(0)
}

fn serve() -> Result<()> {
    let executable = env::current_exe()?;
    let service = executable
        .parent()
        .and_then(Path::file_name)
        .and_then(OsStr::to_str)
        .context("the handoff relay is not in a profile's directory")?
        .to_owned();
    let [.., dir] = task::recovery_dirs(&program_data()?, &service);
    let relay = in_recovery_dir(&dir, &executable, RELAY)?;
    admin_only(&relay, Role::Program)?;
    ensure!(is_administrator()?, "the handoff relay is not elevated");
    let account = Account::current()?;

    let name = wire::pipe_name(&service);
    let wide_name = wide(&name)?;
    // SAFETY: the name is NUL-terminated. The server may identify this process, and no more.
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error()).with_context(|| format!("open {name}"));
    }
    // SAFETY: a new handle owned here.
    let mut pipe = unsafe { File::from_raw_handle(handle) };
    let mut server = 0;
    // SAFETY: the pipe handle is open and `server` is writable.
    ensure!(
        unsafe { GetNamedPipeServerProcessId(handle, &mut server) } != 0,
        "find the process that serves {name}: {}",
        io::Error::last_os_error()
    );
    let token = Process::open(server, PROCESS_QUERY_LIMITED_INFORMATION)?
        .context("the command that queued this has ended")?
        .token()?;
    ensure!(
        token.user == account.sid && token.elevated,
        "{name} is not served by an elevated process of this account, so nothing was started"
    );

    let request = Request::read(&mut pipe)?;
    let handles = request.handles.map(|value| value as usize as HANDLE);
    let started = spawn(&request.launch, handles);
    for handle in handles {
        // SAFETY: the queuing command duplicated these into this process for this alone; the
        // new process has its own.
        unsafe { CloseHandle(handle) };
    }
    let process = match started {
        Ok(process) => process,
        Err(error) => {
            let reason = format!("{error:#}");
            pipe.write_all(&Reply::Refused(reason.clone()).encode())?;
            bail!(reason);
        }
    };
    drop(Owned(process.hThread));
    // Held, so that its ID names no other process, until the queuing command holds it too.
    let _worker = Owned(process.hProcess);
    let created = Process::open(process.dwProcessId, PROCESS_QUERY_LIMITED_INFORMATION)?
        .context("the started process cannot be found")?
        .created;
    pipe.write_all(
        &Reply::Started {
            pid: process.dwProcessId,
            created,
        }
        .encode(),
    )?;
    let mut held = [0];
    // Either answer ends the relay: the queuing command holds the process, or has ended, and
    // the process then ends at its gate.
    let _ = pipe.read_exact(&mut held);
    Ok(())
}

/// A queuing command's way to the relay.
pub(super) struct Relay<'a> {
    pub account: &'a Account,
    /// The profile's service.
    pub service: &'a str,
    pub state_dir: &'a str,
}

impl Relay<'_> {
    /// Have the profile's relay create what `launch` describes, with `handles`, its input,
    /// its output and the handle it holds, as the only handles it inherits. Returns the new
    /// process, once it is known to be the one the relay, started by Task Scheduler, created.
    pub(super) fn start(&self, launch: &Launch, handles: [HANDLE; 3]) -> Result<Owned> {
        ensure!(is_administrator()?, NOT_ELEVATED);
        let relay = super::super::super::plain(&self.stage()?)?;
        let pipe = Server::listen(&wire::pipe_name(self.service))?;
        let scheduler = Scheduler::connect()?;
        let name = wire::task_name(self.service);
        if let Some(existing) = scheduler.task(&name)? {
            ensure!(
                Registered::read(&existing)?.ours,
                "a scheduled task named {name} exists that MassRelay did not register, so it \
                 was left as it is. Nothing was changed"
            );
            // SAFETY: a live COM interface; no flags.
            ensure!(
                unsafe { existing.GetInstances(0)?.Count()? } == 0,
                "an earlier handoff relay, {name}, is still running. Nothing was changed"
            );
        }
        let system_dir = super::super::super::plain(&system_directory()?)?;
        let definition = wire::Task {
            service: self.service,
            account: &self.account.sid,
            relay: &relay,
            state_dir: self.state_dir,
            system_dir: &system_dir,
        };
        let registered = scheduler.register_xml(&name, &definition.xml()?, &definition.sddl())?;
        let mut relayed = None;
        let started = self.exchange(
            &registered,
            &definition,
            &pipe,
            launch,
            handles,
            &mut relayed,
        );
        // The relay ends once the pipe does, if it has not already.
        drop(pipe);
        let exited = (|| -> Result<()> {
            let ended = if let Some(relay) = relayed {
                // SAFETY: the process handle is open with synchronize access.
                (unsafe { WaitForSingleObject(relay.handle, RELAY_EXIT) })
                    == windows_sys::Win32::Foundation::WAIT_OBJECT_0
            } else {
                // SAFETY: a live task interface, with no enumeration flags.
                unsafe { registered.GetInstances(0)?.Count()? == 0 }
            };
            ensure!(ended, "the handoff relay {name} did not exit");
            Ok(())
        })()
        .with_context(|| format!("confirm the handoff task {name} has no running relay"));
        // A task left behind has no trigger and only administrators may run it; the next
        // handoff replaces it.
        // SAFETY: a live folder; the name is the task's in the root folder.
        let removed = unsafe { scheduler.folder.DeleteTask(&BSTR::from(name.as_str()), 0) }
            .with_context(|| format!("remove the handoff task {name}"));
        let cleanup = match (exited, removed) {
            (Ok(()), result) | (result, Ok(())) => result,
            (Err(exit), Err(remove)) => Err(exit.context(format!("{remove:#}"))),
        };
        match (started, cleanup) {
            (started, Ok(())) => started,
            (Ok(_), Err(error)) => Err(error),
            (Err(start), Err(cleanup)) => Err(start.context(format!("{cleanup:#}"))),
        }
    }

    fn exchange(
        &self,
        registered: &windows::Win32::System::TaskScheduler::IRegisteredTask,
        definition: &wire::Task,
        pipe: &Server,
        launch: &Launch,
        handles: [HANDLE; 3],
        relayed: &mut Option<Process>,
    ) -> Result<Owned> {
        ensure!(
            Registered::read(registered)?.is_program(
                &definition.command()?,
                &definition.arguments()?,
                definition.account
            )?,
            "Task Scheduler did not register the handoff relay as it was defined"
        );
        check_task_security(registered, "the handoff relay's task")?;
        let started_at = now();
        // SAFETY: a live COM interface; an empty variant passes no parameters.
        let running =
            unsafe { registered.Run(&VARIANT::default()) }.context("start the handoff relay")?;
        let client = pipe.accept(crate::update::MANAGER_LIMIT).map_err(|error| {
            // SAFETY: a live COM interface.
            let result = unsafe { registered.LastTaskResult() }.unwrap_or(0x0004_1303);
            error.context(task::explain_result(result))
        })?;

        let relay = relayed.insert(
            Process::open(
                client,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_DUP_HANDLE,
            )?
            .context("the handoff relay ended at once")?,
        );
        ensure!(
            relay.created >= started_at && relay.image()?.eq_ignore_ascii_case(definition.relay),
            "process {client} on the handoff pipe is not the handoff relay"
        );
        let token = relay.token()?;
        ensure!(
            token.user == self.account.sid && token.batch && token.elevated,
            "process {client} on the handoff pipe is not the handoff relay's task"
        );
        let parent = parent_of(client)?;
        // SAFETY: the instance was returned by this call to Run and its relay is live.
        let engine = unsafe { running.EnginePID() }.ok();
        ensure!(
            parent != 0 && (engine == Some(parent) || parent == schedule_service_process()?),
            "the handoff relay was not started by the Task Scheduler service"
        );

        let mut values = [0u64; 3];
        for (value, handle) in values.iter_mut().zip(handles) {
            let mut copy = null_mut();
            // SAFETY: both process handles are open, the second with duplicate access, and
            // `handle` is open in this process.
            ensure!(
                unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        handle,
                        relay.handle,
                        &mut copy,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    )
                } != 0,
                "hand the queued process's handles to the relay: {}",
                io::Error::last_os_error()
            );
            *value = copy as usize as u64;
        }
        let request = Request {
            handles: values,
            launch: launch.clone(),
        };
        (&pipe.0)
            .write_all(&request.encode())
            .context("ask the handoff relay")?;
        let (pid, created) = match pipe.reply(crate::update::MANAGER_LIMIT)? {
            Reply::Started { pid, created } => (pid, created),
            Reply::Refused(reason) => bail!("the handoff relay could not start it: {reason}"),
        };
        let worker = Process::open(
            pid,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE,
        )?
        .context("the queued process cannot be found")?;
        ensure!(
            worker.created == created && parent_of(pid)? == client,
            "process {pid} is not the one the handoff relay started"
        );
        (&pipe.0)
            .write_all(&[HELD])
            .context("tell the handoff relay")?;
        Ok(Owned(worker.into_handle()))
    }

    /// The relay, this program copied into the profile's protected directory, unless it is
    /// there already.
    fn stage(&self) -> Result<PathBuf> {
        let dir = protected_dir(self.service)?;
        let relay = dir.join(RELAY);
        let source = env::current_exe().context("find the running MassRelay executable")?;
        match fs::symlink_metadata(&relay) {
            Ok(_) => {
                in_recovery_dir(&dir, &relay, RELAY)?;
                admin_only(&relay, Role::Program)?;
                if same_contents(&relay, &source)? {
                    return Ok(relay);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("inspect the handoff relay"),
        }
        let mut staged =
            tempfile::NamedTempFile::new_in(&dir).context("stage the handoff relay")?;
        io::copy(&mut File::open(&source)?, staged.as_file_mut())
            .context("copy the handoff relay")?;
        staged.as_file().sync_all()?;
        protect(staged.path(), self.account)?;
        staged
            .persist(&relay)
            .map_err(|error| error.error)
            .context("put the handoff relay in place")?;
        let relay = in_recovery_dir(&dir, &relay, RELAY)?;
        admin_only(&relay, Role::Program)?;
        Ok(relay)
    }
}

/// Whether the two files hold the same bytes.
fn same_contents(left: &Path, right: &Path) -> Result<bool> {
    let (mut left, mut right) = (File::open(left)?, File::open(right)?);
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let (mut a, mut b) = (vec![0; 1 << 16], vec![0; 1 << 16]);
    loop {
        let read = left.read(&mut a)?;
        if read == 0 {
            return Ok(true);
        }
        right.read_exact(&mut b[..read])?;
        if a[..read] != b[..read] {
            return Ok(false);
        }
    }
}

/// The handoff pipe's one instance, as its server.
struct Server(File);

impl Server {
    /// Create the pipe `name`, refused if any instance of it exists already.
    fn listen(name: &str) -> Result<Self> {
        let descriptor = Descriptor::parse(wire::PIPE_SDDL)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let wide_name = wide(name)?;
        // SAFETY: the name is NUL-terminated and the descriptor is live. Until a client
        // connects, the handle does not wait.
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                0,
                0,
                0,
                &attributes,
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!("create the handoff pipe {name} (another program may hold it open)")
            });
        }
        // SAFETY: a new handle owned here.
        Ok(Self(unsafe { File::from_raw_handle(handle) }))
    }

    /// Wait up to `limit` for a client, and return its process ID. The pipe then waits for
    /// reads and writes.
    fn accept(&self, limit: Duration) -> Result<u32> {
        let handle = self.0.as_raw_handle();
        let deadline = Instant::now() + limit;
        loop {
            // SAFETY: a server handle in nonblocking mode, so this returns at once.
            if unsafe { ConnectNamedPipe(handle, null_mut()) } == 0 {
                match last_error() {
                    ERROR_PIPE_CONNECTED => break,
                    ERROR_PIPE_LISTENING => {}
                    // A client that came and went is not the relay, which keeps the pipe.
                    ERROR_NO_DATA => {
                        // SAFETY: as above.
                        unsafe { DisconnectNamedPipe(handle) };
                    }
                    code => {
                        return Err(os_error(code).context("wait for the handoff relay"));
                    }
                }
            }
            ensure!(
                Instant::now() < deadline,
                "the handoff relay did not connect within {} seconds",
                limit.as_secs()
            );
            thread::sleep(POLL);
        }
        let mode = PIPE_READMODE_BYTE | PIPE_WAIT;
        // SAFETY: the handle is open; only the mode is set.
        ensure!(
            unsafe { SetNamedPipeHandleState(handle, &mode, null(), null()) } != 0,
            "prepare the handoff pipe: {}",
            io::Error::last_os_error()
        );
        let mut pid = 0;
        // SAFETY: the handle is open and `pid` is writable.
        ensure!(
            unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } != 0,
            "find the handoff relay's process: {}",
            io::Error::last_os_error()
        );
        Ok(pid)
    }

    /// The relay's answer, if it comes within `limit`. Otherwise the relay is cut off.
    fn reply(&self, limit: Duration) -> Result<Reply> {
        let reader = self
            .0
            .try_clone()
            .context("read the handoff relay's answer")?;
        let (send, received) = mpsc::channel();
        // A pipe read has no time limit. A reader left waiting ends with the pipe.
        thread::spawn(move || {
            let _ = send.send(Reply::read(reader));
        });
        match received.recv_timeout(limit) {
            Ok(reply) => reply,
            Err(_) => {
                // SAFETY: the handle is open; this ends the relay's connection and the read.
                unsafe { DisconnectNamedPipe(self.0.as_raw_handle()) };
                bail!(
                    "the handoff relay did not answer within {} seconds",
                    limit.as_secs()
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pipe is never joined: a second server, such as a process that would wait for the
    /// relay in the queuing command's place, is refused while it exists, and the server
    /// learns which process connected.
    #[test]
    fn the_handoff_pipe_has_one_server_and_identifies_its_client() -> Result<()> {
        // Only an elevated command serves the pipe, which is labeled at its integrity.
        if !is_administrator()? {
            return Ok(());
        }
        let name = wire::pipe_name(&format!("MassRelay-test-{}", std::process::id()));
        let server = Server::listen(&name)?;
        assert!(Server::listen(&name).is_err());
        let wide_name = wide(&name)?;
        // SAFETY: the name is NUL-terminated.
        let handle = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        assert_ne!(
            handle,
            INVALID_HANDLE_VALUE,
            "{}",
            io::Error::last_os_error()
        );
        // SAFETY: a new handle owned here.
        let client = unsafe { File::from_raw_handle(handle) };
        assert_eq!(server.accept(Duration::from_secs(5))?, std::process::id());
        // The synchronous write can wait for a reader, so run the two ends concurrently.
        let writer =
            thread::spawn(move || (&client).write_all(&Reply::Refused("no".into()).encode()));
        let reply = server.reply(Duration::from_secs(5));
        drop(server);
        writer.join().expect("the pipe writer panicked")?;
        assert_eq!(reply?, Reply::Refused("no".into()));
        assert!(Server::listen(&name).is_ok());
        Ok(())
    }

    #[test]
    fn only_a_refused_breakaway_is_handed_to_the_relay() -> Result<()> {
        let launch = |flags| Launch {
            application: vec![0],
            command: vec![0],
            directory: vec![0],
            environment: vec![0, 0],
            flags,
        };
        let denied = || anyhow::Error::from(io::Error::from_raw_os_error(5));
        // Without breakaway there is nothing a relay could do better.
        assert!(!breakaway_denied(&launch(0), &denied())?);
        // Another refusal is reported as it is.
        let missing = anyhow::Error::from(io::Error::from_raw_os_error(2));
        assert!(!breakaway_denied(
            &launch(CREATE_BREAKAWAY_FROM_JOB),
            &missing
        )?);
        assert!(!breakaway_denied(
            &launch(CREATE_BREAKAWAY_FROM_JOB),
            &anyhow::anyhow!("access is denied")
        )?);
        Ok(())
    }
}
