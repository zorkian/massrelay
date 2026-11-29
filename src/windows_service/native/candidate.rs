//! Stopping a failed update's candidate, and only it.
//!
//! The service manager can only be told to stop a service by name, and whatever runs under the
//! name when the control lands is what stops. So no control is sent. The candidate's process
//! is opened first: the handle keeps that process object, and so its ID, from being reused
//! while it is held. Only then is the service manager asked whether that ID is the service's
//! process, in any state, starting included, and the process is checked to be still alive
//! after the answer. It is then ended through the handle. A process is named across runs by
//! its ID and its creation time, which no later process with the same ID shares.
//!
//! Ending it is abrupt: a candidate that failed is not trusted to stop in order, and one still
//! starting accepts no stop control. The service has no failure actions, so the service manager
//! records it stopped and starts nothing. Processes it started itself are not in a job object,
//! so they are not ended with it.

use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    },
};

use super::*;

/// The exit code a failed candidate is ended with.
const ENDED: u32 = 1;

/// One process, held open, with its creation time.
struct Pinned {
    handle: HANDLE,
    created: u64,
}

impl Drop for Pinned {
    fn drop(&mut self) {
        // SAFETY: the handle is open and not used again.
        unsafe { CloseHandle(self.handle) };
    }
}

impl Pinned {
    /// `None` if no process has the ID `pid`.
    fn open(pid: u32) -> Result<Option<Self>> {
        // SAFETY: plain arguments; a null handle reports failure.
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return match last_error() {
                ERROR_INVALID_PARAMETER => Ok(None),
                code => Err(denied(code, "open the failed update's process")),
            };
        }
        let mut pinned = Self { handle, created: 0 };
        let mut times = [FILETIME::default(); 4];
        let [created, exited, kernel, user] = &mut times;
        // SAFETY: the handle is open with query access and the times are writable.
        ensure!(
            unsafe { GetProcessTimes(handle, created, exited, kernel, user) } != 0,
            "read when process {pid} started: {}",
            io::Error::last_os_error()
        );
        pinned.created = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
        Ok(Some(pinned))
    }

    /// Wait up to `limit` for the process to end. Whether it has.
    fn ended(&self, limit: Duration) -> Result<bool> {
        let wait = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the handle is open with synchronize access.
        match unsafe { WaitForSingleObject(self.handle, wait) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => bail!(
                "wait for the failed update's process: {}",
                io::Error::last_os_error()
            ),
        }
    }
}

/// A stamp's text: `windows/PID/CREATED`, the creation time in 100-nanosecond units.
fn stamp(pid: u32, created: u64) -> String {
    format!("windows/{pid}/{created}")
}

fn parse_stamp(text: &str) -> Result<(u32, u64)> {
    let parts: Vec<&str> = text.split('/').collect();
    let ["windows", pid, created] = parts[..] else {
        bail!("{text:?} is not a stamp of a Windows service");
    };
    Ok((
        pid.parse().context("read the stamp's process ID")?,
        created.parse().context("read the stamp's start time")?,
    ))
}

impl Managed {
    /// Whether the service behind `service` is registered to start `program` for this profile.
    fn registered(&self, service: &Handle, program: &Path) -> Result<bool> {
        let program = program
            .canonicalize()
            .with_context(|| format!("find {}", program.display()))?;
        let program = super::super::quote(&super::super::plain(&program)?)?;
        let command = config(service)?.command;
        Ok(
            super::super::is_profile_service(&command, &self.dir, &self.name)
                && command.starts_with(&format!("{program} ")),
        )
    }

    /// Every right a rollback uses: read the service's registration and status and start it,
    /// and end its process, which is checked on the process that runs now. The candidate runs
    /// under the same account, so it grants the same.
    pub(crate) fn rollback_controllable(&self) -> Result<()> {
        let service = self.open(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START)?;
        let status = process_status(&service)?;
        if status.dwProcessId != 0 {
            Pinned::open(status.dwProcessId)
                .context("a failed update could not be stopped. Nothing was changed")?;
        }
        Ok(())
    }

    /// A stamp naming the one incarnation of the service that runs as `pid` now.
    pub(crate) fn failed_candidate_identity(&self, pid: u32) -> Result<String> {
        let service = self.open(SERVICE_QUERY_STATUS)?;
        let pinned = Pinned::open(pid)?.with_context(|| format!("there is no process {pid}"))?;
        ensure!(
            process_status(&service)?.dwProcessId == pid,
            "process {pid} is not the process of {}",
            self.name
        );
        ensure!(
            !pinned.ended(Duration::ZERO)?,
            "process {pid} ended while it was identified"
        );
        Ok(stamp(pid, pinned.created))
    }

    /// End the incarnation `text` names, and only it. One that has ended is stopped.
    pub(crate) fn stop_failed_candidate_stamped(&self, program: &Path, text: &str) -> Result<()> {
        let (pid, created) = parse_stamp(text)?;
        self.end(program, pid, created)
    }

    fn end(&self, program: &Path, pid: u32, created: u64) -> Result<()> {
        let name = &self.name;
        let service = self.open(SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)?;
        ensure!(
            self.registered(&service, program)?,
            "{name} is no longer set up to start {} for this profile, so it was not stopped",
            program.display()
        );
        let Some(pinned) = Pinned::open(pid)? else {
            return Ok(());
        };
        if created != pinned.created {
            // That incarnation has ended; another process has its ID.
            return Ok(());
        }
        let status = process_status(&service)?;
        // Alive after the answer, so the answer was about the pinned process.
        if pinned.ended(Duration::ZERO)? {
            return Ok(());
        }
        ensure!(
            status.dwProcessId == pid,
            "{name} now runs as process {}, not the failed update's process {pid}, so it was \
             not stopped",
            status.dwProcessId
        );
        // SAFETY: the handle is open with terminate access.
        if unsafe { TerminateProcess(pinned.handle, ENDED) } == 0
            && !pinned.ended(Duration::ZERO)?
        {
            return Err(denied(last_error(), "end the failed update's process"));
        }
        ensure!(
            pinned.ended(crate::update::MANAGER_LIMIT)?,
            "the failed update's process {pid} did not end"
        );
        // Until the service manager has seen it end, it still reports that process.
        let deadline = Instant::now() + STOP_WAIT;
        while process_status(&service)?.dwProcessId == pid {
            ensure!(
                Instant::now() < deadline,
                "the service manager still reports {name} as process {pid}"
            );
            thread::sleep(POLL);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_names_a_process_by_its_creation() -> Result<()> {
        let text = stamp(42, 133_000_000_000_000_000);
        assert_eq!(parse_stamp(&text)?, (42, 133_000_000_000_000_000));
        assert!(parse_stamp("macos/a/1/2.3").is_err());
        Ok(())
    }

    #[test]
    fn a_pinned_process_is_ended_through_its_handle_and_only_it() -> Result<()> {
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 1000 127.0.0.1 >NUL"])
            .spawn()?;
        let pinned = Pinned::open(child.id())?.context("pin the child")?;
        assert!(!pinned.ended(Duration::ZERO)?);
        let again = Pinned::open(child.id())?.context("pin the child")?;
        assert_eq!(again.created, pinned.created);
        // SAFETY: the handle is open with terminate access.
        assert_ne!(unsafe { TerminateProcess(pinned.handle, ENDED) }, 0);
        assert!(pinned.ended(Duration::from_secs(10))?);
        assert_eq!(child.wait()?.code(), Some(ENDED as i32));
        Ok(())
    }
}
