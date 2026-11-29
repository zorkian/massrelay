//! What `massrelay update` needs of launchd beyond what the install set up: stopping a failed
//! candidate, and only that candidate, and a job that takes up an unfinished update when the
//! updater itself can no longer.
//!
//! # Stopping exactly one incarnation
//!
//! launchd can only be asked to stop a job by label, and whatever runs under the label when
//! the request lands is what stops. So nothing here asks launchd to stop or unload anything:
//! the job stays loaded, and `KeepAlive` starts it again on whatever the installed path holds.
//! A process is named by its ID and its start time, which no later process with the same ID
//! shares. macOS has no handle that pins a process, so the start time is read again
//! immediately before every signal; what is left is a process that ends, and a new one that
//! takes its ID, between that reading and the signal, which needs process IDs to wrap around
//! in that moment. `SIGTERM` is followed, after launchd's own `ExitTimeOut` (20 seconds by
//! default, and the plist sets none), by `SIGKILL`. launchd ends the rest of the job's process
//! group when its process exits.
//!
//! # The recovery job
//!
//! A LaunchAgent of its own, `<label>.recover`, beside the service's, so that the login
//! domain loads it at every login. It runs a stable helper's `update` with
//! `MASSRELAY_QUEUED_UPDATE=recover` at load, and launchd keeps it alive only while the
//! update journal or the update's intent file exists (`KeepAlive` `PathState`). The helper
//! waits for the staging lock before it recovers anything, so it may run beside a live
//! updater. Arming loads it now, which starts it. It never names the service's job.
//!
//! The login domain (`gui/UID`) exists only while the account is logged in at the console.
//! After a restart with nobody logged in, neither the service nor this job runs until
//! someone logs in; only a LaunchDaemon, which root installs, would run before.

use std::{
    io,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};

use super::{escape_xml, path_text};
use crate::private::{HOST_ENV, SSH_ENV};

/// The value of `MASSRELAY_QUEUED_UPDATE` in a recovery run.
pub(crate) const RECOVERING: &str = "recover";
/// launchd's `ExitTimeOut` when a job sets none.
pub(super) const EXIT_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) fn label(service: &str) -> String {
    format!("{service}.recover")
}

/// The recovery job's property list: `label`, running `helper` for the profile in `dir`,
/// kept alive while any of `while_present` exists.
pub(super) fn render(
    label: &str,
    helper: &Path,
    dir: &Path,
    while_present: &[&Path],
) -> Result<String> {
    ensure!(
        !while_present.is_empty(),
        "nothing would start the recovery"
    );
    let text = |path| path_text(path).map(escape_xml);
    let (helper, state) = (text(helper)?, text(dir)?);
    let mut paths = String::new();
    for path in while_present {
        ensure!(path.is_absolute(), "{} is not absolute", path.display());
        paths.push_str(&format!(
            "\n      <key>{}</key>\n      <true/>",
            text(path)?
        ));
    }
    // As for the update job: a property list cannot remove variables, the shell can.
    let script = escape_xml(&format!(
        "unset {HOST_ENV} {SSH_ENV}; export {}={RECOVERING}; exec \"$0\" \"$@\"",
        crate::update::QUEUED
    ));
    let label = escape_xml(label);
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>{script}</string>
    <string>{helper}</string>
    <string>--state-dir</string>
    <string>{state}</string>
    <string>update</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>PathState</key>
    <dict>{paths}
    </dict>
  </dict>
</dict>
</plist>
"#
    ))
}

/// When a process started: seconds and microseconds of the wall clock, as the kernel keeps it.
pub(super) type Start = (u64, u64);

/// One incarnation of the service: this boot, the process and its start time. Its text is
/// `macos/BOOT/PID/SECONDS.MICROSECONDS`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stamp {
    pub(super) boot: String,
    pub(super) pid: u32,
    pub(super) start: Start,
}

impl std::fmt::Display for Stamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            boot,
            pid,
            start: (seconds, micros),
        } = self;
        write!(f, "macos/{boot}/{pid}/{seconds}.{micros:06}")
    }
}

impl std::str::FromStr for Stamp {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let parts: Vec<&str> = text.split('/').collect();
        let ["macos", boot, pid, start] = parts[..] else {
            bail!("{text:?} is not a stamp of a macOS service");
        };
        let (seconds, micros) = start
            .split_once('.')
            .with_context(|| format!("{text:?} is not a stamp of a macOS service"))?;
        ensure!(
            !boot.is_empty(),
            "{text:?} is not a stamp of a macOS service"
        );
        Ok(Self {
            boot: boot.to_owned(),
            pid: pid.parse().context("read the stamp's process ID")?,
            start: (
                seconds.parse().context("read the stamp's start time")?,
                micros.parse().context("read the stamp's start time")?,
            ),
        })
    }
}

/// What stopping needs of the system, so that its order can be tested anywhere.
pub(super) struct Process<'a> {
    /// The start of process `pid`, or `None` if there is none.
    pub start: &'a dyn Fn(u32) -> Result<Option<Start>>,
    pub signal: &'a dyn Fn(u32, i32) -> io::Result<()>,
}

impl Process<'_> {
    /// Signal `pid` only while it is still the process that started at `start`. Whether it was.
    fn signal_same(&self, pid: u32, start: Start, signal: i32) -> Result<bool> {
        if (self.start)(pid)? != Some(start) {
            return Ok(false);
        }
        match (self.signal)(pid, signal) {
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(false),
            result => result
                .map(|()| true)
                .context("signal the failed update's process"),
        }
    }

    fn ended(&self, pid: u32, start: Start, limit: Duration) -> Result<bool> {
        let deadline = Instant::now() + limit;
        loop {
            if (self.start)(pid)? != Some(start) {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// End process `pid`, but only if it is the incarnation `expected` starts (any, without it)
/// and `is_job`, asked once its start is known, says that launchd runs it as the job. `grace`
/// is how long it has on `SIGTERM`, `kill_limit` how long the kernel has on `SIGKILL`. A
/// process that has already ended is stopped. Returns whether a process was signalled.
pub(super) fn stop_verified(
    process: &Process,
    pid: u32,
    expected: Option<Start>,
    grace: Duration,
    kill_limit: Duration,
    is_job: &dyn Fn() -> Result<bool>,
) -> Result<bool> {
    let Some(start) = (process.start)(pid)? else {
        return Ok(false);
    };
    if expected.is_some_and(|expected| expected != start) {
        // That incarnation has ended; another process has its ID.
        return Ok(false);
    }
    let job = is_job()?;
    // The same process after the answer, so the answer was about it.
    if (process.start)(pid)? != Some(start) {
        return Ok(false);
    }
    ensure!(
        job,
        "process {pid} is no longer the service's process, so it was not stopped"
    );
    if !process.signal_same(pid, start, libc::SIGTERM)? || process.ended(pid, start, grace)? {
        return Ok(true);
    }
    if !process.signal_same(pid, start, libc::SIGKILL)? {
        return Ok(true);
    }
    ensure!(
        process.ended(pid, start, kill_limit)?,
        "the failed update's process {pid} did not end {} seconds after SIGKILL",
        kill_limit.as_secs()
    );
    Ok(true)
}

/// The start of process `pid`, from `proc_pidinfo`.
#[cfg(target_os = "macos")]
pub(super) fn start_of(pid: u32) -> Result<Option<Start>> {
    // SAFETY: a plain C structure, for which all zeroes is a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).expect("small structure");
    let pid = i32::try_from(pid).context("the process ID is out of range")?;
    // SAFETY: `info` is writable for `size` bytes.
    let read =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    if read == size {
        return Ok(Some((info.pbi_start_tvsec, info.pbi_start_tvusec)));
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ESRCH) => Ok(None),
        _ if read == 0 && error.raw_os_error().is_none_or(|code| code == 0) => Ok(None),
        _ => Err(anyhow::Error::from(error).context(format!("read process {pid}"))),
    }
}

/// The ID of this boot, `kern.bootsessionuuid`.
#[cfg(target_os = "macos")]
pub(super) fn boot_id() -> Result<String> {
    let name = c"kern.bootsessionuuid";
    let mut buffer = [0u8; 64];
    let mut size = buffer.len();
    // SAFETY: the name is a C string and the buffer is writable for `size` bytes.
    let read = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    ensure!(
        read == 0,
        "read this boot's ID: {}",
        io::Error::last_os_error()
    );
    let text = std::ffi::CStr::from_bytes_until_nul(&buffer[..size])
        .context("read this boot's ID")?
        .to_str()?;
    ensure!(
        !text.is_empty() && !text.contains('/'),
        "read this boot's ID"
    );
    Ok(text.to_owned())
}

#[cfg(target_os = "macos")]
pub(super) fn kill(pid: u32, signal: i32) -> io::Result<()> {
    let pid = i32::try_from(pid).map_err(io::Error::other)?;
    // SAFETY: `kill` takes a process ID and a signal number.
    if unsafe { libc::kill(pid, signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::VecDeque};

    use super::*;

    /// A process whose start each reading takes from `starts`, the last repeating, and whose
    /// signals are recorded. A `SIGTERM` or `SIGKILL` it heeds ends it.
    struct Fake {
        starts: RefCell<VecDeque<Option<Start>>>,
        heeds: &'static [i32],
        sent: RefCell<Vec<i32>>,
    }

    impl Fake {
        fn new(starts: &[Option<Start>], heeds: &'static [i32]) -> Self {
            Self {
                starts: RefCell::new(starts.iter().copied().collect()),
                heeds,
                sent: RefCell::default(),
            }
        }

        fn stop(&self, expected: Option<Start>, job: bool) -> Result<bool> {
            let start = |_| {
                let mut starts = self.starts.borrow_mut();
                Ok(if starts.len() > 1 {
                    starts.pop_front().unwrap()
                } else {
                    starts[0]
                })
            };
            let signal = |_, signal| {
                self.sent.borrow_mut().push(signal);
                if self.heeds.contains(&signal) {
                    *self.starts.borrow_mut() = VecDeque::from([None]);
                }
                Ok(())
            };
            let process = Process {
                start: &start,
                signal: &signal,
            };
            stop_verified(
                &process,
                7,
                expected,
                Duration::from_millis(100),
                Duration::from_millis(100),
                &|| Ok(job),
            )
        }
    }

    const A: Option<Start> = Some((100, 1));
    const B: Option<Start> = Some((200, 2));

    #[test]
    fn a_process_that_is_not_the_job_is_left_alone() {
        let fake = Fake::new(&[A], &[libc::SIGTERM]);
        assert!(fake.stop(None, false).is_err());
        assert!(fake.sent.borrow().is_empty());
    }

    #[test]
    fn the_job_ends_on_sigterm_or_else_on_sigkill() -> Result<()> {
        let fake = Fake::new(&[A], &[libc::SIGTERM]);
        assert!(fake.stop(A, true)?);
        assert_eq!(*fake.sent.borrow(), [libc::SIGTERM]);
        let silent = Fake::new(&[A], &[libc::SIGKILL]);
        assert!(silent.stop(None, true)?);
        assert_eq!(*silent.sent.borrow(), [libc::SIGTERM, libc::SIGKILL]);
        Ok(())
    }

    #[test]
    fn a_process_that_is_never_killed_is_reported() {
        let stuck = Fake::new(&[A], &[]);
        assert!(stuck.stop(None, true).is_err());
        assert_eq!(*stuck.sent.borrow(), [libc::SIGTERM, libc::SIGKILL]);
    }

    #[test]
    fn another_incarnation_with_the_same_id_is_never_signalled() -> Result<()> {
        // The expected one is gone and another has its ID.
        let reused = Fake::new(&[B], &[libc::SIGTERM]);
        assert!(!reused.stop(A, true)?);
        // It changed while launchd was asked.
        let replaced = Fake::new(&[A, B], &[libc::SIGTERM]);
        assert!(!replaced.stop(None, true)?);
        // It changed just before the signal.
        let raced = Fake::new(&[A, A, B], &[libc::SIGTERM]);
        assert!(raced.stop(None, true)?);
        for fake in [reused, replaced, raced] {
            assert!(fake.sent.borrow().is_empty());
        }
        // It ended, by itself, during its grace: not killed.
        let late = Fake::new(&[A, A, A, B], &[]);
        assert!(late.stop(None, true)?);
        assert_eq!(*late.sent.borrow(), [libc::SIGTERM]);
        Ok(())
    }

    #[test]
    fn a_stamp_survives_its_text() -> Result<()> {
        let stamp = Stamp {
            boot: "5E3C-11".into(),
            pid: 81,
            start: (1_700_000_000, 42),
        };
        let text = stamp.to_string();
        assert_eq!(text, "macos/5E3C-11/81/1700000000.000042");
        assert_eq!(text.parse::<Stamp>()?, stamp);
        assert!("linux/a/1/2/3".parse::<Stamp>().is_err());
        assert!("macos/a/1/2".parse::<Stamp>().is_err());
        Ok(())
    }

    #[test]
    fn the_recovery_job_runs_at_load_while_an_update_is_unfinished() -> Result<()> {
        let plist = render(
            "com.massrelay.client.recover",
            Path::new("/Users/a/Mass & Relay/helper"),
            Path::new("/Users/a/state"),
            &[
                Path::new("/Users/a/state/update-journal.json"),
                Path::new("/Users/a/Mass & Relay/.massrelay-update/intent"),
            ],
        )?;
        assert!(plist.contains("<string>/Users/a/Mass &amp; Relay/helper</string>"));
        assert!(plist.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(plist.contains(
            "<key>PathState</key>\n    <dict>\n      \
             <key>/Users/a/state/update-journal.json</key>\n      <true/>\n      \
             <key>/Users/a/Mass &amp; Relay/.massrelay-update/intent</key>\n      <true/>\n    \
             </dict>"
        ));
        assert!(plist.contains(&format!(
            "export {}={RECOVERING}; exec",
            crate::update::QUEUED
        )));
        assert!(plist.contains("<string>update</string>\n  </array>"));
        assert!(render("x", Path::new("/h"), Path::new("/s"), &[]).is_err());
        assert!(render("x", Path::new("/h"), Path::new("/s"), &[Path::new("rel")]).is_err());
        Ok(())
    }
}
