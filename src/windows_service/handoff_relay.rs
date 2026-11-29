//! The decisions behind handing a queued update or install to Task Scheduler on Windows, for
//! when this session's job object will not let the queued process leave it. Tested on every
//! platform. `native::queued_update::relay` makes the calls.
//!
//! # Why
//!
//! A queued update or install has to outlive the session that asked for it and the service
//! that carries that session, so it is created outside every job object
//! (`CREATE_BREAKAWAY_FROM_JOB`). A job that does not allow breakaway (one that a CI runner
//! or an SSH server puts its sessions in) makes Windows refuse that with "access is denied".
//! Then the process is created by a relay that Task Scheduler starts, which no job of this
//! session holds.
//!
//! # The relay
//!
//! The relay is this program, copied as `handoff-relay.exe` into the profile's protected
//! directory (`%ProgramData%\MassRelay\Recovery\SERVICE`, the recovery worker's, which only
//! administrators can change) and run as `handoff-relay.exe --state-dir DIR update` by a
//! task that has no trigger: it runs only when it is asked to. It runs as the account with an
//! S4U logon and its highest privileges, the privileges of the elevated command that queues
//! it, and its own security lets only administrators and the system run, read or change it.
//! An unelevated command is refused before anything is registered. The task is removed again
//! once the relay has ended.
//!
//! The relay knows itself by its file name, as the recovery helper does, so no command,
//! argument or variable is added. It never acts as `update`: it connects to the profile's
//! handoff pipe, which only an elevated process of an administrator can open, and creates
//! the one process the queuing command describes there, exactly as that command would have:
//! the same program, command line, environment, working directory and creation flags, with
//! the gate, log and queue lock that the command duplicated into the relay as its only
//! inherited handles. It reports that process and ends. Each side checks the other first:
//! the command that the relay is the task's process (its image, account, batch logon,
//! elevation and parent), and the relay that the pipe's server is an elevated process of the
//! same account.
//!
//! Everything after that is unchanged: the command checks that the new process is in no
//! job, then activates it through its gate and hands it what an install needs (the password
//! among it). Neither the relay nor Task Scheduler ever sees that.

use std::io::{self, Read};

use anyhow::{Context, Result, bail, ensure};

use super::quote;
use super::recovery_task::{MARKER, task_xml};

/// The relay's file name, which it knows itself by.
pub(super) const RELAY: &str = "handoff-relay.exe";

/// The relay's task, for the profile's service `service`.
pub(super) fn task_name(service: &str) -> String {
    format!("{service}-Handoff")
}

/// The pipe on which a queuing command waits for the relay. Only one instance exists, and
/// the queuing command creates it first.
pub(super) fn pipe_name(service: &str) -> String {
    format!(r"\\.\pipe\{service}-handoff")
}

/// The pipe's security: only the system and elevated administrators may open it, and no
/// process below high integrity may read or write it.
pub(super) const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNR;;;HI)";

/// The relay's task, as it is registered.
pub(super) struct Task<'a> {
    pub service: &'a str,
    /// The account the queuing command runs as.
    pub account: &'a str,
    /// The relay, as a drive-letter path.
    pub relay: &'a str,
    pub state_dir: &'a str,
    pub system_dir: &'a str,
}

impl Task<'_> {
    pub fn command(&self) -> Result<String> {
        quote(self.relay)
    }

    pub fn arguments(&self) -> Result<String> {
        Ok(format!("--state-dir {} update", quote(self.state_dir)?))
    }

    pub fn description(&self) -> String {
        format!(
            "Starts a queued update or install of the MassRelay service {} outside the \
             session that asked for it. {MARKER}",
            self.service
        )
    }

    /// Only administrators and the system have any access: an unelevated process of the
    /// account may not even run it.
    pub fn sddl(&self) -> String {
        "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)".into()
    }

    pub fn xml(&self) -> Result<String> {
        task_xml(
            &self.description(),
            self.account,
            (&self.command()?, &self.arguments()?, self.system_dir),
            None,
        )
    }
}

/// What the queuing command asks the relay to create, as `CreateProcessW` takes it: each
/// string NUL-terminated UTF-16, the environment a block that ends in two NULs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Launch {
    pub application: Vec<u16>,
    pub command: Vec<u16>,
    pub directory: Vec<u16>,
    pub environment: Vec<u16>,
    pub flags: u32,
}

/// The request on the pipe: the process to create, and the values, in the relay's own
/// handle table, of its input, its output and the handle it holds.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request {
    pub handles: [u64; 3],
    pub launch: Launch,
}

const REQUEST: &[u8; 4] = b"MRH1";
const STARTED: u8 = 1;
const REFUSED: u8 = 2;
/// What the queuing command answers a started process with, once it holds it.
pub(super) const HELD: u8 = b'+';

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = REQUEST.to_vec();
        for handle in self.handles {
            bytes.extend_from_slice(&handle.to_le_bytes());
        }
        bytes.extend_from_slice(&self.launch.flags.to_le_bytes());
        let Launch {
            application,
            command,
            directory,
            environment,
            ..
        } = &self.launch;
        for units in [application, command, directory, environment] {
            put_units(&mut bytes, units);
        }
        bytes
    }

    pub fn read(mut input: impl Read) -> Result<Self> {
        let mut magic = [0; 4];
        input
            .read_exact(&mut magic)
            .context("read the handoff request")?;
        ensure!(&magic == REQUEST, "not a handoff request");
        let mut handles = [0; 3];
        for handle in &mut handles {
            *handle = u64::from_le_bytes(take(&mut input)?);
        }
        let flags = u32::from_le_bytes(take(&mut input)?);
        let application = terminated(take_units(&mut input)?, "program")?;
        let command = terminated(take_units(&mut input)?, "command line")?;
        let directory = terminated(take_units(&mut input)?, "working directory")?;
        let environment = take_units(&mut input)?;
        ensure!(
            environment.ends_with(&[0, 0]),
            "the handoff request's environment is not terminated"
        );
        Ok(Self {
            handles,
            launch: Launch {
                application,
                command,
                directory,
                environment,
                flags,
            },
        })
    }
}

/// What the relay answers.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Reply {
    /// The process was created: its ID and creation time, in 100-nanosecond units since 1601.
    Started {
        pid: u32,
        created: u64,
    },
    Refused(String),
}

impl Reply {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Started { pid, created } => {
                let mut bytes = vec![STARTED];
                bytes.extend_from_slice(&pid.to_le_bytes());
                bytes.extend_from_slice(&created.to_le_bytes());
                bytes
            }
            Self::Refused(reason) => {
                let mut bytes = vec![REFUSED];
                bytes.extend_from_slice(&(reason.len() as u64).to_le_bytes());
                bytes.extend_from_slice(reason.as_bytes());
                bytes
            }
        }
    }

    pub fn read(mut input: impl Read) -> Result<Self> {
        const ENDED: &str = "the handoff relay ended before it answered";
        let [kind] = take::<1>(&mut input).context(ENDED)?;
        match kind {
            STARTED => Ok(Self::Started {
                pid: u32::from_le_bytes(take(&mut input).context(ENDED)?),
                created: u64::from_le_bytes(take(&mut input).context(ENDED)?),
            }),
            REFUSED => {
                let size = usize::try_from(u64::from_le_bytes(take(&mut input).context(ENDED)?))?;
                let mut reason = Vec::new();
                reason.try_reserve_exact(size)?;
                reason.resize(size, 0);
                input.read_exact(&mut reason).context(ENDED)?;
                Ok(Self::Refused(String::from_utf8_lossy(&reason).into_owned()))
            }
            _ => bail!("the handoff relay's answer is malformed"),
        }
    }
}

fn put_units(bytes: &mut Vec<u8>, units: &[u16]) {
    bytes.extend_from_slice(&(units.len() as u64).to_le_bytes());
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
}

fn take<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn take_units(input: &mut impl Read) -> Result<Vec<u16>> {
    const CUT: &str = "the handoff request was cut short";
    let count = usize::try_from(u64::from_le_bytes(take(input).context(CUT)?))?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(count.checked_mul(2).context(CUT)?)?;
    bytes.resize(count * 2, 0);
    input.read_exact(&mut bytes).context(CUT)?;
    Ok(bytes
        .as_chunks()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .collect())
}

/// `units`, which must be NUL-terminated and hold no other NUL.
fn terminated(units: Vec<u16>, what: &str) -> Result<Vec<u16>> {
    ensure!(
        units.last() == Some(&0) && units.iter().filter(|&&unit| unit == 0).count() == 1,
        "the handoff request's {what} is malformed"
    );
    Ok(units)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: &str = "S-1-5-21-1-2-3-1001";

    fn task() -> Task<'static> {
        Task {
            service: "MassRelay-0123456789abcdef",
            account: ACCOUNT,
            relay: r"C:\ProgramData\MassRelay\Recovery\MassRelay-0123456789abcdef\handoff-relay.exe",
            state_dir: r"C:\Users\A&B <x>\massrelay",
            system_dir: r"C:\Windows\system32",
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    #[test]
    fn the_relay_task_runs_only_when_asked_and_only_for_administrators() -> Result<()> {
        let task = task();
        let xml = task.xml()?;
        // No trigger starts it, and it is never started late.
        assert!(!xml.contains("<Triggers>") && !xml.contains("Trigger"));
        assert!(xml.contains("<StartWhenAvailable>false</StartWhenAvailable>"));
        assert!(xml.contains("<AllowStartOnDemand>true</AllowStartOnDemand>"));
        // The relay itself, as the account, without a stored password, never a shell.
        assert!(xml.contains(&format!("<Command>&quot;{}&quot;</Command>", task.relay)));
        assert!(xml.contains(
            r#"<Arguments>--state-dir &quot;C:\Users\A&amp;B &lt;x&gt;\massrelay&quot; update</Arguments>"#
        ));
        assert!(xml.contains("<LogonType>S4U</LogonType>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(!xml.contains("cmd") && !xml.contains("Password"));
        assert!(task.description().ends_with(MARKER));
        // The account gets nothing, so only an elevated process may run it.
        let sddl = task.sddl();
        assert!(sddl.starts_with("O:BAD:P("));
        assert!(!sddl.contains(ACCOUNT) && !sddl.contains(";WD)") && !sddl.contains(";AU)"));
        Ok(())
    }

    #[test]
    fn each_profile_has_its_own_task_and_pipe() {
        assert_eq!(task_name("MassRelay-1"), "MassRelay-1-Handoff");
        assert_eq!(pipe_name("MassRelay-1"), r"\\.\pipe\MassRelay-1-handoff");
        assert_ne!(pipe_name("MassRelay-1"), pipe_name("MassRelay-2"));
        // Elevated administrators and the system alone, at high integrity.
        assert!(PIPE_SDDL.starts_with("D:P("));
        assert!(PIPE_SDDL.ends_with("S:(ML;;NWNR;;;HI)"));
    }

    fn request() -> Request {
        Request {
            handles: [0x1c, 0x2a8, u64::MAX],
            launch: Launch {
                application: wide(r"C:\Users\A\massrelay.exe"),
                command: wide(r#""C:\Users\A\massrelay.exe" --state-dir "C:\s" update"#),
                directory: wide(r"C:\Windows\system32"),
                environment: [&wide("A=1")[..], &wide("Pfad=\u{e4}")[..], &[0]].concat(),
                flags: 0x0100_0000,
            },
        }
    }

    #[test]
    fn a_request_survives_only_whole() -> Result<()> {
        let whole = request();
        let bytes = whole.encode();
        assert_eq!(Request::read(&bytes[..])?, whole);
        for cut in 0..bytes.len() {
            assert!(Request::read(&bytes[..cut]).is_err(), "{cut}");
        }
        // A string that is not one string, or an environment that does not end.
        let mut split = request();
        split.launch.command = wide("a\0b");
        assert!(Request::read(&split.encode()[..]).is_err());
        let mut open = request();
        open.launch.environment = wide("A=1");
        assert!(Request::read(&open.encode()[..]).is_err());
        let mut other = bytes.clone();
        other[0] = b'X';
        assert!(Request::read(&other[..]).is_err());
        Ok(())
    }

    #[test]
    fn a_reply_says_which_process_was_started_or_why_not() -> Result<()> {
        let started = Reply::Started {
            pid: 4242,
            created: 133_000_000_000_000_000,
        };
        let bytes = started.encode();
        assert_eq!(Reply::read(&bytes[..])?, started);
        for cut in 0..bytes.len() {
            assert!(Reply::read(&bytes[..cut]).is_err());
        }
        let refused = Reply::Refused("Access is denied. (os error 5) \u{e4}".into());
        assert_eq!(Reply::read(&refused.encode()[..])?, refused);
        assert!(Reply::read(&[9u8][..]).is_err());
        // A relay that ends without a word is no answer.
        assert!(
            format!("{:#}", Reply::read(&[][..]).unwrap_err()).contains("ended before it answered")
        );
        Ok(())
    }
}
