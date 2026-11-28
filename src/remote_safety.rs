//! Refuse changes that could strand an operator when the command depends on remote access.

use std::{collections::HashSet, env, path::Path};

use anyhow::{Context, Result, ensure};

pub(crate) fn require_independent(dir: &Path, action: &str) -> Result<()> {
    require_origin(dir, action, false)
}

/// The Windows updater intentionally starts its helper as a child and exits.
pub(crate) fn require_independent_update_helper(dir: &Path) -> Result<()> {
    require_origin(dir, "update-apply", cfg!(windows))
}

fn require_origin(dir: &Path, action: &str, skip_launching_program: bool) -> Result<()> {
    ensure!(
        independent(skip_launching_program)?,
        "unsafe to run 'massrelay {action}' from this session: it could cut off access to {}. Nothing was changed. Use a console or access route that will stay available independently of MassRelay.",
        dir.display()
    );
    Ok(())
}

pub(crate) fn is_independent() -> Result<bool> {
    independent(false)
}

fn independent(skip_launching_program: bool) -> Result<bool> {
    if [
        crate::private::HOST_ENV,
        crate::private::SSH_ENV,
        "SSH_CLIENT",
        "SSH_TTY",
        // A detached terminal server can hide the SSH process that controls it now.
        "TMUX",
        "STY",
        "ZELLIJ",
    ]
    .iter()
    .any(|name| env::var_os(name).is_some())
    {
        return Ok(false);
    }
    Ok(!in_remote_session(skip_launching_program).context(
        "cannot establish that this command is independent of remote access. Nothing was changed",
    )?)
}

fn remote_ancestor(
    mut process: impl FnMut(u32) -> Result<Option<(u32, String)>>,
    mut pid: u32,
    executable: &str,
    skip_launching_program: bool,
) -> Result<bool> {
    let mut visited = HashSet::new();
    let (mut parent, _) = process(pid)?.context("could not identify this command's process")?;
    loop {
        ensure!(visited.insert(pid), "cannot follow the process's ancestry");
        if parent == 0 {
            return Ok(false);
        }
        let first = visited.len() == 1;
        let Some((next, name)) = process(parent)? else {
            if first && skip_launching_program {
                // The launcher is expected to exit during the Windows update handoff.
                return Ok(false);
            }
            anyhow::bail!("could not identify parent process {parent}");
        };
        let name = name.trim_end_matches(".exe");
        let massrelay = name.eq_ignore_ascii_case(executable) || name == "massrelay";
        let service = name.split_once(": ").map_or(name, |(service, _)| service);
        if (massrelay && !(skip_launching_program && first))
            || matches!(
                service,
                "sshd"
                    | "sshd-session"
                    | "sshd-auth"
                    | "wsmprovhost"
                    | "tmux"
                    | "screen"
                    | "zellij"
                    | "mosh-server"
                    | "cockpit-session"
                    | "cockpit-bridge"
            )
        {
            return Ok(true);
        }
        if parent == 1 || (cfg!(windows) && matches!(service, "services" | "wininit" | "explorer"))
        {
            return Ok(false);
        }
        pid = parent;
        parent = next;
    }
}

#[cfg(windows)]
fn executable() -> Result<String> {
    let path = env::current_exe()?;
    let name = path.file_name().context("the program has no filename")?;
    Ok(name
        .to_string_lossy()
        .to_ascii_lowercase()
        .trim_end_matches(".exe")
        .to_owned())
}

#[cfg(target_os = "linux")]
fn in_remote_session(skip_launching_program: bool) -> Result<bool> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").context("read the control group")?;
    if groups
        .lines()
        .filter_map(|line| line.splitn(3, ':').nth(2))
        .flat_map(|path| path.split('/'))
        .any(|unit| unit.starts_with("massrelay-client") && unit.ends_with(".service"))
    {
        return Ok(true);
    }
    let pid = std::process::id();
    let (_, name) = linux_process(pid)?.context("read this command's process name")?;
    remote_ancestor(linux_process, pid, &name, skip_launching_program)
}

#[cfg(target_os = "linux")]
fn linux_process(pid: u32) -> Result<Option<(u32, String)>> {
    use std::{fs, io};

    let stat = match fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read process {pid}")),
    };
    // Linux puts the command name in parentheses. It can contain spaces and ')' characters.
    let stat = String::from_utf8_lossy(&stat);
    let (command, fields) = stat.rsplit_once(')').context("read process stat fields")?;
    let (_, command) = command
        .split_once(" (")
        .context("read the process command name")?;
    let parent = fields
        .split_whitespace()
        .nth(1)
        .context("read the parent process ID")?
        .parse()?;
    Ok(Some((parent, command.into())))
}

#[cfg(target_os = "macos")]
fn in_remote_session(skip_launching_program: bool) -> Result<bool> {
    use std::{
        io,
        mem::{MaybeUninit, size_of},
    };

    let process = |pid: u32| -> Result<Option<(u32, String)>> {
        // Unlike PROC_PIDTBSDINFO, the short form can describe root-owned ancestors.
        let mut info = MaybeUninit::<libc::proc_bsdshortinfo>::uninit();
        let size = size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
        // SAFETY: the struct-sized buffer is writable and the return value must match it
        // before we use any fields.
        let written = unsafe {
            libc::proc_pidinfo(
                pid.try_into()?,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if written != size {
            return Err(io::Error::last_os_error()).with_context(|| format!("read process {pid}"));
        }
        // SAFETY: a full-sized successful call initialized the struct.
        let info = unsafe { info.assume_init() };
        let name = info
            .pbsi_comm
            .iter()
            .take_while(|&&unit| unit != 0)
            .map(|&unit| unit as u8)
            .collect::<Vec<_>>();
        Ok(Some((
            info.pbsi_ppid,
            String::from_utf8_lossy(&name).into_owned(),
        )))
    };
    let pid = std::process::id();
    // The kernel truncates both command names the same way.
    let (_, name) = process(pid)?.context("read this command's process name")?;
    remote_ancestor(process, pid, &name, skip_launching_program)
}

#[cfg(windows)]
fn in_remote_session(skip_launching_program: bool) -> Result<bool> {
    use std::{collections::HashMap, io, mem::size_of};

    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE},
        System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION},
    };

    // SAFETY: this metric takes no pointers and reports whether the session is remote desktop.
    if unsafe { GetSystemMetrics(SM_REMOTESESSION) } != 0 {
        return Ok(true);
    }
    struct Snapshot(HANDLE);
    impl Drop for Snapshot {
        fn drop(&mut self) {
            // SAFETY: the snapshot owns this valid handle.
            unsafe { CloseHandle(self.0) };
        }
    }
    // SAFETY: a system-wide process snapshot ignores the process ID.
    let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error()).context("read the process tree");
    }
    let snapshot = Snapshot(handle);
    let mut row = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: the snapshot and initialized output buffer are valid.
    if unsafe { Process32FirstW(snapshot.0, &mut row) } == 0 {
        return Err(io::Error::last_os_error()).context("read the first process");
    }
    let mut processes = HashMap::new();
    loop {
        let len = row
            .szExeFile
            .iter()
            .position(|&ch| ch == 0)
            .unwrap_or(row.szExeFile.len());
        processes.insert(
            row.th32ProcessID,
            (
                row.th32ParentProcessID,
                String::from_utf16_lossy(&row.szExeFile[..len]).to_ascii_lowercase(),
            ),
        );
        // SAFETY: the snapshot and output buffer remain valid.
        if unsafe { Process32NextW(snapshot.0, &mut row) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(error).context("read the next process");
        }
    }
    remote_ancestor(
        |pid| Ok(processes.get(&pid).cloned()),
        std::process::id(),
        &executable()?,
        skip_launching_program,
    )
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn in_remote_session(_: bool) -> Result<bool> {
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn ancestor(
        processes: &HashMap<u32, (u32, String)>,
        pid: u32,
        executable: &str,
        helper: bool,
    ) -> Result<bool> {
        remote_ancestor(
            |pid| Ok(processes.get(&pid).cloned()),
            pid,
            executable,
            helper,
        )
    }

    #[test]
    fn detects_a_carrier_even_after_session_variables_are_cleared() -> Result<()> {
        let mut processes = HashMap::from([
            (1, (0, "init".into())),
            (5, (4, "massrelay.exe".into())),
            (4, (3, "sudo".into())),
            (3, (2, "sh".into())),
            (2, (1, "sshd-session".into())),
        ]);
        assert!(ancestor(&processes, 5, "massrelay", false)?);
        processes.get_mut(&2).unwrap().1 = "massrelay.exe".into();
        assert!(ancestor(&processes, 5, "massrelay", false)?);
        processes.get_mut(&2).unwrap().1 = "login".into();
        assert!(!ancestor(&processes, 5, "massrelay", false)?);
        processes.get_mut(&2).unwrap().1 = "tmux: server".into();
        assert!(ancestor(&processes, 5, "massrelay", false)?);
        processes.remove(&2);
        assert!(ancestor(&processes, 5, "massrelay", false).is_err());
        Ok(())
    }

    #[test]
    fn update_helper_only_exempts_its_launching_program() -> Result<()> {
        let mut processes = HashMap::from([
            (1, (0, "init".into())),
            (5, (4, "helper.exe".into())),
            (4, (3, "massrelay.exe".into())),
            (3, (1, "powershell.exe".into())),
        ]);
        assert!(ancestor(&processes, 5, "helper", false)?);
        assert!(!ancestor(&processes, 5, "helper", true)?);
        processes.get_mut(&3).unwrap().1 = "sshd.exe".into();
        assert!(ancestor(&processes, 5, "helper", true)?);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn a_local_desktop_shell_does_not_need_explorers_exited_parent() -> Result<()> {
        let processes = HashMap::from([
            (5, (4, "massrelay.exe".into())),
            (4, (3, "powershell.exe".into())),
            (3, (2, "explorer.exe".into())),
        ]);
        assert!(!ancestor(&processes, 5, "massrelay", false)?);
        Ok(())
    }
}
