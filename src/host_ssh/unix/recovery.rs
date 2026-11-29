use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};

use super::{Access, Reload, Unix};
use crate::host_ssh::config;
use crate::host_ssh::setup::{
    Failed, LeftAs, Staged, System, Transaction, also, configuration, verify,
};

#[cfg(test)]
const FIXTURE_ADAPTER: &str = r#"
    fixture)
        # Test-only adapter selection. Fixture files use the fixture account and GNU tools.
        root=$1 manager_kind=$2
        shift 2
        owner=$(id -u)
        config=$root/etc/sshd_config
        state=$root/recovery
        lock=$root/run/massrelay-sshd.lock
        definition=$root/$name.service
        manager=$root/bin/systemctl
        if [ "$manager_kind" = macos ]; then
            definition=$root/$label.plist
            manager=$root/bin/launchctl
        fi
        keyscan=$root/bin/ssh-keyscan
        if [ -f "$root/bin/sshd" ]; then sshd=$root/bin/sshd; fi
        ;;
"#;

impl Unix {
    pub(super) fn recovery(
        &self,
        action: &str,
        args: &[&OsStr],
        input: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let platform = if self.macos { "macos" } else { "linux" };
        #[cfg(test)]
        let fixture_script;
        #[cfg(test)]
        let (source, fixture) = if self.owner != 0 {
            fixture_script = SCRIPT.replace("# Test adapter configuration.", FIXTURE_ADAPTER);
            let root = self
                .config
                .parent()
                .and_then(|dir| dir.parent())
                .context("the SSH fixture has no root")?;
            (fixture_script.as_str(), Some(root))
        } else {
            (SCRIPT, None)
        };
        #[cfg(not(test))]
        let source = SCRIPT;
        let mut command = vec![
            "-c".as_ref(),
            source.as_ref(),
            "massrelay-sshd-recovery".as_ref(),
            action.as_ref(),
        ];
        #[cfg(test)]
        if let Some(fixture) = fixture {
            command.extend(["fixture".as_ref(), fixture.as_os_str()]);
        }
        command.push(platform.as_ref());
        if action == "prepare" {
            command.push(source.as_ref());
        }
        command.extend_from_slice(args);
        self.administer("/bin/sh", &command, input)
            .with_context(|| format!("SSH recovery job: {action}"))
    }

    pub(super) fn apply_recovery(
        &self,
        transaction: Transaction<'_>,
        finish: &mut dyn FnMut() -> Result<()>,
    ) -> Result<(), Failed> {
        let method = match transaction.reload {
            Some(Reload::Service(name)) => name.as_str(),
            Some(Reload::NextConnection) => "next",
            None => "offline",
        };
        let (port, key) = transaction.listener.unwrap_or((0, ""));
        let port = port.to_string();
        let change = transaction.change;
        let prepared = (|| {
            ensure!(
                method == "offline" || transaction.listener.is_some(),
                "the running SSH server's previous listener could not be verified"
            );
            let files = configuration(self, &change.original, Access::Administrator)?;
            let directory = self
                .config
                .parent()
                .context("the SSH configuration has no directory")?;
            let work = directory.join(".massrelay-sshd-recovery");
            let mut reserved = self.recovery_paths();
            reserved.push(work.clone());
            check_includes(&files, directory, &reserved)?;
            self.recovery(
                "prepare",
                &[method.as_ref(), port.as_ref(), key.as_ref()],
                Some(&change.candidate),
            )
            .context("the SSH configuration was not changed")?;
            let original = self.read(&work.join("original"), Access::Administrator)?;
            ensure!(
                original.as_deref() == Some(&change.original),
                "the SSH configuration changed while preparing recovery"
            );
            ensure!(
                configuration(self, &change.original, Access::Administrator)? == files,
                "the SSH configuration's included files changed while preparing recovery"
            );
            let staged = Staged::new(work.join("candidate-install"), || {});
            let verified = verify(self, &staged, transaction.expected)?;
            if let Some(reload) = transaction.reload {
                ensure!(
                    &self.reload_method(Access::Administrator)? == reload,
                    "the SSH listener's reload method changed while preparing recovery"
                );
            }
            let mut effective = String::new();
            for (connection, printed) in verified {
                // POSIX command substitution strips trailing newlines.
                let digest = Sha256::digest(printed.trim_end_matches('\n').as_bytes());
                effective.push_str(&format!("{digest:x} {connection}\n"));
            }
            Ok(effective)
        })();
        let effective = prepared.map_err(|error| Failed {
            error,
            left: LeftAs::Untouched,
        })?;

        let started = self.recovery("start", &[], Some(effective.as_bytes()));
        let progressed = started.and_then(|_| {
            let phase = self.wait_for_recovery(true)?;
            if phase != "ready" {
                return Err(anyhow!(
                    "the SSH recovery job ended before committing ({phase})"
                ));
            }
            finish()?;
            self.recovery("commit", &[], None)?;
            let phase = self.wait_for_recovery(false)?;
            ensure!(
                phase == "committed",
                "SSH recovery did not commit ({phase})"
            );
            Ok(())
        });
        let Err(error) = progressed else {
            return Ok(());
        };

        let mut result = self.phase();
        if result
            .as_deref()
            .is_ok_and(|phase| matches!(phase, "prepared" | "armed" | "ready"))
        {
            let abort = self.recovery("abort", &[], None);
            result = abort
                .and_then(|_| self.wait_for_recovery(false))
                .or_else(|_| self.phase());
        }
        let (left, detail) = match result.as_deref() {
            Ok("committed") => return Ok(()),
            Ok("restored") => (
                LeftAs::Restored,
                "the previous SSH configuration was restored and verified",
            ),
            Ok("rejected" | "draft") => (
                LeftAs::Untouched,
                "the recovery job made no SSH configuration change",
            ),
            Ok("conflict") => (
                LeftAs::Unsettled,
                "an administrator changed the SSH configuration during recovery",
            ),
            _ => (
                LeftAs::Unsettled,
                "the SSH recovery job still has a pending journal",
            ),
        };
        Err(Failed {
            left,
            error: also(error.context(detail), result.map(|_| ())),
        })
    }

    fn recovery_paths(&self) -> Vec<PathBuf> {
        #[cfg(test)]
        if self.owner != 0 {
            let root = self
                .config
                .parent()
                .expect("fixture config directory")
                .join("..");
            return vec![
                root.join("recovery"),
                root.join(if self.macos {
                    "com.massrelay.sshd-recovery.plist"
                } else {
                    "massrelay-sshd-recovery.service"
                }),
            ];
        }
        if self.macos {
            [
                "/var/db/massrelay-sshd-recovery",
                "/Library/LaunchDaemons/com.massrelay.sshd-recovery.plist",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect()
        } else {
            [
                "/var/lib/massrelay-sshd-recovery",
                "/etc/systemd/system/massrelay-sshd-recovery.service",
                "/etc/systemd/system/multi-user.target.wants/massrelay-sshd-recovery.service",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect()
        }
    }

    fn phase(&self) -> Result<String> {
        Ok(String::from_utf8(self.recovery("status", &[], None)?)?
            .trim_end()
            .to_owned())
    }

    fn wait_for_recovery(&self, waiting_for_ready: bool) -> Result<String> {
        let goal = if waiting_for_ready {
            "ready"
        } else {
            "terminal"
        };
        Ok(
            String::from_utf8(self.recovery("wait", &[goal.as_ref()], None)?)?
                .trim_end()
                .to_owned(),
        )
    }
}

/// Never create recovery artifacts where a current Include could find them. Use the
/// physical names too, so the standard /etc and /var aliases work on macOS.
pub(super) fn check_includes(
    files: &[Vec<u8>],
    directory: &Path,
    reserved: &[PathBuf],
) -> Result<()> {
    let reserved: Vec<_> = reserved
        .iter()
        .map(|path| physical_components(path))
        .collect();
    for file in files {
        for arguments in config::arguments(file, "include")? {
            for argument in arguments {
                let pattern = physical_components(&directory.join(&argument.value));
                ensure!(
                    !reserved.iter().any(|path| {
                        pattern.iter().zip(path).all(|(pattern, name)| {
                            (!name.starts_with('.') || pattern.starts_with('.'))
                                && config::matches(pattern, name)
                        })
                    }),
                    "SSH Include {:?} could read MassRelay recovery files",
                    argument.value
                );
            }
        }
    }
    Ok(())
}

fn physical_components(path: &Path) -> Vec<String> {
    // Canonicalize the longest existing prefix, which resolves aliases even when
    // the job's private directory and an Include's wildcard do not yet exist.
    let mut pending = Vec::new();
    for prefix in path.ancestors() {
        if let Ok(physical) = prefix.canonicalize() {
            let mut components: Vec<_> = physical
                .components()
                .filter_map(|component| match component {
                    Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            for component in pending.into_iter().rev() {
                if component == ".." {
                    components.pop();
                } else {
                    components.push(component);
                }
            }
            return components;
        }
        if let Some(Component::Normal(name)) = prefix.components().next_back() {
            pending.push(name.to_string_lossy().into_owned());
        } else if prefix.components().next_back() == Some(Component::ParentDir) {
            pending.push("..".into());
        }
    }
    pending
}

const SCRIPT: &str = r#"# Invoked by sudo with a fixed script, or by the system manager from the installed copy.
# The journal contains data only. Paths and executable names come from this script.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
LC_ALL=C
TZ=UTC0
export PATH LC_ALL TZ
unset CDPATH ENV BASH_ENV
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
action=$1 platform=$2
shift 2
manager_kind=$platform
owner=0
name=massrelay-sshd-recovery
label=com.massrelay.sshd-recovery
config=/etc/ssh/sshd_config
sshd=/usr/sbin/sshd
keyscan=/usr/bin/ssh-keyscan
manager=/usr/bin/systemctl
case $platform in
    linux)
        state=/var/lib/$name
        lock=/run/massrelay-sshd.lock
        definition=/etc/systemd/system/$name.service
        ;;
    macos)
        state=/var/db/$name
        lock=/var/run/massrelay-sshd.lock
        definition=/Library/LaunchDaemons/com.massrelay.sshd-recovery.plist
        manager=/bin/launchctl
        ;;
    # Test adapter configuration.
    *) fail "unknown SSH recovery platform" ;;
esac
[ "$(id -u)" = "$owner" ] || fail "SSH recovery requires administrator rights"
work=${config%/*}/.massrelay-sshd-recovery
worker=$state/worker

stat_file() {
    if [ "$platform" = macos ]; then
        stat -f "$1" "$2"
    else
        stat -c "$3" -- "$2"
    fi
}

trusted() {
    kind=$1 path=$2
    [ ! -L "$path" ] || fail "SSH recovery refuses the symbolic link $path"
    case $kind in
        directory) [ -d "$path" ] || fail "expected an SSH recovery directory at $path" ;;
        file) [ -f "$path" ] || fail "expected an SSH recovery file at $path" ;;
    esac
    info=$(stat_file '%u %Lp %l' "$path" '%u %a %h')
    read -r uid mode links <<DATA
$info
DATA
    [ "$uid" = "$owner" ] && [ "$((0$mode & 022))" -eq 0 ] ||
        fail "SSH recovery requires administrator ownership and write access at $path"
    [ "$kind" = directory ] || [ "$links" = 1 ] ||
        fail "SSH recovery refuses the hard-linked file $path"
    if [ "$platform" = macos ]; then
        access=$(ls -lde "$path") || fail "cannot read the ACL at $path"
        if printf '%s\n' "$access" | grep -Eq '^[[:space:]]*[0-9]+:.*[[:space:]]allow[[:space:]]'; then
            fail "SSH recovery cannot trust the explicit access grants at $path"
        fi
    fi
}

trusted_directory() (
    # Resolve the system's /etc and /var aliases, then check the complete physical path.
    cd -P -- "$1"
    directory=$(pwd -P)
    while :; do
        trusted directory "$directory"
        [ "$directory" != / ] || break
        if [ "$platform" = fixture ] && [ "$directory" = "$root" ]; then break; fi
        directory=${directory%/*}
        directory=${directory:-/}
    done
)

flush() {
    if [ "$platform" = macos ]; then
        /usr/bin/env -i /usr/bin/perl -MIO::Handle -e '
            for my $path (@ARGV) {
                open my $file, "<", $path or die "$path: $!\n";
                $file->sync or die "$path: $!\n";
            }' "$@"
    else
        sync -- "$@"
    fi
}

exists() { [ -e "$1" ] || [ -L "$1" ]; }
trusted_existing_files() {
    parent=$1
    shift
    for entry do
        if exists "$parent/$entry"; then trusted file "$parent/$entry"; fi
    done
}

identity() { stat_file '%d:%i:%u:%g:%p:%l:%m' "$1" '%d:%i:%u:%g:%f:%h:%y'; }
directory_id() { stat_file '%d:%i' "$1" '%d:%i'; }

phase() {
    if exists "$state/phase"; then
        trusted file "$state/phase"
        cat "$state/phase"
    else
        printf '%s\n' idle
    fi
}

publish() {
    printf '%s\n' "$2" > "$state/.next.$1"
    flush "$state/.next.$1"
    mv -f -- "$state/.next.$1" "$state/$1"
    flush "$state"
}

boot_id() {
    case $platform in
        macos) /usr/sbin/sysctl -n kern.boottime ;;
        linux) cat /proc/sys/kernel/random/boot_id ;;
        fixture) cat "$root/boot-id" ;;
    esac
}

lease() {
    [ -d "$lock" ] && [ ! -L "$lock" ] && [ -f "$lock/lease" ] || return 1
    printf '%s:%s:%s\n' "$(boot_id)" "$(directory_id "$lock")" "$(cat "$lock/lease")"
}

leased() { [ "$(lease)" = "$(cat "$state/lease")" ]; }

copy_config() {
    case $platform in
        macos) cp -p -- "$1" "$2" ;;
        *) cp --preserve=mode,ownership,timestamps,xattr -- "$1" "$2" ;;
    esac
}

matches() {
    [ -f "$config" ] && [ ! -L "$config" ] || return 1
    [ "$(identity "$config")" = "$(cat "$state/$1.id")" ] &&
        cmp -s -- "$config" "$work/$2"
}

candidate_is_sealed() {
    [ "$(identity "$work/candidate-install")" = "$(cat "$state/candidate.id")" ] &&
        cmp -s -- "$work/candidate-install" "$work/candidate"
}

check_config() {
    trusted file "$config"
    "$sshd" -t -f "$1"
}

read_listener() {
    method=$(cat "$state/method")
    port=$(cat "$state/port")
    key=$(cat "$state/key")
    case $method in ssh.service|sshd.service|next|offline) ;; *) fail "invalid SSH recovery reload method" ;; esac
    case $port in ''|*[!0-9]*) fail "invalid SSH recovery port" ;; esac
    if [ "$method" != offline ]; then
        [ "$port" -gt 0 ] && [ "$port" -le 65535 ] || fail "invalid SSH recovery port"
        case $key in 'ssh-ed25519 '*) ;; *) fail "invalid SSH recovery host key" ;; esac
    fi
}

probe() {
    [ "$method" != offline ] || return 0
    output=$("$keyscan" -T 5 -t ed25519 -p "$port" 127.0.0.1 2>/dev/null) || return 1
    printf '%s\n' "$output" | awk -v key="$key" '$1 !~ /^#/ && $2 " " $3 == key { found=1 } END { exit !found }'
}

verify_effective() {
    while IFS=' ' read -r expected connection; do
        case $expected in ''|*[!0-9a-f]*) return 1 ;; esac
        case $connection in user=*) ;; *) return 1 ;; esac
        printed=$("$sshd" -T -f "$work/candidate-install" -C "$connection") || return 1
        if [ "$platform" = macos ]; then
            digest=$(printf %s "$printed" | /usr/bin/shasum -a 256) || return 1
        else
            digest=$(printf %s "$printed" | sha256sum) || return 1
        fi
        [ "${digest%% *}" = "$expected" ] || return 1
    done < "$state/effective"
}

await_listener() {
    for delay in 0 1 1 1; do
        [ "$delay" -eq 0 ] || sleep "$delay"
        if probe; then return 0; fi
    done
    return 1
}

reload_server() {
    case $method in
        ssh.service|sshd.service)
            if [ "$1" = restore ] && ! "$manager" is-active --quiet "$method"; then
                "$manager" start "$method" || return 1
            fi
            "$manager" reload "$method"
            ;;
        next)
            if [ "$manager_kind" = macos ]; then
                "$manager" print system/com.openssh.sshd >/dev/null
            fi
            ;;
        offline)
            if [ "$manager_kind" = macos ]; then
                # A loaded Remote Login job may start a server for the next connection.
                if "$manager" print system/com.openssh.sshd >/dev/null 2>&1; then return 1; fi
            else
                for unit in ssh.service sshd.service ssh.socket sshd.socket; do
                    active=$("$manager" show --property=ActiveState --value "$unit") || return 1
                    case $active in inactive|failed) ;; *) return 1 ;; esac
                done
            fi
            ;;
    esac
}

recover() {
    read_listener
    if matches candidate candidate; then
        if ! check_config "$work/restore"; then
            publish phase retrying
            fail "the saved SSH configuration could not be validated; recovery will retry"
        fi
        # Compare again after validation. An administrator owns any unexpected replacement.
        if ! matches candidate candidate; then
            publish phase conflict
            return
        fi
        mv -f -- "$work/restore" "$config"
        flush "${config%/*}" "$work"
    elif ! matches original original && ! matches restore original; then
        publish phase conflict
        return
    fi
    if ! check_config "$config" || ! reload_server restore || ! await_listener; then
        publish phase retrying
        fail "the restored SSH listener could not be verified; recovery will retry"
    fi
    if matches original original || matches restore original; then
        publish phase restored
    else
        publish phase conflict
    fi
}

run() {
    case $(phase) in
        armed|ready|retrying) recover; return ;;
        prepared) ;;
        *) return 0 ;;
    esac
    if ! leased || [ "$(cat "$state/gate" 2>/dev/null || :)" = abort ]; then
        publish phase rejected
        return
    fi
    read_listener
    if ! matches original original || ! candidate_is_sealed || ! check_config "$work/candidate-install" ||
        ! check_config "$work/restore" || ! verify_effective ||
        ! probe || { { [ "$method" = offline ] || [ "$method" = next ]; } && ! reload_server apply; }; then
        publish phase rejected
        return
    fi
    publish phase armed
    if ! leased || ! matches original original || ! candidate_is_sealed; then
        recover
        return
    fi
    selected=original
    if ! cmp -s -- "$work/original" "$work/candidate"; then
        selected=candidate
        mv -f -- "$work/candidate-install" "$config"
        flush "${config%/*}" "$work"
    fi
    if ! reload_server apply || ! await_listener; then
        recover
        return
    fi
    publish phase ready
    # The caller still holds the machine lock and publishes its private profile here.
    # A restarted worker takes the recovery branch above, even if a gate was left behind.
    # The native manager also handles a terminated job. This deadline covers a
    # caller that keeps its lease but cannot finalize its private profile.
    deadline=$(( $(date +%s) + 60 ))
    while leased && [ "$(date +%s)" -lt "$deadline" ]; do
        gate=$(cat "$state/gate" 2>/dev/null || :)
        case $gate in
            commit)
                if probe && leased && matches "$selected" "$selected"; then
                    publish phase committed
                    return
                fi
                break
                ;;
            abort) break ;;
        esac
        sleep 0.2
    done
    recover
}

define() {
    if [ "$manager_kind" = macos ]; then
        arguments='<string>macos</string>'
        if [ "$platform" = fixture ]; then
            arguments="<string>fixture</string><string>$root</string><string>macos</string>"
        fi
        cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>$worker</string><string>run</string>$arguments</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
</dict></plist>
PLIST
    else
        {
            printf '%s\n' '[Unit]' 'Description=Recover interrupted MassRelay SSH configuration' \
                'After=ssh.service sshd.service ssh.socket sshd.socket' 'StartLimitIntervalSec=0' \
                '[Service]' 'Type=simple' 'Restart=on-failure' 'RestartSec=2s' \
                'RestartForceExitStatus=SIGHUP SIGINT SIGTERM SIGPIPE' 'RuntimeMaxSec=120'
            printf 'ExecStart=/bin/sh "%s" run %s' "$worker" "$platform"
            if [ "$platform" = fixture ]; then printf ' "%s" linux' "$root"; fi
            printf '\n%s\n' '[Install]' 'WantedBy=multi-user.target'
        }
    fi
}

register() {
    trusted_directory "${definition%/*}"
    if exists "$worker"; then trusted file "$worker"; fi
    printf '%s\n' "$1" > "$state/worker.new"
    if ! cmp -s -- "$state/worker.new" "$worker"; then
        flush "$state/worker.new"
        mv -f -- "$state/worker.new" "$worker"
        flush "$state"
    else
        rm -f -- "$state/worker.new"
    fi
    define > "$state/definition"
    if exists "$definition"; then
        trusted file "$definition"
        cmp -s -- "$state/definition" "$definition" ||
            fail "the persistent SSH recovery job definition was changed at $definition"
    else
        draft=$(mktemp "${definition%/*}/.massrelay-sshd.XXXXXXXX")
        cat "$state/definition" > "$draft"
        flush "$draft"
        mv -f -- "$draft" "$definition"
        flush "${definition%/*}"
    fi
    if [ "$manager_kind" = macos ]; then
        "$manager" enable "system/$label"
        if ! "$manager" print "system/$label" >/dev/null 2>&1; then
            "$manager" bootstrap system "$definition"
        fi
        shown=$("$manager" print "system/$label")
        printf '%s\n' "$shown" | grep -Fxq "$(printf '\tpath = %s' "$definition")" ||
            fail "launchd loaded an unexpected SSH recovery job"
    else
        "$manager" daemon-reload ||
            fail "systemd could not load the persistent SSH recovery job"
        "$manager" enable "$name.service" ||
            fail "systemd could not enable the persistent SSH recovery job"
        [ "$("$manager" is-enabled "$name.service")" = enabled ] ||
            fail "systemd did not enable persistent SSH recovery"
        [ "$("$manager" show --property=FragmentPath --value "$name.service")" = "$definition" ] &&
        [ -z "$("$manager" show --property=DropInPaths --value "$name.service")" ] ||
            fail "systemd loaded an unexpected SSH recovery definition"
    fi
    if [ "$manager_kind" != macos ]; then
        flush "${definition%/*}/multi-user.target.wants" "${definition%/*}"
    fi
}

start_worker() {
    trusted_directory "${definition%/*}"
    trusted file "$worker"
    trusted file "$definition"
    define | cmp -s -- - "$definition" || fail "the SSH recovery job definition changed"
    if [ "$manager_kind" = macos ]; then
        if ! "$manager" print "system/$label" >/dev/null 2>&1; then
            "$manager" bootstrap system "$definition"
        fi
        shown=$("$manager" print "system/$label")
        printf '%s\n' "$shown" | grep -Fxq "$(printf '\tpath = %s' "$definition")" ||
            fail "launchd loaded an unexpected SSH recovery job"
        "$manager" kickstart "system/$label"
    else
        [ "$("$manager" show --property=FragmentPath --value "$name.service")" = "$definition" ] &&
        [ -z "$("$manager" show --property=DropInPaths --value "$name.service")" ] ||
            fail "systemd loaded an unexpected SSH recovery definition"
        "$manager" start --no-block "$name.service"
    fi
}

wait_phase() {
    deadline=$(( $(date +%s) + 45 ))
    while :; do
        current=$(phase)
        case $current in
            prepared|armed) ;;
            ready) if [ "$1" = ready ]; then printf '%s\n' "$current"; return; fi ;;
            rejected|restored|conflict|committed|retrying)
                # A rename is visible before the directory sync returns.
                flush "$state" || fail "could not record the SSH recovery outcome"
                printf '%s\n' "$current"
                return
                ;;
            *) fail "unexpected SSH recovery phase $current" ;;
        esac
        [ "$(date +%s)" -lt "$deadline" ] || fail "timed out waiting for the system SSH recovery job"
        sleep 0.2
    done
}

needs_administrator() {
    if [ "$manager_kind" = macos ]; then
        stop="/bin/launchctl bootout system/$label"
    else
        stop="/usr/bin/systemctl stop $name.service"
    fi
    fail "system SSH recovery is $1. Inspect $config and the backups in $work. If an administrator verifies that the current configuration serves SSH and wants to keep it, run '$stop' as root, then remove $state/phase as root before retrying MassRelay."
}

trusted_directory "${state%/*}"
if [ "$action" = prepare ] && ! exists "$state"; then mkdir -m 700 -- "$state"; flush "${state%/*}"; fi
if ! exists "$state" && [ "$action" = check ]; then exit 0; fi
trusted directory "$state"
[ "$(stat_file '%Lp' "$state" '%a')" = 700 ] || fail "SSH recovery state must be private"

case $action in
    check)
        current=$(phase)
        case $current in
            armed|ready|prepared|retrying)
                start_worker && result=$(wait_phase terminal) || needs_administrator "$current"
                current=$result
                ;;
        esac
        case $current in
            idle|draft|rejected|restored|committed) ;;
            armed|ready|prepared|retrying|conflict) needs_administrator "$current" ;;
            *) fail "unknown SSH recovery state in $state" ;;
        esac
        ;;
    prepare)
        current_lease=$(lease) || fail "SSH recovery needs the machine lock"
        case $(phase) in
            idle|draft|rejected|restored|committed) ;;
            *) fail "system SSH still has a pending recovery in $state" ;;
        esac
        trusted_directory "${config%/*}"
        trusted file "$config"
        trusted_existing_files "$state" worker.new definition .next.phase .next.gate \
            original.id candidate.id restore.id lease method port key effective gate
        register "$1"
        publish phase draft
        if exists "$work"; then
            trusted directory "$work"
            rm -f -- "$work/original" "$work/restore" "$work/candidate" "$work/candidate-install"
            rmdir -- "$work"
        fi
        mkdir -m 700 -- "$work"
        copy_config "$config" "$work/original"
        copy_config "$work/original" "$work/restore"
        copy_config "$work/original" "$work/candidate-install"
        cat > "$work/candidate-install"
        cp -- "$work/candidate-install" "$work/candidate"
        identity "$config" > "$state/original.id"
        identity "$work/restore" > "$state/restore.id"
        identity "$work/candidate-install" > "$state/candidate.id"
        printf '%s\n' "$current_lease" > "$state/lease"
        printf '%s\n' "$2" > "$state/method"
        printf '%s\n' "$3" > "$state/port"
        printf '%s\n' "$4" > "$state/key"
        rm -f -- "$state/gate"
        flush "$work/original" "$work/restore" "$work/candidate-install" "$work/candidate" \
            "$work" "${config%/*}" "$state/original.id" "$state/candidate.id" "$state/restore.id" \
            "$state/lease" "$state/method" "$state/port" "$state/key" "$state"
        ;;
    start)
        [ "$(phase)" = draft ] && leased && matches original original ||
            fail "SSH recovery inputs changed before handoff"
        # The previous job may have published a terminal phase just before exiting.
        idle=
        for delay in 0 1 1; do
            [ "$delay" -eq 0 ] || sleep "$delay"
            if [ "$manager_kind" = macos ]; then
                shown=$("$manager" print "system/$label")
                if ! printf '%s\n' "$shown" | grep -Eq '^[[:space:]]*pid = '; then idle=yes; break; fi
            else
                status=$("$manager" show --property=ActiveState --value "$name.service")
                case $status in inactive|failed) idle=yes; break ;; esac
            fi
        done
        [ "$idle" = yes ] || fail "the persistent SSH recovery job is still running"
        cat > "$state/effective"
        flush "$state/effective"
        publish phase prepared
        start_worker
        ;;
    status)
        current=$(phase)
        flush "$state"
        printf '%s\n' "$current"
        ;;
    wait)
        wait_phase "$1"
        ;;
    commit|abort)
        leased || fail "SSH recovery lease ended"
        case $(phase) in
            ready) publish gate "$action" ;;
            armed|prepared) [ "$action" = abort ] && publish gate abort ;;
            rejected|restored|conflict|committed|retrying) ;;
            *) fail "invalid SSH recovery decision" ;;
        esac
        ;;
    run)
        case $(phase) in
            idle|draft|rejected|restored|committed|conflict) exit 0 ;;
        esac
        trusted_directory "${config%/*}"
        trusted directory "$work"
        trusted_existing_files "$state" original.id candidate.id restore.id lease method port key effective gate
        trusted_existing_files "$work" original restore candidate candidate-install
        run
        ;;
    *) fail "unknown SSH recovery action" ;;
esac
"#;
