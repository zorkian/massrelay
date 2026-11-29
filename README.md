# MassRelay

> [!WARNING]
> **Alpha software.** MassRelay has yet to undergo in-depth security threat modeling. We recommend against using it at this stage.

Open a shell on your home workstation from your laptop, or reach a development service on another machine without opening a port on your router. MassRelay connects your devices in a small network and lets each device decide who can use its shell and TCP or UDP services.

Connections go directly between devices when possible and fall back to a relay when needed. Either way, shell and port traffic is end-to-end encrypted. The same binary runs on your devices and can host a relay on Linux or macOS.

## Install MassRelay

Release binaries are available for Linux and macOS on x86-64 and ARM64, and for Windows x86-64 on Windows 10 version 1809 or later.

Sign in with `gh auth login` before running the installer, or download the binary from [GitHub Releases](https://github.com/zorkian/massrelay/releases).

The installers use the latest release by default. Set `MASSRELAY_VERSION` to a tag to install a specific version.

If MassRelay already runs as a service, use [the update instructions](#update-massrelay) to keep a working executable available for rollback.

### Linux and macOS

```sh
gh api repos/zorkian/massrelay/contents/install.sh -H 'Accept: application/vnd.github.raw+json' | sh
massrelay --version
```

The binary goes in `~/.local/bin`. If your shell can't find it, add that directory to your `PATH` or call `~/.local/bin/massrelay` directly.

### Windows

Run in PowerShell.

```powershell
$installer = Join-Path $env:TEMP ("massrelay-install-" + [Guid]::NewGuid() + ".ps1")
try {
    gh api repos/zorkian/massrelay/contents/install.ps1 -H 'Accept: application/vnd.github.raw+json' > $installer
    if ($LASTEXITCODE -ne 0) { throw 'Could not download the MassRelay installer.' }
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File $installer
    if ($LASTEXITCODE -ne 0) { throw 'MassRelay installation failed.' }
} finally {
    Remove-Item -LiteralPath $installer -ErrorAction SilentlyContinue
}
& "$HOME/bin/massrelay.exe" --version
```

## Open your first remote shell

Get a **relay locator** from your relay operator. To host your own relay on Linux or macOS, start with `massrelay relay-init --help`.

1. On your **workstation**, run `massrelay create` and paste the locator. Save the invite it prints, then run `massrelay run`. Keep it running while the laptop joins.
2. Send the invite to your **laptop** through a trusted channel. Run `massrelay join`, paste the invite, then run `massrelay run`. An invite works once and expires in ten minutes. From an enrolled device that's running, use `massrelay invite` to make another.
3. In a separate terminal on each machine, run `massrelay status` and verify its endpoint ID. Each device approves the other's ID. The workstation also grants the laptop shell access.

On the workstation:

```sh
massrelay approve LAPTOP_ENDPOINT_ID --as laptop
massrelay enable shell laptop
```

On the laptop:

```sh
massrelay approve WORKSTATION_ENDPOINT_ID --as workstation
massrelay shell workstation
```

The devices finish pairing on the first connection attempt. You can also run `massrelay connect` without arguments in a terminal to pick an approved device.

Device names default to your hostname. Use `--name NAME` when creating or joining, or `--copy` on `create` and `invite` to put the invite on your clipboard.

## Share a service

Enable a service on the device that hosts it, then connect from the approved peer. For example, to give the laptop access to TCP port 4000 on the workstation:

```sh
# Workstation
massrelay enable tcp:4000 laptop

# Laptop
massrelay connect workstation tcp:4000
```

TCP connects through standard input and output. For UDP, grant an exact service such as `udp:5000` and connect with `massrelay connect workstation udp:5000 --listen 0`. MassRelay prints the local address where your application can send datagrams.

Persistent port grants reach services on the host's loopback address. Use `expose` to share one temporarily, with an optional target address:

```sh
massrelay expose --tcp 4000 --to laptop 127.0.0.1:8080
```

The exposure ends when the command exits. Omit the peer when enabling or disabling a service to change the default for paired devices. Disable a service for a named peer to exclude that peer from the default.

On Linux and macOS, shells run with the MassRelay account's usual permissions. On Windows, shells are regular by default. If the destination runs as an administrator, `massrelay shell PEER --elevated` can use the same shell grant to open an administrator shell. The destination chooses the shell executable with `massrelay run --shell PATH`.

## Keep MassRelay running

After creating or joining a network, stop any foreground `massrelay run` and run `massrelay install` to start a background service and set up SSH. Use `massrelay start` and `massrelay stop` to manage it. `massrelay restart` uses a background worker to restart the registered program, verify that it answers, and recover from a failed startup. Linux uses a systemd user unit. macOS uses a LaunchAgent in your login session.

Commands that would disconnect active sessions refuse and tell you to rerun with `--force`. This includes `update`, `restart`, `stop`, `uninstall`, and installs that would restart the service. The force flag authorizes the disconnection. The detached worker still verifies recovery for updates, restarts, and service replacements. Stopping or uninstalling deliberately removes this route into the machine. Arrange another route before using either command if you need to reconnect.

Run `massrelay install` from a local terminal, SSH, or a MassRelay shell. A matching service keeps running. When the service needs to restart, the command hands off to a background worker. On Windows it also checks for SSH logins that an OpenSSH restart could disconnect. Use `--force` to authorize a disconnection and `--yes` to accept the install plan without a prompt. The command prints the plan before acting and gives the log location when work is queued. If your session ends during the switch, reconnect from a paired device to check the result.

`install` lists the service and SSH changes it plans to make and asks before making them. Pass `-y` or `--yes` to skip that question, which you must do when there's no terminal to answer it. Changes to the system SSH server may still need `sudo`, a password, or other operating system approval, which `--yes` doesn't skip. If no usable system SSH server is found, the list says so, and `install` sets up the service and this account's SSH aliases without inbound SSH.

On Linux and macOS, the `sudo` step also registers a root-owned recovery job before replacing the SSH configuration. If the installer exits before it verifies and commits the new configuration, the job can restore the previous configuration, including after a reboot. The machine-wide job stays registered after profile uninstall. Its root-only journal and the latest configuration backups stay available for recovery and are reused by the next SSH configuration change.

From a paired device with a shell grant, use `ssh mr-PEER` or `ssh massrelay-PEER`. MassRelay carries the connection to the host's system OpenSSH server. That server controls login, shell startup, and SSH features. The setup adds an account-specific key file for these loopback logins alongside the current files. Direct SSH keeps its existing configuration. If you change the server's `AuthorizedKeysFile` paths, rerun `massrelay install` to refresh the loopback rule.

System OpenSSH must be running, reachable on IPv4 loopback, and have an Ed25519 host key. MassRelay's built-in shell is available independently of that server. Installation can require the account's usual operating-system permissions to change system SSH.

On Windows, run `massrelay install --allow-administrator` in elevated PowerShell under the account that enrolled the device. An elevated MassRelay shell can open that PowerShell remotely. Confirm the changes and enter the account password when prompted. With `--password-stdin`, also pass `--yes`. The service starts before sign-in and uses Windows PowerShell by default. Rerun `install` if the account password changes.

Windows also needs to allow the enrolling account to run an elevated recovery task when replacing a running service, including the **Log on as a batch job** right. If the task cannot start, MassRelay keeps the current service registration.

To remove the service and MassRelay's SSH setup, run `massrelay uninstall`. If the service needs to stop, the command hands that step to a background worker. On Linux and macOS, it removes the system SSH configuration first so you can answer any sudo prompt in your terminal. It lists the removals and asks first, with the same `--yes` option. Your enrollment, device keys, logs, the program, and your own SSH settings stay, as do the records that stop an old SSH alias from naming another device. The `Include` that `install` added to `~/.ssh/config` is removed with the last profile that needs it. Files that were changed since `install` wrote them are left in place and listed. If a removal fails partway, run `uninstall` again.

## See what's happening

| Command | What it shows |
| --- | --- |
| `massrelay status` | Active shells and forwards in both directions, whether each is direct or relayed, and the last reported peer versions |
| `massrelay peers` | Network members, names, approvals, and pairing state |
| `massrelay list` | Shell and port grants, defaults, exclusions, and active exposures |
| `massrelay ping PEER` | Round-trip time and packet loss to a mutually approved peer. Use `-c` to change the probe count. |
| `massrelay logs` | Recent runtime diagnostics, approvals, grants, and connections. Add `--follow` for live output. |

Each successful `ping` reply shows the path the connection had selected for sending when the reply arrived. It shows `direct` with the remote socket address, `via relay`, or `unknown` if the path is unavailable (including with an older daemon). Individual probe and reply packets may travel over other paths.

Diagnostics come from the operating system. Entries marked `[audit]` come from MassRelay's local connection log. If you ran the daemon with a custom `--log-file PATH`, pass that path to `massrelay logs --log-file PATH`.

Use `massrelay rename NEW_NAME` to change how this device introduces itself to peers. They learn the new name the next time you connect after mutual approval. Use `massrelay rename PEER NEW_NAME` to change a local alias using the peer's current alias or exact endpoint ID. Both forms preserve permissions and live connections.

Use `massrelay decline PEER` to end a pairing. Use `massrelay revoke PEER` to cut off access immediately on this device and remove the peer from the network once membership syncs.
These commands, `disable`, and `approve --reapprove` check for active sessions affected by the change. When sessions are active, rerun with `--force` to authorize disconnecting them. When idle, the command can ask for confirmation because it still withdraws access.

## What the relay can see

A forwarding relay sees which endpoint IDs it forwards between, their relay-facing IP addresses, and packet sizes and timing. It cannot read shell or port traffic, identify the requested service or port, or see the contents of a session. A reachable direct route can keep working while the relay is down.

The relay also hosts an encrypted mailbox for membership and invites. It can see operation types, access credentials, opaque storage handles, and ciphertext sizes and timing. Devices encrypt and verify the contents, including the roster and device names.

## Update MassRelay

Run `massrelay update` over MassRelay, SSH, or from a local terminal. It queues an independent worker and prints the log location. Your sessions stay live while the worker verifies the download, saves the previous executable and arms recovery. Plain `update` refuses when sessions or temporary exposures are active. The worker checks again just before switching and logs a refusal if activity began after queueing. Run `massrelay update --force` to authorize disconnecting those sessions at the switch. Reconnect from a paired device afterward.

The worker checks fresh sessions from the peers connected before the switch. If there were no active sessions, any paired peer with a shell grant can provide the check. A peer on `0.6.0` can verify access automatically by briefly opening a shell using its existing grant. From an older peer, reconnect and run a command in a fresh shell. If the check fails, the worker restores the saved release. The recovery journal and log describe the result. The updater needs access to the public GitHub release and permission to restore the registered service.

After a reboot, Linux and macOS resume pending service recovery when the user's service manager starts. On Windows, the recovery task can run before sign-in under the same account as the service.

For an enrolled device without a service, run `massrelay install` to register it. If its service is stopped, run `massrelay start` before `massrelay update` so the updater can identify the running version and its peer routes. If the command reports a pending update, use the log it prints to follow recovery.

### Upgrade from v0.5.10, v0.6.0, or v0.7.0

The updater built into v0.5.10 and v0.6.0 waits for idle. The updater built into v0.7.0 can disconnect live sessions even without the force flag. Download the v0.7.1 binary separately if you want the active-session consent check on your first upgrade. If an older update is still waiting, cancel that updater before starting the migration. Use Ctrl-C if it is running in your terminal. For a queued update, use the service manager to stop the separate update worker named in the update output, leaving the client service running.

To upgrade while connections are active, download v0.7.1 into a separate directory and run that copy's `update --force` command against the existing profile. Use the same account and state directory as the running service. The worker will verify the replacement and update the executable at the service's existing path.

On Linux and macOS, use the v0.7.1 installer to download and check the binary. [install.sh](https://raw.githubusercontent.com/zorkian/massrelay/v0.7.1/install.sh)

```sh
new="$HOME/.local/lib/massrelay/0.7.1"
MASSRELAY_VERSION=v0.7.1 MASSRELAY_INSTALL_DIR="$new" sh ./install.sh
"$new/massrelay" update --force
```

On Windows, use the v0.7.1 installer from an elevated PowerShell under the enrolling account. [install.ps1](https://raw.githubusercontent.com/zorkian/massrelay/v0.7.1/install.ps1)

```powershell
$new = Join-Path $HOME 'bin\massrelay-0.7.1'
.\install.ps1 -Version v0.7.1 -InstallDir $new
& (Join-Path $new 'massrelay.exe') update --force
```

Add the existing `--state-dir` if your service uses a custom profile. Check the update log and reconnect after the switch. The original command on your `PATH` can be used again once the log reports success. If you want to move the service to the new directory instead, run the new binary's `install` command and keep the previous executable available for recovery.

If you're upgrading from relay-managed membership in v0.4.0 or earlier, create a new network using the setup above.

## Build from source

To build from source, install stable Rust and a platform C toolchain, then run `cargo build --locked --release`. Run `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings` to check the code. On Unix, `cargo test --locked -- --ignored --test-threads=1` covers native networking and shells. On Linux, `python3 tests/private.py target/release/massrelay` exercises the CLI on loopback.

On Linux, `tests/update-systemd.sh target/debug/massrelay` checks switching and rollback with a disposable profile and systemd user service.

## License

MassRelay is available under the [MIT License](LICENSE).
