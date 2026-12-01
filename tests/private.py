"""Exercise private discovery through the real CLI on loopback.

Build the binary, then run:

    cargo build
    python3 tests/private.py target/debug/massrelay

Every relay, device and key is throwaway, in a temporary directory, on 127.0.0.1. Nothing here
says anything about deployment, HTTPS or platform durability. Run the driver from an independent
session, since it also acts as the operator outside the peer shells it creates.
"""

import base64
import hmac
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from network_fixtures import (  # noqa: E402
    TcpTarget, UdpTarget, echo, eventually, free_port, read_exactly, read_line, stop,
)


def exercise(binary, root):
    processes = []
    try:
        _exercise(binary, root, processes)
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                try:
                    os.kill(process.pid, signal.SIGCONT)
                except OSError:
                    pass
            stop(process)


def _exercise(binary, root, processes):
    inherited = {k: v for k, v in os.environ.items() if not k.startswith("MASSRELAY_")}

    def args(state, *command):
        return [binary, "--state-dir", str(root / state), *command]

    def cli(state, *command, data=None, check=True):
        result = subprocess.run(
            args(state, *command), input=data, capture_output=True, text=True,
            timeout=90, env=inherited,
        )
        if check:
            assert result.returncode == 0, (command, result.stdout, result.stderr)
        return result

    def start(state, *command):
        log = (root / f"{state}.log").open("a")
        process = subprocess.Popen(
            args(state, *command), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            env=inherited,
        )
        processes.append(process)
        return process

    def popen(state, *command):
        process = subprocess.Popen(
            args(state, *command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=inherited, bufsize=0,
        )
        processes.append(process)
        return process

    def finish(process):
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=30) == 0, (root / "log").name

    def run(state):
        extra = ("--log-file", str(root / "laptop-events.jsonl")) if state == "b" else ()
        process = start(
            state, "run", "--shell", "/bin/sh", "--bind", "127.0.0.1:0",
            "--sync-every", "1", *extra,
        )
        eventually(
            lambda: "runtime running as" in (root / f"{state}.log").read_text(),
            f"{state} runtime started",
        )
        return process

    def key(state):
        line = [l for l in cli(state, "status").stdout.splitlines() if l.startswith("Endpoint:")]
        return line[0].split()[1]

    def status(state):
        return cli(state, "status").stdout

    def peers(state):
        rows = cli(state, "peers").stdout.splitlines()
        assert rows[0].split("\t") == ["ENDPOINT", "NAME", "ALIAS", "MEMBER", "LOCAL", "REMOTE", "PAIRED"]
        return {row.split("\t")[0]: row.split("\t")[1:] for row in rows[1:]}

    def members(state):
        return {k for k, row in peers(state).items() if row[2] == "yes"}

    def terminal(source, target, allowed, *flags):
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            args(source, "shell", target, *flags), stdin=slave, stdout=slave, stderr=slave,
            env=inherited,
        )
        os.close(slave)
        output = bytearray()
        sent = False
        try:
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        data = os.read(master, 65536)
                    except OSError:
                        break
                    if not data:
                        break
                    output.extend(data)
                    if allowed and not sent:
                        # Split the marker so terminal echo alone cannot satisfy the check.
                        os.write(master, b"printf '%s%s\\n' PRIVATE_ SMOKE; exit 7\r")
                        sent = True
                if proc.poll() is not None and not ready:
                    break
            code = proc.wait(timeout=5)
        finally:
            os.close(master)
            stop(proc)
        if allowed:
            assert code == 7 and b"PRIVATE_SMOKE" in output, (code, bytes(output))
        else:
            assert code == 1 and b"PRIVATE_SMOKE" not in output, (code, bytes(output))
            assert b"refus" in output.lower() or b"not " in output.lower(), bytes(output)
        return bytes(output)

    def open_shell(source, target):
        """Return the command, its terminal, and the PID of the live destination shell."""
        master, slave = pty.openpty()
        proc = subprocess.Popen(
            args(source, "shell", target), stdin=slave, stdout=slave, stderr=slave,
            env=inherited,
        )
        os.close(slave)
        processes.append(proc)
        output = bytearray()
        os.write(master, b"printf '%s%s=%s\\n' LIVE_ SHELL \"$$\"\r")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if match := re.search(rb"LIVE_SHELL=(\d+)\r?\n", output):
                return proc, master, int(match[1])
            if select.select([master], [], [], 0.1)[0]:
                output.extend(os.read(master, 65536))
        raise AssertionError(bytes(output))

    def type_line(master, line, until):
        """Type into a live shell and return what it shows, through `until`."""
        os.write(master, line.encode() + b"\r")
        output = bytearray()
        deadline = time.monotonic() + 30
        while until not in output:
            assert time.monotonic() < deadline, (line, bytes(output))
            if select.select([master], [], [], 0.1)[0]:
                output.extend(os.read(master, 65536))
        return bytes(output)

    def session_ends(proc, master):
        """Drain a shell's terminal until the removal of its access ends it."""
        output = bytearray()
        deadline = time.monotonic() + 45
        while proc.poll() is None:
            assert time.monotonic() < deadline, bytes(output)
            if select.select([master], [], [], 0.1)[0]:
                try:
                    output.extend(os.read(master, 65536))
                except OSError:
                    break
        assert proc.wait(timeout=45) != 0, bytes(output)
        os.close(master)

    def process_gone(pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        return False

    def forward(source, target, service, data=b""):
        # A UDP forward listens on an ephemeral port: the target holds the service's port here.
        extra = ("--listen", "0") if service.startswith("udp:") else ()
        return subprocess.run(
            args(source, "connect", target, service, *extra), input=data,
            capture_output=True, timeout=60, env=inherited,
        )

    def refused(source, target, service):
        result = forward(source, target, service, b"unsent")
        assert result.returncode == 1 and not result.stdout, result
        assert b"refused" in result.stderr.lower(), result.stderr
        return result.stderr.decode()

    def envelope(text):
        body = text.strip().removeprefix("mrprivinv0_")
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

    def seal(value):
        raw = base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
        return "mrprivinv0_" + raw

    def locator(text):
        body = text.strip().removeprefix("mrprivx1_")
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

    def encode_locator(value):
        raw = base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
        return "mrprivx1_" + raw

    udp, tcp = free_port(socket.SOCK_DGRAM), free_port(socket.SOCK_STREAM)
    qad = free_port(socket.SOCK_DGRAM)
    advertised = ("--public-udp", f"127.0.0.1:{udp}", "--url", f"http://127.0.0.1:{tcp}")
    binds = (
        "--udp-bind", f"127.0.0.1:{udp}", "--relay-bind", f"127.0.0.1:{tcp}",
        "--qad-bind", f"127.0.0.1:{qad}",
    )
    relay_locator = cli("relay", "relay-init", *advertised).stdout.strip()

    def log_count(state, text):
        path = root / f"{state}.log"
        return path.read_text().count(text) if path.exists() else 0

    def start_relay(state="relay"):
        before = log_count(state, "relay listening")
        process = start(state, "relay", *binds)
        eventually(
            lambda: log_count(state, "relay listening") > before,
            "private relay started",
        )
        return process

    def stop_relay(process):
        stop(process)
        eventually(lambda: process.poll() is not None, "relay stopped")
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", tcp)) != 0, "the relay port still accepts"

    relay = start_relay()
    assert log_count("relay", f"127.0.0.1:{qad} UDP (address discovery)") == 1

    # The sole command set handles encrypted discovery; v0.4.0 wrappers and
    # the relay-owned creation ticket cannot be invoked.
    for obsolete in [("private", "status"), ("private-relay",), ("relay-ticket",)]:
        assert cli("a", *obsolete, check=False).returncode == 2

    # ------------------------------------------------------------ operator admission
    # A locator whose access credential the operator never granted is refused by the relay
    # before any profile is saved; the running relay logs no credential.
    forged = locator(relay_locator)
    forged["access"] = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
    intruder = cli(
        "intruder", "create", "--relay", encode_locator(forged), "--bind", "127.0.0.1:0",
        check=False,
    )
    assert intruder.returncode == 1 and "access credential" in intruder.stderr, intruder
    assert not (root / "intruder" / "private-experimental-0" / "private-device.json").exists()
    assert locator(relay_locator)["access"] not in (root / "relay.log").read_text()
    busy = cli("relay", "relay-grants", "list", check=False)
    assert busy.returncode == 0, busy  # listing reads only; changes need the relay stopped
    busy = cli("relay", "relay-grants", "issue", check=False)
    assert busy.returncode == 1 and "in use" in busy.stderr, busy

    # ------------------------------------------------------------ create and join
    created = cli("a", "create", "--name", "workstation", "--bind", "127.0.0.1:0", data=relay_locator + "\n")
    invite = created.stdout.strip()
    assert invite.startswith("mrprivinv0_")
    assert (root / "a" / "private-experimental-0" / "private-device.json").exists()
    assert not (root / "a" / "device.json").exists(), "no legacy profile is written"
    again = cli("a", "create", "--relay", relay_locator, check=False)
    assert again.returncode == 1 and "already" in again.stderr, again
    # Issuing invites needs the running owner.
    offline = cli("a", "invite", check=False)
    assert offline.returncode == 1 and "start it in the foreground" in offline.stderr, offline
    assert "Runtime: not running" in status("a")

    run_a = run("a")
    # A duplicate must refuse ownership before trying to bind, even when its port is occupied.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        bind = f"127.0.0.1:{occupied.getsockname()[1]}"
        second = cli("a", "run", "--bind", bind, check=False)
    assert second.returncode == 1 and "already running" in second.stderr, second

    # An envelope whose locator names another relay or incarnation than its invite is refused
    # before anything is sent or saved.
    other_relay = locator(cli("other-relay", "relay-init", *advertised).stdout)
    assert invite.startswith("mrprivinv0_") and invite not in (root / "a.log").read_text()
    for field in ["server", "incarnation"]:
        swapped = envelope(invite)
        swapped["locator"][field] = other_relay[field]
        refusal = cli("wrong", "join", "--bind", "127.0.0.1:0", data=seal(swapped), check=False)
        assert refusal.returncode == 1 and "nothing was sent" in refusal.stderr, refusal
        assert not (root / "wrong" / "private-experimental-0" / "private-device.json").exists()

    # The same invite, unchanged, admits b: the running issuer reserves the request, stages,
    # publishes and settles the Add, and dispatches the sealed reply.
    joined = cli("b", "join", "--name", "laptop", "--bind", "127.0.0.1:0", data=invite + "\n")
    assert "joined the network" in joined.stderr.lower(), joined.stderr
    a, b = key("a"), key("b")
    assert joined.stdout.strip() == b
    resumed = cli("b", "join", check=False)
    assert resumed.returncode == 1 and "already a member" in resumed.stderr
    # A used invite admits nobody else.
    reused = cli("c", "join", "--bind", "127.0.0.1:0", data=invite + "\n", check=False)
    assert reused.returncode == 1 and "used by another device" in reused.stderr, reused
    assert "Membership: not joined" in status("c")
    cli("b", "rename", "renamed-laptop")
    assert cli("b", "rename", "invalid name", check=False).returncode == 1
    assert "Name: renamed-laptop\n" in status("b")
    assert key("b") == b
    run_b = run("b")
    eventually(lambda: members("a") == {b} and members("b") == {a}, "a and b see each other")

    assert peers("a")[b][0] == "laptop"
    assert peers("b")[a][0] == "workstation"
    unverifiable = cli("a", "approve", "laptop", check=False)
    assert unverifiable.returncode == 1 and b in unverifiable.stderr
    assert peers("a")[b][3] == "none"

    # ------------------------------------------------------ pairing and services
    # Unapproved: refused, and nothing is paired.
    terminal("b", a, False)
    assert cli("b", "ping", a, "-c", "1", check=False).returncode == 1
    cli("a", "approve", b, "--as", "bob")
    terminal("b", a, False)
    assert peers("a")[b][0] == "laptop", "a did not learn the unpaired device's rename"
    cli("b", "approve", a, "--as", "alice")
    # Mutually approved, but no grant: refused; the attempt completes the pairing.
    terminal("b", "alice", False)
    eventually(lambda: peers("a")[b][5] == "yes", "a paired with b")
    ping = cli("b", "ping", "alice", "-c", "2")
    assert "2 packets transmitted, 2 received" in ping.stdout, ping
    replies = [line for line in ping.stdout.splitlines() if line.startswith("reply from alice:")]
    assert len(replies) == 2 and all(
        re.search(r" ms (?:direct (?:[0-9.]+|\[[0-9a-fA-F:]+\]):\d+|via relay)$", line)
        for line in replies
    ), ping.stdout
    alias = cli("a", "approve", b, "--as", b, check=False)
    assert alias.returncode == 1 and "must not look like an endpoint key" in alias.stderr
    unknown = cli("a", "enable", "shell", "carol", check=False)
    assert unknown.returncode == 1 and "no peer pinned" in unknown.stderr

    cli("a", "enable", "shell", "bob")
    terminal("b", "workstation", True)
    terminal("b", "workstation", False, "--elevated")

    # Try to cut the operator's only session from inside it, including after env cleanup.
    guarded, master, _ = open_shell("b", "alice")
    try:
        status_line = "; printf 'STATUS_%s\\n' \"$?\""

        def declined(command, redirect="", answer=None):
            line = shlex.join(command) + redirect + status_line
            if answer is None:
                shown = type_line(master, line, b"STATUS_1\r\n")
            else:
                shown = type_line(master, line, b"Proceed? [y/N] ")
                shown += type_line(master, answer, b"STATUS_1\r\n")
            assert b"Nothing was changed" in shown, (command, shown)
            if answer is None and "backup" not in command:
                assert b"--force" in shown, (command, shown)

        type_line(master, "unset MASSRELAY_SHELL_HOST" + status_line, b"STATUS_0\r\n")
        granted, paired = cli("a", "list").stdout, peers("a")
        # A restart without a recovery path leaves the original session connected.
        declined(args("a", "restart"))
        declined(args("a", "uninstall", "--yes"))
        # These remove access on purpose, so each needs explicit consent wherever it runs.
        denied_backup = root / "denied-backup"
        removals = [
            args("a", *command) for command in [
                ("stop",), ("decline", "bob"), ("revoke", "bob"),
                ("disable", "shell", "bob"),
                ("approve", "bob", "--reapprove"),
            ]
        ]
        for command in removals:
            declined(command, redirect=" </dev/null")
            declined(command)
        # Bob has an explicit grant, so removing the default would leave this shell up.
        declined(args("a", "disable", "shell"), answer="n")
        backup = args("relay", "relay-store", "backup", "--final", "--to", str(denied_backup))
        declined(backup, redirect=" </dev/null")
        declined(backup, answer="n")
        assert (cli("a", "list").stdout, peers("a")) == (granted, paired)
        assert not denied_backup.exists()
        type_line(master, "printf '%s%s\\n' ACCESS_ STILL_WORKS", b"ACCESS_STILL_WORKS\r\n")
        # Only --force authorizes ending the active session.
        os.write(master, shlex.join(args("a", "disable", "shell", "bob", "--force")).encode() + b"\r")
        session_ends(guarded, master)
    finally:
        stop(guarded)
    terminal("b", "alice", False)
    cli("a", "enable", "shell", "bob")
    terminal("b", "alice", True)

    # --force removes access from inside the session too, and a new session works once the
    # access is restored.
    for command in [("decline", "bob"), ("approve", "bob", "--reapprove")]:
        doomed, master, _ = open_shell("b", "alice")
        try:
            os.write(master, shlex.join(args("a", *command, "--force")).encode() + b"\r")
            session_ends(doomed, master)
        finally:
            stop(doomed)
        if command[0] == "decline":
            terminal("b", "alice", False)
            cli("a", "approve", "bob", "--reapprove", "--force")
        cli("a", "enable", "shell", "bob")
        terminal("b", "alice", True)

    echo_target, other_target = TcpTarget(echo), TcpTarget(echo)
    tcp_service, other_service = f"tcp:{echo_target.port}", f"tcp:{other_target.port}"
    refused("b", "alice", tcp_service)
    cli("a", "enable", tcp_service, "bob")
    payload = os.urandom(256 * 1024)
    result = forward("b", "alice", tcp_service, payload)
    assert result.returncode == 0 and result.stdout == payload, result.stderr
    # A grant covers one exact service.
    refused("b", "alice", other_service)
    assert other_target.accepted == 0

    udp_target = UdpTarget()
    udp_service = f"udp:{udp_target.port}"
    refused("b", "alice", udp_service)
    cli("a", "enable", udp_service, "bob")
    datagrams = popen("b", "connect", "alice", udp_service, "--listen", "0")
    line = read_line(datagrams.stderr, "send datagrams to")
    local = int(line.strip().rsplit(":", 1)[1])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.settimeout(15)
        for size in [0, 1, 1400, 9000]:
            datagram = os.urandom(size)
            sender.sendto(datagram, ("127.0.0.1", local))
            assert sender.recv(65536) == datagram
    cli("a", "disable", udp_service, "bob", "--force")
    assert datagrams.wait(timeout=20) == 1
    refused("b", "alice", udp_service)

    # A default covers paired peers unless excluded; disabling a peer excludes it.
    refused("b", "alice", other_service)
    cli("a", "enable", other_service)
    assert forward("b", "alice", other_service, b"default").stdout == b"default"
    cli("a", "disable", other_service, "bob", "--force")
    refused("b", "alice", other_service)
    assert f"Excluded from default: {other_service} for {b}" in status("a")
    cli("a", "disable", "shell", "bob", "--force")
    terminal("b", "alice", False)
    cli("a", "enable", "shell", "bob")
    terminal("b", "alice", True)
    eventually(lambda: peers("a")[b][:2] == ["renamed-laptop", "bob"], "offline rename reported")

    # A temporary exposed port can address a target chosen by the destination
    # and closes any active session when the exposure command leaves.
    exposed_port = free_port(socket.SOCK_STREAM)
    exposed_service = f"tcp:{exposed_port}"
    target = f"127.0.0.1:{echo_target.port}"
    exposure = popen("a", "expose", "--tcp", str(exposed_port), "--to", "renamed-laptop", target)
    eventually(
        lambda: any(exposed_service in row and "temporary" in row and target in row
                    for row in cli("a", "list").stdout.splitlines()),
        "temporary grant with custom target",
    )
    exposed_session = popen("b", "connect", "workstation", exposed_service)
    exposed_session.stdin.write(b"temporary")
    assert read_exactly(exposed_session.stdout, 9) == b"temporary"
    finish(exposure)
    assert exposed_session.wait(timeout=20) == 1
    refused("b", "alice", exposed_service)

    exposed_port = free_port(socket.SOCK_DGRAM)
    exposed_udp = f"udp:{exposed_port}"
    udp_target_addr = f"127.0.0.1:{udp_target.port}"
    exposure = popen("a", "expose", "--udp", str(exposed_port), "--to", "renamed-laptop", udp_target_addr)
    eventually(lambda: exposed_udp in cli("a", "list").stdout, "temporary UDP grant")
    udp_session = popen("b", "connect", "workstation", exposed_udp, "--listen", "0")
    local = int(read_line(udp_session.stderr, "send datagrams to").strip().rsplit(":", 1)[1])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.settimeout(15)
        sender.sendto(b"exposed UDP", ("127.0.0.1", local))
        assert sender.recv(4096) == b"exposed UDP"
    finish(exposure)
    assert udp_session.wait(timeout=20) == 1

    # The native shell/TCP/UDP test establishes direct routes with the mailbox
    # offline. This CLI fixture uses relay discovery, so a previous call alone
    # says nothing about whether Iroh has negotiated a direct path.
    stop_relay(relay)
    assert members("a") == {b}
    assert members("b") == {a}
    # Address discovery is optional. With its port taken, the relay still starts and serves
    # the mailbox and relay transport that the rest of this test uses.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
        taken.bind(("127.0.0.1", qad))
        relay = start_relay()
    assert log_count("relay", "address discovery is unavailable") == 1

    # ------------------------------- stop while a relay call stalls and a shell is live
    # The relay process is frozen, so the issuer's next membership call stalls on its open
    # loopback mailbox connection. Stopping the runtime wakes that call, ends the live shell
    # into it, releases the profile and exits cleanly; the runtime then starts again at once.
    shell, master, shell_pid = open_shell("b", "alice")
    def shows_connection(state, direction, peer, service):
        return any(
            row.rsplit("\t", 1) in (
                [f"{direction}\t{peer}\t{service}", "direct"],
                [f"{direction}\t{peer}\t{service}", "via relay"],
            )
            for row in status(state).splitlines()
        )

    eventually(lambda: shows_connection("a", "inbound", "bob", "shell"), "inbound shell status")
    eventually(lambda: shows_connection("b", "outbound", "alice", "shell"), "outbound shell status")
    version = subprocess.check_output([binary, "--version"], text=True).strip().rsplit(" ", 1)[1]
    eventually(lambda: f"bob\t{version}\t20" in status("a"), "inbound peer version")
    eventually(lambda: f"alice\t{version}\t20" in status("b"), "outbound peer version")
    # A downloaded program checks itself against a profile before 'massrelay update' lets it
    # replace anything: it reads the profile without taking it over and reaches the pinned
    # relay from a throwaway identity. The runtime and its live shell are not disturbed.
    report = json.loads(cli("a", "update-self-check").stdout)
    assert (report["version"], report["endpoint"]) == (version, a), report
    # Only an installed background service is updated. A foreground run is refused before
    # anything is downloaded, and keeps serving.
    foreground = cli("a", "update", check=False)
    assert foreground.returncode != 0, foreground
    assert "installed background service" in foreground.stderr, foreground.stderr
    assert shows_connection("a", "inbound", "bob", "shell")
    before_rename = peers("a")[b]
    cli("a", "rename", b, "bob-local")
    assert peers("a")[b] == [before_rename[0], "bob-local", *before_rename[2:]]
    assert "Name: workstation\n" in status("a")
    assert shows_connection("a", "inbound", "bob-local", "shell")
    assert shell.poll() is None and not process_gone(shell_pid)
    assert "[audit] peer alias renamed" in cli("a", "logs", check=False).stdout
    cli("a", "rename", "bob-local", "bob")
    assert peers("a")[b] == before_rename
    cli("a", "rename", "renamed-workstation")
    assert "Name: renamed-workstation\n" in status("a")
    assert key("a") == a and peers("a")[b] == before_rename
    assert peers("b")[a][0] == "workstation", "existing connection did not publish a new name"
    fresh, fresh_master, _ = open_shell("b", "alice")
    try:
        eventually(
            lambda: peers("b")[a][:2] == ["renamed-workstation", "alice"],
            "running rename reported on a new connection",
        )
    finally:
        os.close(fresh_master)
        stop(fresh)
    terminal("b", "renamed-workstation", True)
    assert shell.poll() is None and not process_gone(shell_pid)
    assert shows_connection("a", "inbound", "bob", "shell")
    os.kill(relay.pid, signal.SIGSTOP)
    try:
        time.sleep(3)  # at least two pass intervals: a membership call is now in flight
        log_path = root / "a.log"
        before_stop = len(log_path.read_text())
        profile_file = root / "a" / "private-experimental-0" / "private-device.json"
        previous_port = json.loads(profile_file.read_text())["udp_port"]
        stopping = time.monotonic()
        run_a.send_signal(signal.SIGINT)
        assert run_a.wait(timeout=60) == 0
        stop_seconds = time.monotonic() - stopping
        shutdown_log = log_path.read_text()[before_stop:].strip()
        assert "stopped without waiting for" not in shutdown_log, shutdown_log
        assert "the profile is released" in shutdown_log, shutdown_log
        assert process_gone(shell_pid), "the runtime stopped and reaped its shell"
        assert "Runtime: not running" in status("a")
        assert "Name: renamed-workstation\n" in status("a")
        assert peers("a")[b] == before_rename, "the peer observation survived shutdown"
        assert f"bob\t{version}\t20" in status("a")
        run_a = run("a")
        assert json.loads(profile_file.read_text())["udp_port"] == previous_port
    finally:
        os.kill(relay.pid, signal.SIGCONT)
    # A relayed session can receive its close only after the relay can forward again.
    try:
        assert shell.wait(timeout=45) != 0, "the client left the closed session"
    finally:
        os.close(master)
    print(f"Stopped with a stalled relay call in {stop_seconds:.1f}s; owner released")
    print(f"  runtime said: {shutdown_log!r}")
    terminal("b", "alice", True)

    # ---------------------------------------------- membership propagation
    invite_c = cli("b", "invite").stdout.strip()
    joined_c = cli("c", "join", invite_c, "--bind", "127.0.0.1:0")
    c = joined_c.stdout.strip()
    run_c = run("c")
    eventually(lambda: members("a") == {b, c}, "a learns c, admitted by b", seconds=60)
    eventually(lambda: members("c") == {a, b}, "c sees a and b", seconds=60)
    cli("a", "approve", c, "--as", "carol")
    cli("c", "approve", a, "--as", "alice")
    cli("c", "approve", b, "--as", "bob")
    terminal("c", "alice", False)
    cli("a", "enable", "shell", "carol")
    cli("c", "rename", "renamed-laptop")
    held, held_master, _ = open_shell("c", "alice")
    try:
        eventually(lambda: peers("a")[c][0] == "renamed-laptop", "duplicate reported name")
        assert peers("a")[b] == before_rename, "a report only changes its sender's entry"
        ambiguous = cli("a", "enable", "shell", "renamed-laptop", check=False)
        assert ambiguous.returncode == 1 and b in ambiguous.stderr and c in ambiguous.stderr
    finally:
        os.close(held_master)
        stop(held)

    # A newly reported name cannot claim another member's old signed name.
    cli("c", "rename", "laptop")
    terminal("c", "alice", True)
    eventually(lambda: peers("a")[c][0] == "laptop", "old name reported by another peer")
    ambiguous = cli("a", "enable", "shell", "laptop", check=False)
    assert ambiguous.returncode == 1 and "names multiple devices" in ambiguous.stderr

    # ---------------------------------------------------------------- cutoff
    session = popen("b", "connect", "alice", tcp_service)
    session.stdin.write(b"live\0\xff")
    assert read_exactly(session.stdout, 6) == b"live\0\xff"
    doomed, master, _ = open_shell("b", "alice")
    try:
        os.write(master, shlex.join(args("a", "revoke", "bob", "--force")).encode() + b"\r")
        session_ends(doomed, master)
    finally:
        stop(doomed)
    eventually(lambda: b not in peers("a"), "a drops the revoked peer")
    assert session.wait(timeout=20) == 1, "the open session ended at the cutoff"
    eventually(lambda: not shows_connection("a", "inbound", "bob", tcp_service), "cut connection gone")
    # A cut-off peer's dial is closed by the destination during the pairing exchange; the
    # dialer reports either the refusal or the lost stream, and never reaches the target.
    reached = echo_target.accepted
    result = forward("b", "alice", tcp_service, b"unsent")
    assert result.returncode == 1 and not result.stdout, result
    message = result.stderr.lower()
    assert b"refused" in message or b"connection lost" in message, result.stderr
    assert echo_target.accepted == reached
    terminal("b", "alice", False)
    eventually(lambda: b not in peers("c"), "c drops b from the peer list", seconds=60)
    eventually(lambda: "this device was removed" in status("b"), "b learns its removal", seconds=60)

    # ------------------------------------------------ sealing and rotating a relay
    # Neither happens without its consent flag; with it, no terminal is needed.
    sealed = root / "sealed-backup"
    final = ("relay-store", "backup", "--final", "--to", str(sealed))
    unconfirmed = cli("other-relay", *final, check=False)
    assert unconfirmed.returncode == 1 and "Nothing was changed" in unconfirmed.stderr
    assert not sealed.exists()
    cli("other-relay", "relay-store", "check")
    cli("other-relay", *final, "--force")
    assert json.loads((sealed / "manifest.json").read_text())["complete"] is True
    before_rotate = cli("other-relay", "relay-info").stdout
    assert cli("other-relay", "relay-store", "rotate", check=False).returncode == 2
    assert cli("other-relay", "relay-info").stdout == before_rotate
    cli("other-relay", "relay-store", "rotate", "--confirm")
    assert cli("other-relay", "relay-info").stdout != before_rotate

    # --------------------------------- halt on a relay serving another incarnation
    # A periodic backup is never complete, so restoring it keeps the relay identity and
    # grants but starts a new incarnation. The pinned relay's authenticated answer halts
    # membership; nothing is repaired or re-seeded.
    stop_relay(relay)
    backup = root / "relay-backup"
    cli("relay", "relay-store", "check")
    cli("relay", "relay-store", "backup", "--to", str(backup))
    relay_id = json.loads((backup / "manifest.json").read_text())["relay"]
    kept = cli(
        "restored", "relay-store", "restore", "--from", str(backup), "--relay",
        relay_id, "--keep-incarnation", check=False,
    )
    assert kept.returncode == 1 and "not complete" in kept.stderr, kept
    cli("restored", "relay-store", "restore", "--from", str(backup), "--relay", relay_id)
    relay = start_relay("restored")
    eventually(lambda: "Membership: halted" in status("a"), "a halts", seconds=60)
    eventually(lambda: "Membership: halted" in status("c"), "c halts", seconds=60)
    # Verified pairs keep working through a halt; membership changes do not.
    terminal("c", "alice", True)
    halted_invite = cli("a", "invite", check=False)
    assert halted_invite.returncode == 1, halted_invite

    for process in [run_a, run_b, run_c]:
        finish(process)
    stop(relay)
    assert "Runtime: not running" in status("a")
    for name in ["a", "b", "c", "relay"]:
        assert not any(line.lstrip().startswith('{"timestamp":')
                       for line in (root / f"{name}.log").read_text().splitlines())
    for log in [root / "a" / "connections.jsonl", root / "laptop-events.jsonl"]:
        records = [json.loads(line) for line in log.read_text().splitlines()]
        connected = {record["session"] for record in records if record["event"] == "connected"}
        ended = {record["session"] for record in records if record["event"] == "disconnected"}
        assert connected & ended, "a logged session reached native service and disconnected"
        assert relay_locator not in log.read_text() and invite not in log.read_text()
        assert "LIVE_SHELL" not in log.read_text() and target not in log.read_text()
        assert "renamed-workstation" not in log.read_text() and "renamed-laptop" not in log.read_text()
    # Each device's diagnostics are in the system log under its own profile. That log is not
    # private to this account, so it names no device, peer, credential, target or payload.
    if Path("/run/systemd/journal/socket").exists() and shutil.which("journalctl"):
        def diagnostics(state, last):
            audit = ("--log-file", str(root / "laptop-events.jsonl")) if state == "b" else ()

            def after_shutdown():
                text = cli(state, "logs", *audit).stdout
                native_lines = [line for line in text.splitlines() if " [audit] " not in line]
                return text if native_lines and native_lines[-1].endswith(last) else None

            return eventually(
                after_shutdown,
                f"{state} diagnostics end with {last!r}",
            )

        logs = {state: diagnostics(state, "the runtime stopped") for state in ["a", "b", "c"]}
        # A started runtime, the second 'run' refused above, and the halt are all on record.
        for recorded in ["the runtime started", "the runtime failed", "membership is halted"]:
            assert recorded in logs["a"], logs["a"]
        removed = "this device was removed from the network"
        assert removed in logs["b"] and removed not in logs["a"] + logs["c"], logs
        assert "[audit] approval granted" in logs["a"], logs["a"]
        assert "[audit] service enabled shell" in logs["a"], logs["a"]
        assert "[audit] connected inbound" in logs["a"], logs["a"]
        assert "[audit] connected outbound" in logs["b"], logs["b"]
        for secret in [a, b, key("c"), relay_locator, invite, target, "LIVE_SHELL",
                       "renamed-workstation", "renamed-laptop"]:
            assert secret not in "".join(logs.values()), secret
        assert all("alice" not in line for text in logs.values() for line in text.splitlines()
                   if " [audit] " not in line), logs

        follower = popen("a", "logs", "--follow")
        try:
            read_line(follower.stdout, "the runtime stopped")
            again = run("a")
            try:
                read_line(follower.stdout, f"massrelay[{again.pid}]: the runtime started")
                assert cli("a", "invite", check=False).returncode == 1
                read_line(follower.stdout, "[audit] local control issue invite")
            finally:
                finish(again)
        finally:
            stop(follower)
    # ------------------------------------------------- retirement for an update
    # 'massrelay update' never stops a service from outside. It asks the runtime, over the
    # authenticated control channel, to close admission if idle, and then, on that same
    # connection, to retire and end itself. This speaks that protocol to a real runtime.
    def control(state):
        path = root / state / "private-experimental-0" / "private-runtime.json"
        eventually(path.exists, f"{state} control marker")
        marker = json.loads(path.read_text())
        host, port = marker["addr"].rsplit(":", 1)
        secret = bytes(marker["key"])
        sock = socket.create_connection((host, int(port)), timeout=30)
        challenge = os.urandom(32)
        sock.sendall(challenge)
        expected = hmac.new(secret, b"massrelay private runtime experimental-1" + challenge, "sha256")
        assert hmac.compare_digest(read_exactly(sock, 32), expected.digest())
        theirs = read_exactly(sock, 32)
        sock.sendall(hmac.new(secret, b"massrelay private client experimental-1" + theirs, "sha256").digest())
        return sock

    def send(sock, value):
        data = json.dumps(value).encode()
        sock.sendall(len(data).to_bytes(4, "big") + data)

    def receive(sock):
        return json.loads(read_exactly(sock, int.from_bytes(read_exactly(sock, 4), "big")))

    retiring = run("a")
    # A hold that is given up ends nothing: the runtime serves on.
    held = control("a")
    send(held, {"Update": "Hold"})
    identity = receive(held)["Update"]["Held"]["identity"]
    assert (identity["pid"], identity["endpoint"]) == (retiring.pid, a), identity
    held.close()
    time.sleep(1)
    assert retiring.poll() is None and "Runtime: running" in status("a")
    # A commit on a standing hold retires exactly that runtime, which then ends itself with
    # the status that makes a service manager start the installed program again.
    held = control("a")
    send(held, {"Update": "Hold"})
    assert receive(held)["Update"]["Held"]["identity"]["pid"] == retiring.pid
    send(held, "Commit")
    assert receive(held) == {"Update": "Retired"}
    assert retiring.wait(timeout=30) == 75, retiring.returncode
    assert "Runtime: not running" in status("a")
    held.close()
    print("Private discovery end to end passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="massrelay-private-test-") as directory:
        root = Path(directory)
        try:
            exercise(str(Path(sys.argv[1]).resolve()), root)
        except Exception:
            for path in sorted(root.glob("*.log")):
                print(f"\n{path.name}\n{path.read_text()}", file=sys.stderr)
            raise
