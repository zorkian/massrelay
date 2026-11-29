#!/bin/sh
# Native acceptance for 'massrelay update' against the systemd user manager.
#
#     cargo build
#     MASSRELAY_DISPOSABLE_SSH_HOME=1 tests/update-systemd.sh target/debug/massrelay
#
# Run under a disposable OS account, since install writes to its OpenSSH configuration.
# The fixture removes its state, executable, and systemd unit on exit. It exercises the
# exchange, the manager's restart policy and rollback with a real runtime and manager, then an
# install from a shell of the service, which a detached unit has to finish.
set -eu

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

[ "${MASSRELAY_DISPOSABLE_SSH_HOME:-}" = 1 ] ||
    fail 'Run with a disposable OS account and set MASSRELAY_DISPOSABLE_SSH_HOME=1; install modifies its SSH config.'

binary=${1:-target/debug/massrelay}
[ -x "$binary" ] || fail "Build massrelay first: $binary is not an executable."
if ! systemctl --user show-environment >/dev/null 2>&1; then
    printf '%s\n' 'No systemd user manager is reachable here; nothing was run.' >&2
    exit 77
fi
unset MASSRELAY_STATE_DIR MASSRELAY_RELAY

root=$(mktemp -d "${TMPDIR:-/tmp}/massrelay-update-acceptance.XXXXXX")
root=$(cd "$root" && pwd -P)
state="$root/state"
bin="$root/bin"
units="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
profile_id=$(printf '%s' "$state" | sha256sum | cut -d ' ' -f 1)
unit="massrelay-client-$profile_id.service"
recovery="massrelay-recover-$profile_id.service"

cleanup() {
    systemctl --user disable --now "$recovery" "$unit" >/dev/null 2>&1 || true
    rm -f "$units/$unit" "$units/$recovery"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user reset-failed "$unit" >/dev/null 2>&1 || true
    rm -rf "$root"
}
[ ! -e "$units/$unit" ] && [ ! -L "$units/$unit" ] || fail "A unit named $unit already exists."

trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 700 "$state"
mkdir -m 755 "$bin"
install -m 755 "$binary" "$bin/massrelay"

# An enrolled profile whose relay is an unused loopback port: its runtime serves offline.
MASSRELAY_FIXTURE_STATE_DIR="$state" \
    cargo test --locked --offline write_an_offline_fixture_profile -- --ignored >/dev/null

"$bin/massrelay" --state-dir "$state" install --yes
[ -f "$units/$unit" ] || fail "The disposable service was not installed as $unit."

MASSRELAY_ACCEPTANCE_STATE_DIR="$state" MASSRELAY_ACCEPTANCE_PROGRAM="$bin/massrelay" \
    cargo test --locked --offline a_disposable_systemd_service_is_updated_and_reverted \
    -- --ignored --nocapture --test-threads=1
printf '%s\n' 'Updater acceptance against systemd passed.'

# Install from a shell of the running service, as a peer's builtin shell is: a copy of the
# program elsewhere needs the service restarted onto it, which ends that shell. The install
# hands the restart to a detached unit once --force authorizes the disconnection. The
# worker verifies the restarted service and can put the previous one back.
before=$(systemctl --user show --property=MainPID --value "$unit")
[ "${before:-0}" -gt 0 ] || fail "The service is not running before the carried install."
next="$root/next"
mkdir -m 755 "$next"
install -m 755 "$binary" "$next/massrelay"
finisher=$(printf '%s' "$unit" | sed 's/^massrelay-client/massrelay-install/')
said=$(MASSRELAY_SHELL_HOST=$before "$next/massrelay" --state-dir "$state" install --yes --force 2>&1) ||
    fail "The carried install was refused: $said"
case $said in
*Queued.*) ;;
*) fail "The carried install was not handed over: $said" ;;
esac
deadline=$(($(date +%s) + 180))
until journalctl --user -u "$finisher" --no-pager 2>/dev/null |
    grep -q 'MassRelay installation finished\.'; do
    [ "$(date +%s)" -lt "$deadline" ] ||
        fail "The detached install did not finish: $(journalctl --user -u "$finisher" --no-pager 2>&1 | tail -n 40)"
    sleep 1
done
after=$(systemctl --user show --property=MainPID --value "$unit")
[ "${after:-0}" -gt 0 ] && [ "$after" != "$before" ] ||
    fail "The detached install did not restart the service ($before, then $after)."
systemctl --user show --property=ExecStart --value "$unit" | grep -qF "$next/massrelay" ||
    fail "The restarted service does not run $next/massrelay."
grep -qF "$next/massrelay" "$units/$unit" || fail "The unit does not name $next/massrelay."
"$next/massrelay" --state-dir "$state" status >/dev/null ||
    fail "The restarted runtime does not answer."

# A command that sets the finishing process's variable itself is not that process: only the
# unit the install started may act on an approval, so this changes nothing.
if MASSRELAY_QUEUED_INSTALL=forged "$bin/massrelay" --state-dir "$state" install --yes >/dev/null 2>&1; then
    fail "An install acted on an approval it was not handed."
fi
[ "$(systemctl --user show --property=MainPID --value "$unit")" = "$after" ] ||
    fail "A forged approval restarted the service."
grep -qF "$next/massrelay" "$units/$unit" || fail "A forged approval rewrote the unit."
printf '%s\n' 'Carried install against systemd passed.'
