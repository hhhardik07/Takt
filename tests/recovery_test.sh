#!/usr/bin/env bash
# Recovery test: verifies docs/recovery.md against UHID virtual devices.
# Needs root and a built ./takt and ./uhid_poc. Uses a scratch socket and
# never touches real hardware.
set -u

cd "$(dirname "$0")/.." || exit 2
SOCK="${TMPDIR:-/tmp}/takt_recovery.$$.sock"
DAEMON_LOG="${TMPDIR:-/tmp}/takt_recovery.$$.log"
HOLD_OUT="${TMPDIR:-/tmp}/takt_recovery.$$.hold"
FAILS=0
DAEMON_PID=""
HOLD_PID=""

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAILS=$((FAILS + 1)); }

cleanup() {
	[ -n "$HOLD_PID" ] && kill -KILL "$HOLD_PID" 2>/dev/null
	[ -n "$DAEMON_PID" ] && kill -KILL "$DAEMON_PID" 2>/dev/null
	rm -f "$SOCK" "$DAEMON_LOG" "$HOLD_OUT"
}
trap cleanup EXIT

if [ "$(id -u)" -ne 0 ]; then
	echo "must run as root" >&2
	exit 2
fi
if pgrep -x uhid_poc >/dev/null; then
	echo "a uhid_poc process is already running; stop it first" >&2
	exit 2
fi
# hid_ops_count reads the global kernel view, so another daemon would skew it.
if pgrep -x takt >/dev/null; then
	echo "a takt daemon is already running; stop it first" >&2
	exit 2
fi

start_daemon() {
	./takt daemon --socket "$SOCK" >>"$DAEMON_LOG" 2>&1 &
	DAEMON_PID=$!
	for _ in $(seq 50); do
		[ -S "$SOCK" ] && return 0
		sleep 0.1
	done
	return 1
}

start_hold() {
	./uhid_poc hold >"$HOLD_OUT" 2>&1 &
	HOLD_PID=$!
	for _ in $(seq 50); do
		[ -s "$HOLD_OUT" ] && { HID=$(cat "$HOLD_OUT"); return 0; }
		sleep 0.1
	done
	return 1
}

# Counts hid_ops struct_ops entries the kernel currently holds.
hid_ops_count() {
	bpftool struct_ops show 2>/dev/null | grep -c hid_ops
}

# 1. Daemon attaches a UHID mouse and the kernel holds the link.
start_daemon && pass "daemon started" || { fail "daemon did not start"; exit 1; }
start_hold && pass "virtual mouse created (hid_id $HID)" || { fail "uhid device did not start"; exit 1; }
./takt attach "$HID" --socket "$SOCK" >/dev/null && pass "attach accepted" || fail "attach rejected"
[ "$(hid_ops_count)" -ge 1 ] && pass "kernel holds the transform link" || fail "no link after attach"

# 2. SIGKILL the daemon: the kernel must release the link without help.
kill -KILL "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=""
[ "$(hid_ops_count)" -eq 0 ] && pass "link released after daemon SIGKILL" || fail "link survived daemon SIGKILL"
[ -S "$SOCK" ] && pass "stale socket left behind (expected)" || fail "no stale socket to test restart with"

# 3. A new daemon replaces the stale socket and can still operate.
start_daemon && pass "new daemon started over stale socket" || fail "new daemon failed to start"
./takt links --socket "$SOCK" | grep -q '^OK$' && pass "new daemon reports no links" || fail "new daemon shows stale links"

# 4. Clean stop removes the socket and every link.
./takt attach "$HID" --socket "$SOCK" >/dev/null && pass "reattach accepted" || fail "reattach rejected"
kill -TERM "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=""
[ ! -e "$SOCK" ] && pass "clean stop removed socket" || fail "socket left after clean stop"
[ "$(hid_ops_count)" -eq 0 ] && pass "clean stop released links" || fail "links survived clean stop"

# 5. Device removal releases its link on the next request.
start_daemon && ./takt attach "$HID" --socket "$SOCK" >/dev/null || fail "attach before removal failed"
kill -TERM "$HOLD_PID"; wait "$HOLD_PID" 2>/dev/null; HOLD_PID=""
sleep 1
./takt links --socket "$SOCK" | grep -q '^OK$' && pass "removed device no longer listed" || fail "removed device still listed"
[ "$(hid_ops_count)" -eq 0 ] && pass "removal released the link" || fail "link outlived the removed device"

kill -TERM "$DAEMON_PID" 2>/dev/null; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=""

if [ "$FAILS" -ne 0 ]; then
	echo "$FAILS check(s) failed"
	exit 1
fi
echo "all recovery checks passed"
