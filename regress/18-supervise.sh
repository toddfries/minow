#!/bin/sh
# Copyright (c) 2025 Todd T. Fries <todd@fries.net>
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

# regress/18-supervise.sh - supervision, the startup handshake, daemon mode.
#
# Foreground objd: kill -9 each child in turn; it must come back with the
# same title (pgrep -xf "objd: <role>") and requests must work again. acl
# must restart after the credentials file became unreadable (it is handed
# the descriptor opened at startup). Repeated kills of one child back off.
# An acl killed while requests wait for it fails them (403), it does not
# hang them; a net killed with requests waiting for acl does not hand the
# stale answer to its replacement's next request. kill -9 of the parent
# ends the children. SIGHUP keeps the same children.
#
# Daemon mode (no OBJD_FOREGROUND): the backgrounding process exits 0 only
# after every child is ready and leaves them running; a bad OBJD_LISTEN, a
# port already in use, an unusable data directory and an unknown user each
# give a non-zero exit and leave no objd process behind. The daemon uses
# absolute paths (relative OBJD_CONF and OBJD_DATA_DIR keep working after
# chdir "/" and across child restarts), cwd "/", umask 077, stdio on
# /dev/null (Linux: checked through /proc).
#
# Class of bug: a crashed child silently stays dead, a crash loop spins,
# a restarted acl denies everything, an answer lands on the wrong request,
# a failed start still exits 0, the front process's exit kills the children.
#
# Environment overrides:
#   OBJD_USER    service user (default: the invoking user, id -un)
#   MINOW_OBJD   objd command (default parent/obj/objd, else perl parent/objd.pl)
#   MINOW_WRAP   prefix command, e.g. "fakeroot"

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl pgrep curl

PORT=${MINOW_PORT:-19089}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-supervise-XXXXXX)
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
SVC_USER="${OBJD_USER:-$(id -un)}"
OBJD_PID=""
DAEMON_PIDS=""
LISTENER_PID=""

fail() {
    echo "FAIL: $1" >&2
    if [ -f "$LOG" ]; then
        echo "---- objd log ----" >&2
        tail -40 "$LOG" >&2
    fi
    exit 1
}

cleanup() {
    regress_cleanup
    chmod 600 "$WORK/minow.conf" 2>/dev/null || true
    # Each pid and all its descendants (a wrapper may sit above objd).
    tree=""
    for p in $OBJD_PID $DAEMON_PIDS; do
        [ -n "$p" ] || continue
        tree="$tree $(regress_tree "$p" 3 | tr '\n' ' ')"
    done
    [ -n "$tree" ] && kill $tree 2>/dev/null
    [ -n "$LISTENER_PID" ] && kill "$LISTENER_PID" 2>/dev/null || true
    sleep 1
    tree=""
    for p in $OBJD_PID $DAEMON_PIDS; do
        [ -n "$p" ] || continue
        tree="$tree $(regress_tree "$p" 3 | tr '\n' ' ')"
    done
    [ -n "$tree" ] && kill -9 $tree 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
# ge A B: A >= B (numbers, no GNU tools)
ge() { perl -e 'exit($ARGV[0] >= $ARGV[1] ? 0 : 1)' "$1" "$2"; }
sub_() { perl -e 'printf "%.3f\n", $ARGV[0] - $ARGV[1]' "$1" "$2"; }

# child_of PARENT ROLE: pid of PARENT's child titled "objd: ROLE".
# Uses pgrep -xf, not ps -o args= (padded on OpenBSD; see common.sh).
child_of() {
    regress_child_of "$1" "$2"
}

# wait_new_child PARENT ROLE OLDPID SECONDS: print the replacement's pid
wait_new_child() {
    _i=0
    _max=$(($4 * 10))
    while [ "$_i" -lt "$_max" ]; do
        _n=$(child_of "$1" "$2")
        if [ -n "$_n" ] && [ "$_n" != "$3" ]; then
            echo "$_n"
            return 0
        fi
        sleep 0.1
        _i=$((_i + 1))
    done
    return 1
}

# title_count PARENT ROLE: processes titled "objd: ROLE" that belong to PARENT
title_count() {
    regress_count_lines_of "$(regress_child_of "$1" "$2")"
}

gone() {
    # gone PID SECONDS: wait for a pid to disappear
    _i=0
    _max=$(($2 * 10))
    while [ "$_i" -lt "$_max" ]; do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.1
        _i=$((_i + 1))
    done
    return 1
}

unsigned_code() {
    curl -sS -m 10 --http1.1 -o /dev/null -w "%{http_code}" "http://$HOST/" 2>/dev/null || echo 000
}

signed_code() {
    eval "$(perl "$SIGN" GET / "$HOST")"
    curl -sS -m 10 --http1.1 -o /dev/null -w "%{http_code}" \
        -H "Authorization: $authorization" -H "x-amz-date: $amzdate" \
        -H "x-amz-content-sha256: $payloadhash" "http://$HOST/" 2>/dev/null || echo 000
}

# serving: wait until a signed ListBuckets returns 200
wait_serving() {
    _i=0
    while [ "$_i" -lt 100 ]; do
        [ "$(signed_code)" = "200" ] && return 0
        sleep 0.1
        _i=$((_i + 1))
    done
    return 1
}

# ================= part 1: foreground, supervision =================
cp "$ROOT/regress/minow.conf" "$WORK/minow.conf"
chmod 600 "$WORK/minow.conf"
mkdir -p "$WORK/data"

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_STORAGE_WORKERS=1 OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" OBJD_USER="$SVC_USER" \
    OBJD_DATA_DIR="$WORK/data" OBJD_CONF="$WORK/minow.conf" \
    OBJD_RESTART_BASE=0.5 OBJD_RESTART_STABLE=6 \
    $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

i=0
while [ "$i" -lt 100 ]; do
    grep -q "objd running" "$LOG" 2>/dev/null && break
    kill -0 "$OBJD_PID" 2>/dev/null || fail "objd died during startup"
    i=$((i + 1))
    sleep 0.1
done
grep -q "objd running" "$LOG" || fail "objd did not report running"
wait_serving || fail "objd does not serve"
[ "$(unsigned_code)" = "403" ] || fail "unsigned GET / is not 403"
echo "ok: started; signed 200, unsigned 403"

# The pid the shell gave us ($!) must be the process titled
# "objd: parent". If something sits in between (a wrapper), use the real
# parent for the child lookups, and say so.
PARENT=$(regress_parent_of "$OBJD_PID")
[ -n "$PARENT" ] || fail "no process titled \"objd: parent\" under pid $OBJD_PID"
logpid=$(sed -n 's/^objd running (pid \([0-9][0-9]*\)).*$/\1/p' "$LOG" | tail -1)
[ "$logpid" = "$PARENT" ] \
    || fail "log says objd running (pid $logpid), but the parent titled \"objd: parent\" is $PARENT"
if [ "$PARENT" = "$OBJD_PID" ]; then
    echo "ok: \$! ($OBJD_PID) is the process titled \"objd: parent\""
else
    echo "note: \$! is $OBJD_PID, the process titled \"objd: parent\" is $PARENT (using it)"
fi

# The credentials file is now unreadable to this user. A restarted acl
# must still have the credentials (the parent opened it at startup).
# (As root the file stays readable; the check then proves less.)
chmod 000 "$WORK/minow.conf"

for role in net acl storage log; do
    old=$(child_of "$PARENT" "$role")
    [ -n "$old" ] || fail "no child titled \"objd: $role\""
    kill -9 "$old"
    new=$(wait_new_child "$PARENT" "$role" "$old" 10) \
        || fail "$role (pid $old) did not come back"
    [ "$(title_count "$PARENT" "$role")" -eq 1 ] \
        || fail "pgrep -xf \"objd: $role\": not exactly one of ours after restart"
    wait_serving || fail "requests fail after $role restarted"
    [ "$(unsigned_code)" = "403" ] || fail "unsigned not 403 after $role restarted"
    echo "ok: kill -9 $role: pid $old -> $new, same title, requests work"
    sleep 1.2
done
kill -0 "$PARENT" 2>/dev/null || fail "parent died"

# Crash loop: three kills in a row, each right after the child returned.
# delays are 0.5, 1, 2 seconds; the third restart must wait for the 2.
# STABLE is 6s. A new net is often older than 1s before its title is
# visible (perl and libstash), so 1s reset the counter on the first
# replacement. The net killed here has been up through the other
# restarts, which is longer than 6s, so this loop starts at failure 1.
prev=$(child_of "$PARENT" net)
t3=""
for n in 1 2 3; do
    t0=$(now)
    kill -9 "$prev"
    prev=$(wait_new_child "$PARENT" net "$prev" 15) \
        || fail "net did not come back in crash loop round $n"
    t1=$(now)
    d=$(sub_ "$t1" "$t0")
    echo "  crash loop round $n: restarted after ${d}s"
    t3=$d
done
ge "$t3" 1.5 || fail "third restart came after ${t3}s: no backoff"
grep -q "restarting net in 2s (failure 3)" "$LOG" \
    || fail "log has no 'restarting net in 2s (failure 3)'"
echo "ok: crash loop backs off (third restart after ${t3}s)"
sleep 1.5
wait_serving || fail "requests fail after the crash loop"

# acl killed with a request waiting on it: the request is refused, not hung.
acl=$(child_of "$PARENT" acl)
kill -STOP "$acl"
(unsigned_code > "$WORK/code.a") &
APID=$!
sleep 1
kill -9 "$acl"
wait $APID
[ "$(cat "$WORK/code.a")" = "403" ] \
    || fail "request waiting on a killed acl got $(cat "$WORK/code.a"), want 403"
new=$(wait_new_child "$PARENT" acl "$acl" 10) || fail "acl did not come back"
wait_serving || fail "requests fail after acl replaced"
echo "ok: acl killed with a request waiting: 403, not a hang"

# net killed while acl still owes it an answer: that answer must not be
# applied to the next request of the replacement net.
acl=$(child_of "$PARENT" acl)
net=$(child_of "$PARENT" net)
kill -STOP "$acl"
(unsigned_code > "$WORK/code.x") &      # A: unsigned, acl would deny it
XPID=$!
sleep 1
kill -9 "$net"
newnet=$(wait_new_child "$PARENT" net "$net" 10) || fail "net did not come back"
sleep 1.5
(signed_code > "$WORK/code.b") &        # B: signed, acl would allow it
BPID=$!
sleep 1
kill -CONT "$acl"
wait $XPID 2>/dev/null || true
wait $BPID 2>/dev/null || true
[ "$(cat "$WORK/code.b")" = "200" ] \
    || fail "request after a net restart got $(cat "$WORK/code.b"), want 200 (stale acl answer applied?)"
echo "ok: stale acl answer after a net restart is dropped (B got 200)"
wait_serving || fail "requests fail after the stale-answer test"

# SIGHUP: same children, still serving.
before="$(regress_kids "$PARENT" | sort | tr '\n' ' ')"
kill -HUP "$PARENT"
sleep 1
after="$(regress_kids "$PARENT" | sort | tr '\n' ' ')"
[ "$before" = "$after" ] || fail "SIGHUP changed the children: $before -> $after"
wait_serving || fail "requests fail after SIGHUP"
echo "ok: SIGHUP keeps the same children"

# The parent is the hub: kill -9 it and every child must follow (EOF).
kids=$(regress_kids "$PARENT" | tr '\n' ' ')
kill -9 "$PARENT"
wait "$OBJD_PID" 2>/dev/null || true
OBJD_PID=""
for k in $kids; do
    gone "$k" 10 || fail "child $k outlived a kill -9 of the parent"
done
echo "ok: parent (hub) kill -9: all children exit"

# ================= part 2: daemon mode =================
parents() { pgrep -xf "objd: parent" 2>/dev/null | sort || true; }
workers() { pgrep -xf "objd: (net|acl|storage|shuttle|log)" 2>/dev/null | wc -l | tr -d ' '; }

# fails_to_start LABEL VAR=VALUE...: run the daemon with a broken setup
fails_to_start() {
    _label=$1
    shift
    _bp=$(parents)
    _bw=$(workers)
    _rc=0
    # shellcheck disable=SC2086
    ${MINOW_WRAP:-} env OBJD_STORAGE_WORKERS=1 OBJD_LISTEN="127.0.0.1:19092" OBJD_USER="$SVC_USER" \
        OBJD_DATA_DIR="$WORK/dd" OBJD_CONF="$WORK/minow.conf.d" \
        OBJD_STARTUP_TIMEOUT=10 "$@" \
        $OBJD >"$WORK/fail.out" 2>"$WORK/fail.err" || _rc=$?
    [ "$_rc" -ne 0 ] || fail "$_label: objd exited 0 although startup failed"
    sleep 1
    [ "$(parents)" = "$_bp" ] || fail "$_label: an objd parent is left running"
    [ "$(workers)" = "$_bw" ] || fail "$_label: objd children are left running"
    echo "ok: $_label: exit $_rc, nothing left running"
    echo "    stderr: $(tail -1 "$WORK/fail.err")"
}
cp "$ROOT/regress/minow.conf" "$WORK/minow.conf.d"
chmod 600 "$WORK/minow.conf.d"
mkdir -p "$WORK/dd"

fails_to_start "bad OBJD_LISTEN" OBJD_LISTEN=not-an-address
grep -q "startup failed" "$WORK/fail.err" || fail "no 'startup failed' message on stderr"
fails_to_start "unusable data directory" OBJD_DATA_DIR=/proc/objd-no-such/dir
fails_to_start "unknown user" OBJD_USER=objd_no_such_user_x

# Port already in use.
perl -MIO::Socket::INET -e '
    my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => 19093,
        Listen => 5, ReuseAddr => 1) or die "listener: $!";
    sleep 60;' &
LISTENER_PID=$!
sleep 1
fails_to_start "port already in use" OBJD_LISTEN=127.0.0.1:19093
kill "$LISTENER_PID" 2>/dev/null || true
LISTENER_PID=""

# Good start, relative paths, from another directory.
bp=$(parents)
mkdir -p "$WORK/cwd"
cp "$ROOT/regress/minow.conf" "$WORK/cwd/rel.conf"
chmod 600 "$WORK/cwd/rel.conf"
rc=0
(cd "$WORK/cwd" && \
    ${MINOW_WRAP:-} env OBJD_STORAGE_WORKERS=1 OBJD_LISTEN="$HOST" OBJD_USER="$SVC_USER" \
    OBJD_DATA_DIR=reldata OBJD_CONF=rel.conf \
    OBJD_RESTART_BASE=0.5 OBJD_RESTART_STABLE=1 \
    $OBJD >"$WORK/d.out" 2>"$WORK/d.err") || rc=$?
[ "$rc" -eq 0 ] || fail "daemon start exited $rc: $(cat "$WORK/d.err")"
DPID=""
for p in $(parents); do
    case " $bp " in *" $p "*) ;; *) DPID=$p ;; esac
done
[ -n "$DPID" ] || fail "no new \"objd: parent\" after the front process exited 0"
echo "ok: daemon parent is pid $DPID, titled \"objd: parent\""
DAEMON_PIDS="$DPID"
for role in net acl storage log; do
    [ -n "$(child_of "$DPID" "$role")" ] \
        || fail "child \"objd: $role\" not running after the front process exited"
done
echo "ok: daemon start exit 0; parent $DPID and its four children survive the front process"
wait_serving || fail "daemon does not serve"
[ "$(unsigned_code)" = "403" ] || fail "daemon: unsigned not 403"

if [ -r "/proc/$DPID/status" ]; then
    # stdin /dev/null; stdout and stderr are the capture pipe that the
    # parent forwards to the log child for syslog (daemon mode).
    t=$(readlink "/proc/$DPID/fd/0" 2>/dev/null || true)
    [ "$t" = "/dev/null" ] || fail "daemon fd 0 is '$t', want /dev/null"
    for fd in 1 2; do
        t=$(readlink "/proc/$DPID/fd/$fd" 2>/dev/null || true)
        case "$t" in
        pipe:*) ;;
        *) fail "daemon fd $fd is '$t', want the syslog capture pipe" ;;
        esac
    done
    c=$(readlink "/proc/$DPID/cwd" 2>/dev/null || true)
    [ "$c" = "/" ] || fail "daemon cwd is '$c', want /"
    u=$(sed -n 's/^Umask:[[:space:]]*0*//p' "/proc/$DPID/status")
    [ "$u" = "77" ] || fail "daemon umask is '$u', want 077"
    echo "ok: daemon: stdin /dev/null, stdout/stderr capture pipe, cwd /, umask 077"
else
    echo "skip: /proc not available; stdio/cwd/umask not checked"
fi

# Restarted children of the daemon (cwd is /, paths were relative): storage
# must find its data directory, acl its credentials (the file is unreadable).
chmod 000 "$WORK/cwd/rel.conf"
for role in storage acl net log; do
    old=$(child_of "$DPID" "$role")
    kill -9 "$old"
    new=$(wait_new_child "$DPID" "$role" "$old" 10) \
        || fail "daemon: $role did not come back"
    wait_serving || fail "daemon: requests fail after $role restarted"
    echo "ok: daemon: kill -9 $role: pid $old -> $new, requests work"
    sleep 1.2
done
[ -d "$WORK/cwd/reldata" ] || fail "relative data dir was not created under the start directory"

# SIGTERM: parent and children go, exit is clean.
kids=$(regress_kids "$DPID" | tr '\n' ' ')
kill "$DPID"
gone "$DPID" 10 || fail "daemon ignored SIGTERM"
for k in $kids; do
    gone "$k" 10 || fail "child $k outlived the daemon's SIGTERM"
done
DAEMON_PIDS=""
echo "ok: daemon: SIGTERM stops parent and children"

echo "PASS: 18-supervise"
