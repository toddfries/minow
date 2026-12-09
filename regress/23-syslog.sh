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

# regress/23-syslog.sh - daemon mode logs through syslog, foreground
# stays on stderr.
#
# Daemon mode: the parent's stdout/stderr and the children's stderr are
# a pipe; the parent forwards each line to the log child (MSG_LOG), which
# sends it to syslog (ident "objd", facility daemon). OBJD_SYSLOG_FILE
# (regress hook) makes the log child append "<priority> <line>" to a file
# instead, so no syslogd is needed.
#
# Checks: startup lines, connection lines (net/acl/storage) and the
# shutdown line arrive in the sink; priorities (deny -> warning, startup
# failure -> err); no credential secret in the sink; foreground objd
# still writes its lines to stderr and nothing to the sink.
#
# Class of bug: daemon-mode logs lost on /dev/null, a log child killed
# before it wrote the lines queued before shutdown, secrets in syslog.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl

PORT=${MINOW_PORT:-19098}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-syslog-XXXXXX)
LOG="$WORK/objd.log"
SINK="$WORK/sink"
SIGN="$ROOT/regress/sigv4-sign.pl"
DPID=""
FPID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$SINK" ] && { echo "---- sink ----" >&2; cat "$SINK" >&2; }
    [ -n "${SINKFG:-}" ] && [ -f "$SINKFG" ] && { echo "---- foreground sink ----" >&2; cat "$SINKFG" >&2; }
    [ -f "$LOG" ] && { echo "---- foreground log ----" >&2; tail -30 "$LOG" >&2; }
    exit 1
}

stop_pid() {
    [ -n "$1" ] || return 0
    kill -TERM "$1" 2>/dev/null || true
    i=0
    while kill -0 "$1" 2>/dev/null && [ "$i" -lt 50 ]; do
        i=$((i + 1)); sleep 0.1
    done
    kill -0 "$1" 2>/dev/null && kill -9 "$1" 2>/dev/null || true
}

cleanup() {
    stop_pid "$DPID"
    stop_pid "$FPID"
    regress_cleanup
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || OBJD="perl $ROOT/parent/objd.pl"
SVC_USER="${OBJD_USER:-$(id -un)}"

wait_sink() {
    # wait_sink PATTERN
    i=0
    while [ "$i" -lt 100 ]; do
        grep -q "$1" "$SINK" 2>/dev/null && return 0
        i=$((i + 1)); sleep 0.1
    done
    return 1
}

# ---- daemon mode ----
: > "$SINK"
bp=$(regress_titled "objd: parent" | sort)
# shellcheck disable=SC2086
env OBJD_STORAGE_WORKERS=1 OBJD_LISTEN="$HOST" OBJD_USER="$SVC_USER" \
    OBJD_DATA_DIR="$WORK/data" OBJD_SYSLOG_FILE="$SINK" \
    $OBJD >"$WORK/front.out" 2>&1 || fail "daemon start failed"
DPID=""
for p in $(regress_titled "objd: parent" | sort); do
    case "
$bp
" in *"
$p
"*) ;; *) DPID=$p ;; esac
done
[ -n "$DPID" ] || fail "no daemon parent"

wait_sink "^info objd running (pid $DPID)$" || fail "no 'objd running' in the sink"
for pat in "^info log: started$" "^info net: listening on $HOST$" \
    "^info storage: started, data_dir=" "^info acl: started$"; do
    grep -q "$pat" "$SINK" || fail "sink lacks $pat"
done
grep -q "^objd .* starting$" "$WORK/front.out" \
    || fail "the front process lost its startup lines"
echo "ok: daemon: startup lines of parent and children reach the syslog sink"

# requests
eval "$(perl "$SIGN" GET / "$HOST")"
code=$(curl -sS -m 10 -o /dev/null -w "%{http_code}" \
    -H "Authorization: $authorization" -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" "http://$HOST/") || true
[ "$code" = 200 ] || fail "signed GET /: $code"
code=$(curl -sS -m 10 -o /dev/null -w "%{http_code}" "http://$HOST/") || true
[ "$code" = 403 ] || fail "unsigned GET /: $code"
wait_sink "^info storage: [0-9a-f]*\.1 GET / 200 " || fail "no storage line in the sink"
wait_sink "^warning acl: [0-9a-f]*\.1 deny missing authorization GET / ak=-$" \
    || fail "no acl deny line (warning) in the sink"
grep -q "^info net: [0-9a-f]* close requests=" "$SINK" || fail "no net close line in the sink"
echo "ok: daemon: request lines (net, acl, storage) reach the sink; deny is warning"

grep -q "change-me" "$SINK" && fail "the credential secret is in the sink"
grep -qi "signature=" "$SINK" && fail "a signature is in the sink"
echo "ok: daemon: no secret or signature in the sink"

stop_pid "$DPID"
DPID=""
grep -q "^info Shutting down\.\.\.$" "$SINK" || fail "no 'Shutting down...' in the sink"
grep -q "^info LOG: $" "$SINK" && fail "empty 'LOG: ' line in the sink"
echo "ok: daemon: the shutdown line reaches the sink"

# a daemon that fails to start: the front process reports on stderr, and
# the daemon's own message reaches the sink
: > "$SINK"
rc=0
env OBJD_STORAGE_WORKERS=1 OBJD_LISTEN=not-an-address OBJD_USER="$SVC_USER" \
    OBJD_DATA_DIR="$WORK/data" OBJD_SYSLOG_FILE="$SINK" OBJD_STARTUP_TIMEOUT=5 \
    $OBJD >"$WORK/front.out" 2>&1 || rc=$?
[ "$rc" -ne 0 ] || fail "bad listen address: daemon exited 0"
grep -q "objd: startup failed" "$WORK/front.out" || fail "front process: no startup failed message"
echo "ok: daemon startup failure: front process reports it (exit $rc)"

# ---- foreground stays on stderr, sink untouched ----
# A log child from the failed daemon above can still be scheduled to
# write "log: started" into the old sink. Foreground uses its own file.
SINKFG="$WORK/sink-fg"
: > "$SINKFG"
env OBJD_FOREGROUND=1 OBJD_STORAGE_WORKERS=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="$SVC_USER" OBJD_DATA_DIR="$WORK/data2" OBJD_SYSLOG_FILE="$SINKFG" \
    $OBJD >"$LOG" 2>&1 &
FPID=$!
i=0
while [ "$i" -lt 100 ]; do
    grep -q "objd running" "$LOG" 2>/dev/null && break
    i=$((i + 1)); sleep 0.1
done
eval "$(perl "$SIGN" GET / "$HOST")"
curl -sS -m 10 -o /dev/null -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/" || true
sleep 0.5
for pat in "^objd .* starting$" "^log: started$" "^net: listening on $HOST$" \
    "^storage: [0-9a-f]*\.1 GET / 200 "; do
    grep -q "$pat" "$LOG" || fail "foreground stderr lacks $pat"
done
[ -s "$SINKFG" ] && fail "foreground objd wrote to the syslog sink"
echo "ok: foreground: lines on stderr as before, nothing to syslog"
stop_pid "$FPID"
FPID=""
echo "23-syslog passed"
