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

# regress/14-list-v1-v2.sh - ListObjects V1 (no list-type) and
# ListObjectsV2 (list-type=2) over one bucket with more than 1000 keys.
# regress/16-proctitle.sh - process titles "objd: parent", "objd: net",
# "objd: acl", "objd: storage", "objd: log".
#
# Class of bug: ps / pgrep -xf show "perl parent/objd.pl" or
# "/usr/bin/perl net/net.pl" instead of "objd: <role>", so an rc script's
# pgrep -xf "objd: parent" misses the daemon, or a child keeps the
# parent's title.
#
# OpenBSD: Stash::set_title calls setprogname + setproctitle; every title
# must match exactly once with pgrep -xf.
# Linux: the fallback sets Perl's $0, which Linux ps and pgrep -f read
# from argv, so the same exact checks run here.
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
regress_need perl pgrep

PORT=${MINOW_PORT:-19087}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-proctitle-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
OBJD_PID=""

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
    if [ -n "$OBJD_PID" ]; then
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill $OBJD_PID $kids 2>/dev/null || true
        sleep 1
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill -9 $OBJD_PID $kids 2>/dev/null || true
        wait "$OBJD_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

mkdir -p "$DATA"
if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

OS=$(uname -s)
echo "OS: $OS"

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_FOREGROUND=1 OBJD_STORAGE_WORKERS=2 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

ready=0
i=0
while [ "$i" -lt 10 ]; do
    if grep -q "net: listening" "$LOG" 2>/dev/null; then
        ready=1
        break
    fi
    kill -0 "$OBJD_PID" 2>/dev/null || break
    i=$((i + 1))
    sleep 1
done
[ "$ready" -eq 1 ] || fail "objd did not listen"
sleep 1

# Titles of this objd's processes only: the parent we started and its
# children. Other objd instances on the host are ignored.
mine="$OBJD_PID $(pgrep -P "$OBJD_PID" 2>/dev/null || true)"

for role in parent net acl storage log; do
    want="objd: $role"
    # OBJD_STORAGE_WORKERS=2: two storage workers, one of each other role
    expect=1
    [ "$role" = storage ] && expect=2
    n=0
    for p in $(pgrep -xf "$want" 2>/dev/null || true); do
        for m in $mine; do
            [ "$p" = "$m" ] && n=$((n + 1))
        done
    done
    if [ "$n" -eq "$expect" ]; then
        echo "ok: pgrep -xf \"$want\" matches $expect of our processes"
    else
        echo "our processes:" >&2
        for m in $mine; do
            ps -o pid=,args= -p "$m" >&2 || true
        done
        fail "pgrep -xf \"$want\": $n matches among our processes, want $expect"
    fi
done

# No child of ours still shows as perl running a script.
for m in $mine; do
    a=$(ps -o args= -p "$m" 2>/dev/null || true)
    case "$a" in
    *perl*.pl*) fail "pid $m still shows '$a'" ;;
    esac
done

echo "PASS: 16-proctitle"
