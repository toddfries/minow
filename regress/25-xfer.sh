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

# regress/25-xfer.sh - 8 MiB PUT/GET still correct with the 256 KiB copy
# buffer and 2 MiB socket buffers. Local loopback must not be in the
# 280 KB/s class: the GET has to finish in under 5 seconds.
set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl

PORT=${MINOW_PORT:-19097}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-xfer-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
OBJD_PID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$LOG" ] && { echo "---- objd log ----" >&2; tail -30 "$LOG" >&2; }
    exit 1
}

cleanup() {
    if [ -n "$OBJD_PID" ]; then
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill $OBJD_PID $kids 2>/dev/null || true
        sleep 1
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill -9 $OBJD_PID $kids 2>/dev/null || true
        wait "$OBJD_PID" 2>/dev/null || true
    fi
    regress_cleanup
    rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$DATA"
make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/acl" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || OBJD="perl $ROOT/parent/objd.pl"

dd if=/dev/urandom of="$WORK/in.bin" bs=1048576 count=8 2>/dev/null

: > "$LOG"
env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID
i=0
while [ "$i" -lt 50 ]; do
    grep -q "net: listening" "$LOG" 2>/dev/null && break
    kill -0 "$OBJD_PID" 2>/dev/null || fail "objd exited"
    i=$((i + 1)); sleep 0.1
done
grep -q "net: listening" "$LOG" || fail "objd did not listen"

eval "$(perl "$SIGN" PUT /xfer/blob "$HOST" "$WORK/in.bin")"
curl -sf --max-time 30 -o /dev/null -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @"$WORK/in.bin" "http://$HOST/xfer/blob" \
    || fail "PUT"

eval "$(perl "$SIGN" GET /xfer/blob "$HOST")"
t0=$(date +%s)
curl -sf --max-time 5 -o "$WORK/out.bin" \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/xfer/blob" || fail "GET slower than 5s or failed"
t1=$(date +%s)
cmp "$WORK/in.bin" "$WORK/out.bin" || fail "GET bytes differ"
# date +%s is whole seconds; under the 5s curl cap is the real bound.
echo "ok: 8 MiB GET in about $((t1 - t0))s with 256 KiB buffers and 2 MiB sockets"
