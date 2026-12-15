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

# Two disks: /usr/obj and the /home filesystem. /home itself is not
# writable by this user, so the directory on that filesystem is
# /home/todd/minow. A mirror of each object is the first erasure step:
# delete the primary copy and GET still returns the bytes.
set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# acl reads its credential from this file, not from code.
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_need curl
# The two data directories are deleted before and after the run. Override
# them (and the service user) from the environment; defaults are the
# original paths.
D0=${MINOW_D0:-/usr/obj/minow}
D1=${MINOW_D1:-/home/todd/minow}
for d in "$D0" "$D1"; do
    case "$d" in
    ""|/|"$HOME")
        echo "09-twodisk: refusing '$d' as a scratch directory" >&2
        exit 1 ;;
    esac
done
rm -rf "$D0" "$D1"
mkdir -p "$D0" "$D1"
HOST=127.0.0.1:19077
OBJD_FOREGROUND=1 OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
    OBJD_LISTEN=$HOST perl parent/objd.pl >/tmp/minow_two.log 2>&1 &
PID=$!
regress_track_pid $PID
i=0
while [ "$i" -lt 50 ]; do
    grep -q "net: listening" /tmp/minow_two.log 2>/dev/null && break
    kill -0 "$PID" 2>/dev/null || {
        echo "FAIL: objd exited" >&2
        tail -30 /tmp/minow_two.log >&2
        exit 1
    }
    i=$((i + 1)); sleep 0.1
done
grep -q "net: listening" /tmp/minow_two.log || {
    echo "FAIL: objd did not listen" >&2
    tail -30 /tmp/minow_two.log >&2
    exit 1
}
cleanup() {
    regress_cleanup
    kill $PID 2>/dev/null || true
    wait $PID 2>/dev/null || true
    sleep 0.3
    rm -rf "$D0" "$D1"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

printf 'mirror-me' > /tmp/minow_mirror
eval "$(perl regress/sigv4-sign.pl PUT /pair/obj.txt "$HOST" /tmp/minow_mirror)"
curl -sf -o /dev/null --max-time 10 -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @/tmp/minow_mirror "http://$HOST/pair/obj.txt"
test -f "$D0/buckets/pair/obj.txt" -o -f "$D1/buckets/pair/obj.txt"
n=0
test -f "$D0/buckets/pair/obj.txt" && n=$((n + 1))
test -f "$D1/buckets/pair/obj.txt" && n=$((n + 1))
test "$n" -eq 2
rm -f "$D0/buckets/pair/obj.txt" "$D0/buckets/pair/obj.txt.meta"
eval "$(perl regress/sigv4-sign.pl GET /pair/obj.txt "$HOST")"
got=$(curl -sf --max-time 10 \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/pair/obj.txt")
test "$got" = "mirror-me"
kill $PID
wait $PID 2>/dev/null || true
sleep 0.3
OBJD_FOREGROUND=1 OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
    OBJD_LISTEN=$HOST perl parent/objd.pl >/tmp/minow_two.log 2>&1 &
PID=$!
regress_track_pid $PID
i=0
while [ "$i" -lt 50 ]; do
    grep -q "net: listening" /tmp/minow_two.log 2>/dev/null && break
    kill -0 "$PID" 2>/dev/null || {
        echo "FAIL: objd exited on restart" >&2
        tail -30 /tmp/minow_two.log >&2
        exit 1
    }
    i=$((i + 1)); sleep 0.1
done
grep -q "net: listening" /tmp/minow_two.log || {
    echo "FAIL: objd did not listen on restart" >&2
    tail -30 /tmp/minow_two.log >&2
    exit 1
}
eval "$(perl regress/sigv4-sign.pl GET /pair/obj.txt "$HOST")"
got=$(curl -sf --max-time 10 \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/pair/obj.txt")
test "$got" = "mirror-me"
echo "two disks passed"
