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

# Awkward keys, list paging, and a two-part multipart upload.
set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# acl reads its credential from this file, not from code.
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_need curl rclone
HOST=127.0.0.1:19076
rm -rf /tmp/minow_edges
mkdir -p /tmp/minow_edges
OBJD_FOREGROUND=1 OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR=/tmp/minow_edges \
    OBJD_LISTEN=$HOST perl parent/objd.pl >/tmp/minow_edges.log 2>&1 &
PID=$!
regress_track_pid $PID
i=0
while [ "$i" -lt 50 ]; do
    grep -q "net: listening" /tmp/minow_edges.log 2>/dev/null && break
    kill -0 "$PID" 2>/dev/null || {
        echo "FAIL: objd exited" >&2
        tail -30 /tmp/minow_edges.log >&2
        exit 1
    }
    i=$((i + 1)); sleep 0.1
done
grep -q "net: listening" /tmp/minow_edges.log || {
    echo "FAIL: objd did not listen" >&2
    tail -30 /tmp/minow_edges.log >&2
    exit 1
}
cleanup() { regress_cleanup; kill $PID 2>/dev/null || true; wait $PID 2>/dev/null || true; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

sign() {
    # shellcheck disable=SC2046
    eval "$(perl regress/sigv4-sign.pl "$@")"
}
put() {
    sign PUT "$1" "$HOST" "$2"
    curl -sf -D /tmp/minow_edges.hdr -o /dev/null --max-time 10 -X PUT \
        -H "Authorization: $authorization" \
        -H "x-amz-date: $amzdate" \
        -H "x-amz-content-sha256: $payloadhash" \
        --data-binary @"$2" "http://$HOST$1"
}
get() {
    sign GET "$1" "$HOST"
    curl -sf --max-time 10 \
        -H "Authorization: $authorization" \
        -H "x-amz-date: $amzdate" \
        -H "x-amz-content-sha256: $payloadhash" \
        "http://$HOST$1"
}

: > /tmp/minow_empty
printf 'hello world' > /tmp/minow_hw
printf 'second' > /tmp/minow_second
put /edge/empty /tmp/minow_empty
test "$(get /edge/empty | wc -c)" -eq 0
put /edge/hello.txt /tmp/minow_hw
put /edge/hello.txt /tmp/minow_second
test "$(get /edge/hello.txt)" = "second"
put /edge/a%20b /tmp/minow_hw
test "$(get /edge/a%20b)" = "hello world"
put /edge/dir/nested.txt /tmp/minow_hw

sign PUT /edge/nope/../x "$HOST" /tmp/minow_hw
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @/tmp/minow_hw "http://$HOST/edge/nope/../x" || true)
test "$code" = "400" -o "$code" = "403" -o "$code" = "404"

sign HEAD /edge/hello.txt "$HOST"
curl -s -D /tmp/minow_edges.hdr -o /dev/null --max-time 5 -I \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/edge/hello.txt"
grep -i '^content-length: 6' /tmp/minow_edges.hdr

SIGN_QUERY='delimiter=%2F&prefix=' sign GET /edge/ "$HOST"
list=$(curl -sf --max-time 5 \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/edge/?delimiter=%2F&prefix=")
echo "$list" | grep -q 'dir/'
echo "$list" | grep -q hello.txt

SIGN_QUERY="list-type=2&max-keys=1" sign GET /edge/ "$HOST"
page=$(curl -sf --max-time 5 \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/edge/?list-type=2&max-keys=1")
echo "$page" | grep -q '<IsTruncated>true</IsTruncated>'
echo "$page" | grep -q NextContinuationToken

# Two-part multipart through rclone, small chunks.
mkdir -p /tmp/minow_mp
dd if=/dev/zero of=/tmp/minow_mp/two.bin bs=1048576 count=10 2>/dev/null
cat > /tmp/rclone-edges.conf << EOF
[minow]
type = s3
provider = Minio
env_auth = false
access_key_id = minow
secret_access_key = change-me
endpoint = http://$HOST
force_path_style = true
acl = private
EOF
rclone --config /tmp/rclone-edges.conf --s3-upload-cutoff 5M --s3-chunk-size 5M \
    copy /tmp/minow_mp/two.bin minow:edge/mp/
rclone --config /tmp/rclone-edges.conf copyto minow:edge/mp/two.bin /tmp/minow_mp/out.bin
cmp /tmp/minow_mp/two.bin /tmp/minow_mp/out.bin

echo "edges passed"
