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

# regress/10-listbuckets-deletebucket.sh - GET / (ListBuckets) and
# DELETE /bucket (DeleteBucket) over HTTP, two disks.
#
# Class of bug: GET / answers 501 (rclone lsd fails), the bucket list is
# not valid ListAllMyBucketsResult XML, unauthenticated callers can list
# or delete buckets, or DeleteBucket removes a bucket that still holds
# objects or in-progress multipart uploads.
#
# Environment overrides:
#   OBJD_USER    service user (default: the invoking user, id -un)
#   MINOW_OBJD   objd command (default parent/obj/objd, else perl parent/objd.pl)
#   MINOW_WRAP   prefix command, e.g. "fakeroot" when not root and setgroups
#                is not permitted (Linux without privileges)

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_need curl

PORT=${MINOW_PORT:-19080}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-buckets-XXXXXX)
D0="$WORK/d0"
D1="$WORK/d1"
LOG="$WORK/objd.log"
OBJD_PID=""
SIGN="$ROOT/regress/sigv4-sign.pl"

fail() {
    echo "FAIL: $1" >&2
    if [ -f "$LOG" ]; then
        echo "---- objd log ----" >&2
        cat "$LOG" >&2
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

mkdir -p "$D0" "$D1"
: > "$WORK/empty"
printf 'hello' > "$WORK/body"

if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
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

# req METHOD PATH [QUERY [BODYFILE]] -> sets $code, body in $WORK/out
req() {
    _m=$1
    _p=$2
    _q=${3:-}
    _b=${4:-}
    if [ -n "$_b" ]; then
        eval "$(SIGN_QUERY="$_q" perl "$SIGN" "$_m" "$_p" "$HOST" "$_b")"
        code=$(curl -sS -m 5 --http1.1 -o "$WORK/out" -w "%{http_code}" \
            -X "$_m" -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            --data-binary @"$_b" "http://$HOST$_p${_q:+?$_q}") \
            || fail "curl $_m $_p failed"
    else
        eval "$(SIGN_QUERY="$_q" perl "$SIGN" "$_m" "$_p" "$HOST")"
        code=$(curl -sS -m 5 --http1.1 -o "$WORK/out" -w "%{http_code}" \
            -X "$_m" -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            "http://$HOST$_p${_q:+?$_q}") \
            || fail "curl $_m $_p failed"
    fi
}

expect() {
    [ "$code" = "$1" ] || fail "$2: status $code, want $1"
}

names() {
    # bucket names in a ListAllMyBucketsResult, one per line
    sed -n 's/.*<Name>\(.*\)<\/Name>.*/\1/p' "$WORK/out" | grep -v '^minow$' || true
}

# 1. Unauthenticated GET / and DELETE /bucket are refused.
code=$(curl -sS -m 5 -o "$WORK/out" -w "%{http_code}" "http://$HOST/") \
    || fail "curl failed"
expect 403 "unsigned GET /"
req PUT /keep "" "$WORK/empty"
expect 200 "PUT /keep"
code=$(curl -sS -m 5 -o "$WORK/out" -w "%{http_code}" -X DELETE \
    "http://$HOST/keep") || fail "curl failed"
expect 403 "unsigned DELETE /keep"
[ -d "$D0/buckets/keep" ] || fail "unsigned DELETE removed the bucket"

# 2. Other methods on the service root stay 501.
for m in PUT POST DELETE; do
    req $m /
    expect 501 "$m /"
done

# 3. ListBuckets: valid XML, sorted, dot entries, files and symlinks skipped.
req PUT /alpha "" "$WORK/empty"
expect 200 "PUT /alpha"
req PUT "/a%26b" "" "$WORK/empty"
expect 200 "PUT /a&b"
mkdir -p "$D0/.hidden"
: > "$D0/topfile"
ln -s "$D0" "$D0/linkdir"
req GET /
expect 200 "GET /"
grep -q '<ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">' "$WORK/out" \
    || fail "GET / is not ListAllMyBucketsResult"
if command -v xmllint >/dev/null 2>&1; then
    xmllint --noout "$WORK/out" || fail "GET / XML does not parse"
fi
got=$(names | tr '\n' ' ')
[ "$got" = "a&amp;b alpha keep " ] || fail "GET / names: '$got'"
grep -q '<CreationDate>[0-9]\{4\}-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]\.000Z</CreationDate>' "$WORK/out" \
    || fail "CreationDate format"

# 4. DeleteBucket on an empty bucket: 204, gone from both disks.
[ -d "$D1/buckets/alpha" ] || fail "PUT /alpha did not create the mirror copy"
req DELETE /alpha
expect 204 "DELETE /alpha"
[ ! -e "$D0/buckets/alpha" ] && [ ! -e "$D1/buckets/alpha" ] || fail "alpha left on a disk"
req DELETE /alpha
expect 404 "DELETE /alpha again"
grep -q '<Code>NoSuchBucket</Code>' "$WORK/out" || fail "404 without NoSuchBucket"

# 5. Bucket holding an object: 409 BucketNotEmpty, nothing removed.
req PUT /keep/obj.txt "" "$WORK/body"
expect 200 "PUT /keep/obj.txt"
req DELETE /keep
expect 409 "DELETE /keep with object"
grep -q '<Code>BucketNotEmpty</Code>' "$WORK/out" || fail "409 without BucketNotEmpty"
[ -f "$D0/buckets/keep/obj.txt" ] || fail "409 removed the object"

# 6. Object only on the mirror still counts.
rm -f "$D0/buckets/keep/obj.txt" "$D0/buckets/keep/obj.txt.meta"
[ -f "$D1/buckets/keep/obj.txt" ] || fail "mirror object missing"
req DELETE /keep
expect 409 "DELETE /keep with mirror-only object"
req DELETE /keep/obj.txt
expect 204 "DELETE /keep/obj.txt"
req DELETE /keep
expect 204 "DELETE /keep after object deleted"

# 7. Nested key leaves empty directories; bucket is still empty.
req PUT /nested/a/b/c.txt "" "$WORK/body"
expect 200 "PUT nested"
req DELETE /nested/a/b/c.txt
expect 204 "DELETE nested object"
req DELETE /nested
expect 204 "DELETE /nested with empty subdirs"

# 8. In-progress multipart upload (no parts) blocks DeleteBucket.
req PUT /mpu "" "$WORK/empty"
expect 200 "PUT /mpu"
req POST /mpu/big "uploads="
expect 200 "initiate multipart"
uid=$(sed -n 's/.*<UploadId>\(.*\)<\/UploadId>.*/\1/p' "$WORK/out")
[ -n "$uid" ] || fail "no UploadId"
req DELETE /mpu
expect 409 "DELETE /mpu with upload in progress"
req DELETE /mpu/big "uploadId=$uid"
expect 204 "abort multipart"
req DELETE /mpu
expect 204 "DELETE /mpu after abort"

req GET /
got=$(names | tr '\n' ' ')
[ "$got" = "a&amp;b " ] || fail "final GET / names: '$got'"

echo "10-listbuckets-deletebucket: passed"
