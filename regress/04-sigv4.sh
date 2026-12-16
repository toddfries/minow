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

# regress/04-sigv4.sh - fake header, signed PUT/GET, mutated header
# ISC License

set -e

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# acl reads its credential from this file, not from code.
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_need curl

PORT=19073
HOST="127.0.0.1:$PORT"
DATA="/tmp/minow-sigv4-$$"
WORK="/tmp/minow-sigv4-work-$$"
LOG="/tmp/minow-sigv4-$$.log"
OBJD_PID=""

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
    rm -rf "$DATA" "$WORK" "$LOG"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

mkdir -p "$WORK" "$DATA"
printf 'hello world' > "$WORK/body"

perl "$ROOT/regress/sigv4-sign.pl" --selftest || fail "signer selftest"

make -C "$ROOT/libstash"
make -C "$ROOT/acl"
make -C "$ROOT/parent"

OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    "$ROOT/parent/obj/objd" >"$LOG" 2>&1 &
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

http() {
    # args: output-file, then curl args. prints the status code.
    _out=$1
    shift
    curl -sS -m 5 --http1.1 -o "$_out" -w "%{http_code}" \
        -H "Expect:" -H "Host: $HOST" "$@" \
        || fail "curl failed"
}

# 1. Old access-key-only header. No signature. Must not touch disk.
code=$(http "$WORK/fake.out" -X PUT \
    -H "Authorization: AWS4-HMAC-SHA256 Credential=minow/20240918/us-east-1/s3/aws4_request" \
    --data-binary @"$WORK/body" \
    "http://$HOST/sigv4/fake.txt")
echo "fake-header $code"
[ "$code" = "403" ] || fail "fake header status $code"
if [ -e "$DATA/buckets/sigv4/fake.txt" ]; then
    fail "fake header wrote an object"
fi

# 2. PUT signed for the bytes "hello world", then GET with an empty body.
eval "$(perl "$ROOT/regress/sigv4-sign.pl" PUT /sigv4/hello.txt "$HOST" "$WORK/body")"
[ "$payloadhash" = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9" ] \
    || fail "signer hashed the wrong bytes: $payloadhash"
code=$(http "$WORK/put.out" -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @"$WORK/body" \
    "http://$HOST/sigv4/hello.txt")
echo "signed-put $code"
[ "$code" = "200" ] || fail "signed PUT status $code"
perl -e 'open my $f,"<:raw",$ARGV[0] or die $!; my $b; read $f,$b,2; my $off=($b eq "M2" || $b eq "M3")?92:0; open my $o,">:raw",$ARGV[1] or die $!; seek $f,$off,0; local $/; print $o scalar <$f>' "$DATA/buckets/sigv4/hello.txt" "$WORK/stored" || fail "read stored object"
cmp "$WORK/body" "$WORK/stored" || fail "stored bytes mismatch"

eval "$(perl "$ROOT/regress/sigv4-sign.pl" GET /sigv4/hello.txt "$HOST")"
[ "$payloadhash" = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ] \
    || fail "GET hash is not SHA256(\"\")"
code=$(http "$WORK/get.out" -X GET \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    "http://$HOST/sigv4/hello.txt")
echo "signed-get $code"
[ "$code" = "200" ] || fail "signed GET status $code"
cmp "$WORK/body" "$WORK/get.out" || fail "GET body mismatch"

# 3. Same signature, mutated x-amz-content-sha256. No new object.
eval "$(perl "$ROOT/regress/sigv4-sign.pl" PUT /sigv4/mut.txt "$HOST" "$WORK/body")"
last=$(printf '%s' "$payloadhash" | tail -c 1)
if [ "$last" = "a" ]; then
    newlast=b
else
    newlast=a
fi
badhash=$(printf '%s' "$payloadhash" | sed "s/.\$/$newlast/")
code=$(http "$WORK/mut.out" -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $badhash" \
    --data-binary @"$WORK/body" \
    "http://$HOST/sigv4/mut.txt")
echo "mutated-header $code"
[ "$code" = "403" ] || fail "mutated header status $code"
if [ -e "$DATA/buckets/sigv4/mut.txt" ]; then
    fail "mutated header wrote an object"
fi
perl -e 'open my $f,"<:raw",$ARGV[0] or die $!; my $b; read $f,$b,2; my $off=($b eq "M2" || $b eq "M3")?92:0; open my $o,">:raw",$ARGV[1] or die $!; seek $f,$off,0; local $/; print $o scalar <$f>' "$DATA/buckets/sigv4/hello.txt" "$WORK/stored" || fail "read stored object"
cmp "$WORK/body" "$WORK/stored" || fail "hello.txt changed"

# Clock skew: a correct signature for 2013 is still 403, and no file.
eval "$(perl "$ROOT/regress/sigv4-sign.pl" PUT /sigv4/old.txt "$HOST" "$WORK/body" 20130524T000000Z)"
code=$(http "$WORK/old.out" -X PUT \
    -H "Authorization: $authorization" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @"$WORK/body" \
    "http://$HOST/sigv4/old.txt")
echo "clock-skew $code"
[ "$code" = "403" ] || fail "clock skew status $code"
if [ -e "$DATA/buckets/sigv4/old.txt" ]; then
    fail "skewed request wrote an object"
fi

# Unknown key, shaped like a real header. No HMAC required to reject.
bad_auth=$(printf '%s' "$authorization" | sed 's/Credential=minow\//Credential=notminow\//')
code=$(http "$WORK/unk.out" -X PUT \
    -H "Authorization: $bad_auth" \
    -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" \
    --data-binary @"$WORK/body" \
    "http://$HOST/sigv4/nope.txt")
echo "unknown-key $code"
[ "$code" = "403" ] || fail "unknown key status $code"
if [ -e "$DATA/buckets/sigv4/nope.txt" ]; then
    fail "unknown key wrote an object"
fi

echo "sigv4 regress passed"
