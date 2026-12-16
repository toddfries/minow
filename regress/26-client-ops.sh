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

# regress/26-client-ops.sh - HeadBucket, GetBucketLocation, DeleteObjects,
# CopyObject. Two disks, so a copy has to land on both.
#
# Class of bug: HEAD /bucket is a list or a 404 for a bucket that exists,
# GET ?location is a bucket listing, DeleteObjects removes nothing or
# ignores Content-MD5, CopyObject rides the shuttle as an empty PUT or
# skips the mirror.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl

PORT=${MINOW_PORT:-19140}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-client-XXXXXX)
D0="$WORK/d0"
D1="$WORK/d1"
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
OBJD_PID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$LOG" ] && { echo "---- objd log ----" >&2; tail -40 "$LOG" >&2; }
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

mkdir -p "$D0" "$D1"
make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || fail "no parent/obj/objd"

: > "$LOG"
env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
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

# code METHOD PATH [BODYFILE] [extra curl args...]
# SIGN_QUERY and SIGN_HEADERS are passed through.
code() {
    _m=$1; _p=$2; _b=${3:-}
    if [ $# -ge 3 ]; then
        shift 3
    else
        shift $#
    fi
    eval "$(SIGN_QUERY="${SIGN_QUERY:-}" SIGN_HEADERS="${SIGN_HEADERS:-}" \
        perl "$SIGN" "$_m" "$_p" "$HOST" "$_b")"
    _out="$WORK/body.out"
    _hdr="$WORK/hdr.out"
    _url="http://$HOST$_p"
    [ -n "${SIGN_QUERY:-}" ] && _url="$_url?$SIGN_QUERY"
    : > "$_out"
    # --head does not read a body. -X HEAD still waits for Content-Length
    # bytes, and a HEAD response names the object size without sending it.
    if [ "$_m" = "HEAD" ]; then
        curl -sS --http1.1 --head -D "$_hdr" -o "$_out" -m 20 \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            "$@" \
            "$_url" >/dev/null || fail "curl $_m $_p"
    elif [ -n "$_b" ]; then
        curl -sS --http1.1 -D "$_hdr" -o "$_out" -m 20 -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            -H "Expect:" \
            "$@" \
            --data-binary "@$_b" "$_url" >/dev/null || fail "curl $_m $_p"
    else
        curl -sS --http1.1 -D "$_hdr" -o "$_out" -m 20 -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            -H "Expect:" \
            "$@" \
            "$_url" >/dev/null || fail "curl $_m $_p"
    fi
    awk 'BEGIN{c=""} /^HTTP/{c=$2} END{print c}' "$_hdr"
}

printf 'hello copy' > "$WORK/hello.bin"
: > "$WORK/empty"
SIGN_QUERY="" SIGN_HEADERS=""
c=$(code PUT /ops "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket ops: $c"
c=$(code PUT /other "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket other: $c"

# HeadBucket
c=$(curl -sS -o /dev/null -w "%{http_code}" -m 10 -X HEAD "http://$HOST/ops") \
    || fail "unsigned head curl"
[ "$c" = "403" ] || fail "unsigned HeadBucket: $c"
SIGN_QUERY="" SIGN_HEADERS=""
c=$(code HEAD /missing)
[ "$c" = "404" ] || fail "HeadBucket missing: $c"
c=$(code HEAD /ops)
[ "$c" = "200" ] || fail "HeadBucket exists: $c"
grep -qi '^x-amz-bucket-region: us-east-1' "$WORK/hdr.out" \
    || fail "HeadBucket missing region header"

# GetBucketLocation is the empty constraint, not a listing.
SIGN_QUERY='location='
c=$(code GET /missing)
[ "$c" = "404" ] || fail "location missing: $c"
grep -q NoSuchBucket "$WORK/body.out" || fail "location missing is not NoSuchBucket"
SIGN_QUERY='location='
c=$(code GET /ops)
[ "$c" = "200" ] || fail "location exists: $c"
grep -q LocationConstraint "$WORK/body.out" || fail "no LocationConstraint"
grep -q ListBucket "$WORK/body.out" && fail "location returned a listing"
# Empty element: no region name inside it.
grep -q '<LocationConstraint[^>]*>us-' "$WORK/body.out" \
    && fail "location constraint is not empty"
SIGN_QUERY=""

# A real object, then copy it.
c=$(code PUT /ops/hello "$WORK/hello.bin")
[ "$c" = "200" ] || fail "put hello: $c"
etag=$(tr -d '\r"' < "$WORK/hdr.out" | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p')
[ -n "$etag" ] || fail "put hello has no etag"

SIGN_HEADERS="x-amz-copy-source:/ops/hello"
c=$(code PUT /ops/hello2 "" -H "x-amz-copy-source: /ops/hello")
[ "$c" = "200" ] || fail "copy hello2: $c"
grep -q CopyObjectResult "$WORK/body.out" || fail "copy body is not CopyObjectResult"
grep -q "$etag" "$WORK/body.out" || fail "copy etag $etag not in $(cat "$WORK/body.out")"
SIGN_HEADERS=""
c=$(code GET /ops/hello2)
[ "$c" = "200" ] || fail "get hello2: $c"
cmp "$WORK/hello.bin" "$WORK/body.out" || fail "copied bytes differ"
# Both disks. The hash picks one as primary; mirror writes the other.
[ -f "$D0/buckets/ops/hello2" ] || fail "copy missing on disk 0"
[ -f "$D1/buckets/ops/hello2" ] || fail "copy missing on disk 1"
perl -e 'sub pay { open my $f,"<:raw",$_[0] or die $!; my $b; read $f,$b,2; seek $f,($b eq "M2" || $b eq "M3")?92:0,0; local $/; print scalar <$f> } my $a=pay($ARGV[0]); my $b=pay($ARGV[1]); exit($a eq $b?0:1)' "$D0/buckets/ops/hello2" "$D1/buckets/ops/hello2" || fail "mirror bytes differ"

SIGN_HEADERS="x-amz-copy-source:/ops/missing"
c=$(code PUT /ops/gone "" -H "x-amz-copy-source: /ops/missing")
[ "$c" = "404" ] || fail "copy missing source: $c"
grep -q NoSuchKey "$WORK/body.out" || fail "copy missing source is not NoSuchKey"

SIGN_HEADERS="x-amz-copy-source:/ops/hello"
c=$(code PUT /ops/hello "" -H "x-amz-copy-source: /ops/hello")
[ "$c" = "400" ] || fail "copy onto self: $c"
grep -q InvalidRequest "$WORK/body.out" || fail "self copy is not InvalidRequest"

SIGN_HEADERS="$(printf '%s\n%s' \
    'x-amz-copy-source:/ops/hello' \
    'x-amz-metadata-directive:REPLACE')"
c=$(code PUT /ops/hello "" -H "x-amz-metadata-directive: REPLACE" \
    -H "x-amz-copy-source: /ops/hello")
[ "$c" = "200" ] || fail "replace-metadata self copy: $c"
grep -q CopyObjectResult "$WORK/body.out" || fail "replace self did not copy"
SIGN_HEADERS=""
c=$(code GET /ops/hello)
[ "$c" = "200" ] || fail "get after replace self: $c"
cmp "$WORK/body.out" "$WORK/hello.bin" || fail "replace self changed the bytes"

# Unsigned copy-source on a signed empty PUT must not copy.
SIGN_HEADERS=""
c=$(code PUT /ops/sneak "" -H "x-amz-copy-source: /ops/hello")
[ "$c" = "403" ] || fail "unsigned copy-source: $c"
SIGN_HEADERS=""
c=$(code HEAD /ops/sneak)
[ "$c" = "404" ] || fail "unsigned copy-source created sneak: $c"

SIGN_HEADERS="x-amz-copy-source:/ops/hello"
c=$(code PUT /nosuch/hello2 "" -H "x-amz-copy-source: /ops/hello")
[ "$c" = "404" ] || fail "copy to missing bucket: $c"
grep -q NoSuchBucket "$WORK/body.out" || fail "copy dest bucket is not NoSuchBucket"
SIGN_HEADERS=""

# DeleteObjects
md5b64() {
    perl -MMIME::Base64 -MDigest::MD5 -e 'open my $f,"<:raw",$ARGV[0] or die $!;
        my $d = Digest::MD5->new; $d->addfile($f);
        print encode_base64($d->digest, "")' "$1"
}

printf '%s\n' '<Delete><Object><Key>hello</Key></Object></Delete>' > "$WORK/del.xml"
SIGN_QUERY='delete='
c=$(code POST /ops "$WORK/del.xml")
[ "$c" = "400" ] || fail "delete without Content-MD5: $c"
grep -q Content-MD5 "$WORK/body.out" || fail "missing Content-MD5 not named"

c=$(code POST /ops "$WORK/del.xml" -H "Content-MD5: AAAAAAAAAAAAAAAAAAAAAA==")
[ "$c" = "400" ] || fail "bad Content-MD5 status: $c"
grep -q BadDigest "$WORK/body.out" || fail "bad Content-MD5 is not BadDigest"
SIGN_QUERY=""
c=$(code HEAD /ops/hello)
[ "$c" = "200" ] || fail "bad md5 deleted hello"

good=$(md5b64 "$WORK/del.xml")
SIGN_QUERY='delete='
c=$(code POST /ops "$WORK/del.xml" -H "Content-MD5: $good")
[ "$c" = "200" ] || fail "delete hello: $c"
grep -q '<Deleted>' "$WORK/body.out" || fail "verbose delete has no Deleted"
grep -q '>hello<' "$WORK/body.out" || fail "verbose delete omitted hello"
SIGN_QUERY=""
c=$(code HEAD /ops/hello)
[ "$c" = "404" ] || fail "hello still exists after DeleteObjects"

# Quiet, a missing key, an illegal key, and one real key.
printf 'keep' > "$WORK/keep.bin"
c=$(code PUT /ops/keep "$WORK/keep.bin")
[ "$c" = "200" ] || fail "put keep: $c"
printf '%s\n' '<Delete><Quiet>true</Quiet><Object><Key>keep</Key></Object><Object><Key>nope</Key></Object><Object><Key>../x</Key></Object></Delete>' > "$WORK/quiet.xml"
good=$(md5b64 "$WORK/quiet.xml")
SIGN_QUERY='delete='
c=$(code POST /ops "$WORK/quiet.xml" -H "Content-MD5: $good")
[ "$c" = "200" ] || fail "quiet delete: $c"
grep -q '<Deleted>' "$WORK/body.out" && fail "quiet delete listed Deleted"
grep -q InvalidArgument "$WORK/body.out" || fail "quiet delete ate the bad key"
SIGN_QUERY=""
c=$(code HEAD /ops/keep)
[ "$c" = "404" ] || fail "keep survived quiet delete"
c=$(code HEAD /ops/hello2)
[ "$c" = "200" ] || fail "quiet delete removed hello2"

# Over the 1000 key cap: nothing is deleted.
perl -e 'print "<Delete>"; for (1..1001) { print "<Object><Key>keep</Key></Object>" }; print "</Delete>"' > "$WORK/big.xml"
good=$(md5b64 "$WORK/big.xml")
# hello2 is the survivor we check. Put a fresh key first.
printf 'z' > "$WORK/z.bin"
c=$(code PUT /ops/z "$WORK/z.bin")
[ "$c" = "200" ] || fail "put z: $c"
SIGN_QUERY='delete='
c=$(code POST /ops "$WORK/big.xml" -H "Content-MD5: $good")
[ "$c" = "400" ] || fail "1001 keys: $c"
grep -q 1000 "$WORK/body.out" || fail "1001 keys did not say 1000"
SIGN_QUERY=""
c=$(code HEAD /ops/z)
[ "$c" = "200" ] || fail "over-cap delete removed z"

SIGN_QUERY='delete='
c=$(code POST /missing "$WORK/del.xml" -H "Content-MD5: $(md5b64 "$WORK/del.xml")")
[ "$c" = "404" ] || fail "delete on missing bucket: $c"

# Listing still works; location did not swallow it.
SIGN_QUERY="list-type=2"
c=$(code GET /ops)
[ "$c" = "200" ] || fail "list after location routing: $c"
grep -q ListBucket "$WORK/body.out" || fail "list is not ListBucket"
grep -q hello2 "$WORK/body.out" || fail "list missed hello2"
SIGN_QUERY=""

echo "ok: HeadBucket, GetBucketLocation, DeleteObjects, CopyObject"
echo "26-client-ops passed"
