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

# regress/30-objctl.sh - live keys, grants, sysctl.
# Does not use the _stash user, port 9000, or /var/minow.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need curl perl

CTL="$ROOT/objctl-dir/objctl.pl"
PORT=19130
HOST="127.0.0.1:$PORT"
DATA="/tmp/minow-objctl-$$"
WORK="/tmp/minow-objctl-work-$$"
LOG="/tmp/minow-objctl-$$.log"
SOCK="$DATA/_objd/ctl.sock"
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
printf 'hello objctl' > "$WORK/body"

http() {
    _out=$1
    shift
    curl -sS -m 10 --http1.1 -o "$_out" -w "%{http_code}" \
        -H "Expect:" -H "Host: $HOST" "$@" \
        || fail "curl failed"
}

signed() {
    # signed METHOD PATH ACCESS SECRET BODYFILE OUTFILE
    _m=$1
    _p=$2
    _ak=$3
    _sk=$4
    _body=$5
    _out=$6
    if [ -n "$_body" ]; then
        eval "$(SIGN_ACCESS="$_ak" SIGN_SECRET="$_sk" \
            perl "$ROOT/regress/sigv4-sign.pl" "$_m" "$_p" "$HOST" "$_body")"
        http "$_out" -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            --data-binary @"$_body" \
            "http://$HOST$_p"
    else
        eval "$(SIGN_ACCESS="$_ak" SIGN_SECRET="$_sk" \
            perl "$ROOT/regress/sigv4-sign.pl" "$_m" "$_p" "$HOST")"
        http "$_out" -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            "http://$HOST$_p"
    fi
}

oc() {
    OBJD_CTL_SOCK="$SOCK" perl "$CTL" "$@"
}

make -C "$ROOT/libstash"
make -C "$ROOT/acl"
make -C "$ROOT/parent"
make -C "$ROOT/net"
make -C "$ROOT/storage"

OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" OBJD_USER="$(id -un)" \
    OBJD_DATA_DIR="$DATA" OBJD_CTL_SOCK="$SOCK" \
    "$ROOT/parent/obj/objd" >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

ready=0
i=0
while [ "$i" -lt 20 ]; do
    if [ -S "$SOCK" ] && grep -q "net: listening" "$LOG" 2>/dev/null; then
        ready=1
        break
    fi
    kill -0 "$OBJD_PID" 2>/dev/null || break
    i=$((i + 1))
    sleep 1
done
[ "$ready" -eq 1 ] || fail "objd did not listen"

# Imported conf key can still write and read.
code=$(signed PUT /imp/a.txt minow change-me "$WORK/body" "$WORK/put.out")
echo "import-put $code"
[ "$code" = "200" ] || fail "imported key PUT $code"
[ -f "$DATA/buckets/imp/a.txt" ] || fail "default store object is not under buckets/"
code=$(signed GET /imp/a.txt minow change-me "" "$WORK/get.out")
echo "import-get $code"
[ "$code" = "200" ] || fail "imported key GET $code"
cmp "$WORK/body" "$WORK/get.out" || fail "imported GET body"

# A new key works without a restart. The secret is not listed or logged.
oc key add >"$WORK/add.out" 2>"$WORK/add.err" || fail "key add"
grep -q '^credential=[A-Z0-9]\{20\}:[A-Za-z0-9/+]\{40\}$' "$WORK/add.out" \
    || fail "key add format"
AK=$(sed -n 's/^credential=\([^:]*\):.*/\1/p' "$WORK/add.out")
SK=$(sed -n 's/^credential=[^:]*://p' "$WORK/add.out")
[ -n "$AK" ] && [ -n "$SK" ] || fail "key add parse"
oc key list >"$WORK/list.out" 2>"$WORK/list.err" || fail "key list"
grep -q "^$AK\$" "$WORK/list.out" || fail "list missed the new key"
grep -q '^minow$' "$WORK/list.out" || fail "list missed the conf key"
if grep -qF "$SK" "$WORK/list.out" "$WORK/list.err" "$LOG"; then
    fail "secret leaked"
fi

code=$(signed PUT /rw/o.txt "$AK" "$SK" "$WORK/body" "$WORK/rwput.out")
echo "new-put $code"
[ "$code" = "200" ] || fail "new key PUT $code"
code=$(signed GET /rw/o.txt "$AK" "$SK" "" "$WORK/rwget.out")
echo "new-get $code"
[ "$code" = "200" ] || fail "new key GET $code"
cmp "$WORK/body" "$WORK/rwget.out" || fail "new key GET body"

# read allows GET and refuses PUT.
oc grant add "$AK" default read || fail "grant read"
code=$(signed GET /rw/o.txt "$AK" "$SK" "" "$WORK/rdget.out")
echo "read-get $code"
[ "$code" = "200" ] || fail "read key GET $code"
code=$(signed PUT /rw/p.txt "$AK" "$SK" "$WORK/body" "$WORK/rdput.out")
echo "read-put $code"
[ "$code" = "403" ] || fail "read key PUT $code"

# none on one bucket overrides store-wide readwrite.
oc grant add "$AK" default readwrite || fail "grant readwrite"
oc bucket add default bnone || fail "bucket add bnone"
oc grant add "$AK" default bnone none || fail "grant none"
code=$(signed PUT /bnone/o.txt "$AK" "$SK" "$WORK/body" "$WORK/none.out")
echo "none-put $code"
[ "$code" = "403" ] || fail "none bucket PUT $code"
oc bucket add default bother || fail "bucket add bother"
code=$(signed PUT /bother/o.txt "$AK" "$SK" "$WORK/body" "$WORK/other.out")
echo "other-put $code"
[ "$code" = "200" ] || fail "other bucket PUT $code"

# A bucket with an object is not destroyed.
oc bucket add default bfull || fail "bucket add bfull"
code=$(signed PUT /bfull/o.txt "$AK" "$SK" "$WORK/body" "$WORK/full.out")
echo "full-put $code"
[ "$code" = "200" ] || fail "full PUT $code"
if oc bucket rm default bfull >"$WORK/rmb.out" 2>"$WORK/rmb.err"; then
    fail "bucket rm of a nonempty bucket succeeded"
fi
grep -q 'not empty' "$WORK/rmb.err" || fail "bucket rm error was not 'not empty'"
code=$(signed GET /bfull/o.txt "$AK" "$SK" "" "$WORK/fullget.out")
echo "full-get $code"
[ "$code" = "200" ] || fail "object gone after refused bucket rm"
cmp "$WORK/body" "$WORK/fullget.out" || fail "object bytes changed"

# Hierarchy: default rows stay, empty children can be removed.
oc tenant add t1 || fail "tenant add"
if oc tenant rm default >"$WORK/td.out" 2>"$WORK/td.err"; then
    fail "removed the default tenant"
fi
oc tenant rm t1 || fail "tenant rm"
oc subscription add default extra || fail "subscription add"
oc store add extra st1 || fail "store add"
oc store rm extra st1 || fail "store rm"
oc subscription rm default extra || fail "subscription rm"

# A store other than default gets its own directories. The ids are the
# integer keys. The default tree is untouched.
oc tenant add acme || fail "tenant acme"
oc subscription add acme prod || fail "sub prod"
oc store add prod east || fail "store east"
oc bucket add east placed || fail "bucket placed"
oc grant add "$AK" east readwrite || fail "grant east"
code=$(signed PUT /placed/cat.jpg "$AK" "$SK" "$WORK/body" "$WORK/pl.out")
echo "placed-put $code"
[ "$code" = "200" ] || fail "placed PUT $code"
found=$(find "$DATA" -type f -path '*/placed/cat.jpg')
echo "placed path $found"
echo "$found" | grep -q -E '/[0-9]+/[0-9]+/[0-9]+/placed/cat.jpg$' \
    || fail "placed object is not under tid/sub/store"
echo "$found" | grep -q '/buckets/' && fail "placed object landed in buckets/"
catdb=$(find "$DATA" -type f -path '*-dbs/placed.db' | head -1)
[ -n "$catdb" ] || fail "placed catalog is not in a store-dbs directory"
[ ! -e "$DATA/buckets/placed" ] || fail "placed bucket dir was also created in buckets/"

# Removing the new key denies it. The conf key still works.
oc key rm "$AK" || fail "key rm"
code=$(signed GET /rw/o.txt "$AK" "$SK" "" "$WORK/gone.out")
echo "removed-get $code"
[ "$code" = "403" ] || fail "removed key GET $code"
code=$(signed PUT /imp/b.txt minow change-me "$WORK/body" "$WORK/still.out")
echo "conf-still $code"
[ "$code" = "200" ] || fail "conf key PUT after rm $code"

pid=$(oc sysctl objd.proc.parent.pid)
echo "sysctl $pid"
case "$pid" in
objd.proc.parent.pid="$OBJD_PID") ;;
*) fail "parent pid sysctl '$pid'" ;;
esac
acc=$(oc sysctl objd.net.accepts)
echo "accepts $acc"
case "$acc" in
objd.net.accepts=[0-9]*) ;;
*) fail "accepts sysctl '$acc'" ;;
esac
if oc sysctl objd.not.a.leaf >"$WORK/bad.out" 2>"$WORK/bad.err"; then
    fail "unknown sysctl succeeded"
fi

# A different uid is dropped when the socket mode would otherwise allow it.
chmod 666 "$SOCK"
if doas -n -u nobody id >/dev/null 2>&1; then
    if doas -n -u nobody env OBJD_CTL_SOCK="$SOCK" perl "$CTL" sysctl \
        >"$WORK/peer.out" 2>"$WORK/peer.err"; then
        fail "a different uid was accepted on the control socket"
    fi
    grep -q "ctl peer refused" "$LOG" || fail "peer refusal was not logged"
else
    echo "peer check: nobody is not runnable here, same-uid connect already passed"
fi

echo "30-objctl: passed"
