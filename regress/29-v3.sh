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

# regress/29-v3.sh - v3 root, patrol fill, 30-day skip, rate cap, orphan scan.
set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl sqlite3

PORT=${MINOW_PORT:-19149}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-v3-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
OBJD_PID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$LOG" ] && { echo "---- objd log ----" >&2; tail -40 "$LOG" >&2; }
    exit 1
}

stop_objd() {
    if [ -n "$OBJD_PID" ]; then
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill $OBJD_PID $kids 2>/dev/null || true
        sleep 1
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill -9 $OBJD_PID $kids 2>/dev/null || true
        wait "$OBJD_PID" 2>/dev/null || true
        OBJD_PID=""
    fi
}

cleanup() {
    stop_objd
    regress_cleanup
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$DATA"
make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"

start_objd() {
    : > "$LOG"
    env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
        OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
        OBJD_PATROL_INTERVAL="${OBJD_PATROL_INTERVAL:-1}" \
        OBJD_PATROL_BPS="${OBJD_PATROL_BPS:-1048576}" \
        OBJD_PATROL_IOPS="${OBJD_PATROL_IOPS:-100000}" \
        OBJD_PATROL_VERIFY_DAYS="${OBJD_PATROL_VERIFY_DAYS:-30}" \
        OBJD_PATROL_SCAN_INTERVAL="${OBJD_PATROL_SCAN_INTERVAL:-86400}" \
        "$OBJD" >"$LOG" 2>&1 &
    OBJD_PID=$!
    regress_track_pid "$OBJD_PID"
    i=0
    while [ "$i" -lt 80 ]; do
        grep -q "net: listening" "$LOG" 2>/dev/null && break
        kill -0 "$OBJD_PID" 2>/dev/null || fail "objd exited during startup"
        i=$((i + 1)); sleep 0.1
    done
    grep -q "net: listening" "$LOG" || fail "objd did not listen"
}

code() {
    _m=$1; _p=$2; _b=${3:-}
    if [ $# -ge 3 ]; then shift 3; else shift $#; fi
    eval "$(perl "$SIGN" "$_m" "$_p" "$HOST" "$_b")"
    _hdr="$WORK/hdr.out"
    _out="$WORK/body.out"
    : > "$_out"
    if [ -n "$_b" ]; then
        curl -sS --http1.1 -D "$_hdr" -o "$_out" -m 60 -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            -H "Expect:" \
            --data-binary "@$_b" "http://$HOST$_p" >/dev/null || fail "curl $_m"
    else
        curl -sS --http1.1 -D "$_hdr" -o "$_out" -m 30 -X "$_m" \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            -H "Expect:" \
            "http://$HOST$_p" >/dev/null || fail "curl $_m"
    fi
    awk 'toupper($1) ~ /^HTTP/ { c=$2 } END { print c }' "$_hdr"
}

start_objd
printf 'v3-hello' > "$WORK/hello"
: > "$WORK/emptyb"
c=$(code PUT /v3 "$WORK/emptyb")
[ "$c" = "200" ] || fail "mkbucket: $c"
c=$(code PUT /v3/hello "$WORK/hello")
[ "$c" = "200" ] || fail "put: $c"
# The 200 does not wait for file_sha1.
sha=$(sqlite3 "$DATA/dbs/v3.db" "SELECT file_sha1 FROM obj WHERE k='hello'")
# It may already have been filled if the patrol won the race. Header must be v3.
perl - "$DATA/buckets/v3/hello" <<'PY' || fail "header"
use Digest::SHA qw(sha1 sha1_hex);
my $p = $ARGV[0];
open my $f, "<:raw", $p or die $!;
my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
die "magic" if substr($h, 0, 2) ne "M3";
my $sha = Digest::SHA->new(1);
$sha->add(sha1($pay));
die "root" if substr($h, 12, 40) ne $sha->hexdigest;
my $blank = $h; substr($blank, 52, 40) = " " x 40;
die "hdr" if substr($h, 52, 40) ne sha1_hex($blank);
PY
hdr=$(dd if="$DATA/buckets/v3/hello" bs=92 count=1 2>/dev/null | sha1)
i=0
while [ "$i" -lt 50 ]; do
    sha=$(sqlite3 "$DATA/dbs/v3.db" "SELECT file_sha1 FROM obj WHERE k='hello'")
    [ -n "$sha" ] && break
    i=$((i + 1)); sleep 0.2
done
[ -n "$sha" ] || fail "patrol did not store file_sha1"
hdr2=$(dd if="$DATA/buckets/v3/hello" bs=92 count=1 2>/dev/null | sha1)
[ "$hdr" = "$hdr2" ] || fail "patrol rewrote the header"
reads=$(grep -c "patrol: read v3/hello " "$LOG" || true)
[ "$reads" = "1" ] || fail "expected one patrol read, got $reads"
sleep 2
reads=$(grep -c "patrol: read v3/hello " "$LOG" || true)
[ "$reads" = "1" ] || fail "rechecked inside 30 days ($reads)"
echo "ok: v3 root, file_sha1 after patrol, no second read"

# Two cargos (1 MiB each). Root matches the leaf rule.
dd if=/dev/zero bs=1048576 count=2 2>/dev/null > "$WORK/two"
c=$(code PUT /v3/two "$WORK/two")
[ "$c" = "200" ] || fail "put two: $c"
perl - "$DATA/buckets/v3/two" "$WORK/two" <<'PY' || fail "two-cargo root"
use Digest::SHA qw(sha1 sha1_hex);
my ($p, $src) = @ARGV;
open my $f, "<:raw", $p or die $!;
my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
open my $s, "<:raw", $src or die $!;
local $/; my $want = <$s>;
die "bytes" if $pay ne $want;
my $sha = Digest::SHA->new(1);
$sha->add(sha1($pay));
die "root" if substr($h, 12, 40) ne $sha->hexdigest;
PY
echo "ok: two cargo PUT"

dd if=/dev/zero bs=1024 count=192 2>/dev/null > "$WORK/pace"
c=$(code PUT /v3/pace "$WORK/pace")
[ "$c" = "200" ] || fail "put pace: $c"
stop_objd
# 192 KiB at 32 KiB/s is about 6 seconds.
OBJD_PATROL_BPS=32768
OBJD_PATROL_IOPS=100000
OBJD_PATROL_INTERVAL=1
export OBJD_PATROL_BPS OBJD_PATROL_IOPS OBJD_PATROL_INTERVAL
sqlite3 "$DATA/dbs/v3.db" "UPDATE obj SET file_sha1='', verified_at=0 WHERE k='pace'"
: > "$LOG"
t0=$(perl -MTime::HiRes=time -e 'printf "%.3f\n", time')
start_objd
i=0
while [ "$i" -lt 80 ]; do
    grep -q "patrol: read v3/pace " "$LOG" && break
    i=$((i + 1)); sleep 0.25
done
grep -q "patrol: read v3/pace " "$LOG" || fail "slow patrol did not read"
t1=$(perl -MTime::HiRes=time -e 'printf "%.3f\n", time')
perl -e 'die "too fast\n" if $ARGV[1] - $ARGV[0] < 3' "$t0" "$t1" || fail "patrol ignored the byte cap"
echo "ok: patrol byte cap"

# Orphan scan logs the file and leaves it. A second idle wake does not scan again.
stop_objd
OBJD_PATROL_BPS=1048576
export OBJD_PATROL_BPS
printf 'stray' > "$DATA/buckets/v3/stray-file"
# Make the previous scan look old so the first idle wake scans, then not again.
sqlite3 "$DATA/dbs/v3.db" "UPDATE patrol SET bucket_scan=0"
start_objd
i=0
while [ "$i" -lt 40 ]; do
    grep -q "patrol: scan " "$LOG" && break
    i=$((i + 1)); sleep 0.25
done
grep -q "patrol: orphan v3/stray-file" "$LOG" || fail "orphan not logged"
[ -f "$DATA/buckets/v3/stray-file" ] || fail "orphan was removed"
sleep 2
n=$(grep -c "patrol: scan " "$LOG" || true)
[ "$n" = "1" ] || fail "bucket scanned $n times in one day"
echo "ok: orphan scan once"

# A planted v2 object is converted, including file_sha1.
stop_objd
mkdir -p "$DATA/buckets/old"
printf 'old-body' > "$WORK/oldbody"
cat > "$WORK/plant.c" <<'EOF' || fail "write plant"
#include "stash.h"
#include "objv2.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    struct stash_config cfg;
    int fd, rc;
    if (argc != 4) return 2;
    memset(&cfg, 0, sizeof cfg);
    cfg.data_dir = argv[1];
    cfg.buf_size = 65536;
    cfg.pool_count = 4;
    cfg.fsync_data = 1;
    if (stash_init(&cfg) != 0) return 3;
    fd = open(argv[3], O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) return 4;
    if (ftruncate(fd, 92 + 8) != 0) return 5;
    if (pwrite(fd, "old-body", 8, 92) != 8) return 6;
    /* rowid 1, payload sha1 is not the v3 root; seal v2. */
    {
        unsigned char dig[20];
        char hex[41];
        static const char h[] = "0123456789abcdef";
        int i;
        SHA1((unsigned char *)"old-body", 8, dig);
        for (i = 0; i < 20; i++) {
            hex[i * 2] = h[dig[i] >> 4];
            hex[i * 2 + 1] = h[dig[i] & 0xf];
        }
        hex[40] = 0;
        if (objv2_seal(fd, 1, hex) != 0) return 7;
    }
    close(fd);
    (void)rc;
    return 0;
}
EOF
cc -I"$ROOT/libstash" -I/usr/local/include -o "$WORK/plant" "$WORK/plant.c" \
    "$ROOT/libstash/obj/libstash.a" -L/usr/local/lib -lsqlite3 -lcrypto -lpthread \
    || fail "compile plant"
# Catalog row must exist with id 1 before seal's rowid check on later GET.
# Create the db by starting once, then plant.
start_objd
c=$(code PUT /old "$WORK/emptyb")
[ "$c" = "200" ] || fail "mkbucket old: $c"
stop_objd
"$WORK/plant" "$DATA" old "$DATA/buckets/old/legacy" || fail "plant v2"
sqlite3 "$DATA/dbs/old.db" "INSERT INTO obj(id,k,size,mtime,crc64,xxh_lo,xxh_hi,etag,obj_sha1,file_sha1,verified_at) VALUES(1,'legacy',8,1,X'0000000000000000',X'0000000000000000',X'0000000000000000',X'00000000000000000000000000000000','','',0)" \
    || fail "insert legacy row"
start_objd
i=0
while [ "$i" -lt 40 ]; do
    grep -q "patrol: converted v2 old/legacy" "$LOG" && break
    i=$((i + 1)); sleep 0.25
done
grep -q "patrol: converted v2 old/legacy" "$LOG" || fail "v2 was not converted"
perl - "$DATA/buckets/old/legacy" <<'PY' || fail "converted header"
use Digest::SHA qw(sha1 sha1_hex);
open my $f, "<:raw", $ARGV[0] or die $!;
my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
die "magic" if substr($h, 0, 2) ne "M3";
die "pay" if $pay ne "old-body";
my $sha = Digest::SHA->new(1);
$sha->add(sha1($pay));
die "root" if substr($h, 12, 40) ne $sha->hexdigest;
PY
got=$(sqlite3 "$DATA/dbs/old.db" "SELECT length(file_sha1) FROM obj WHERE k='legacy'")
[ "$got" = "40" ] || fail "converted file_sha1 missing ($got)"
echo "ok: v2 converted during patrol"
echo "29-v3 passed"
