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

# regress/27-catalog.sh - v2 object header and one sqlite catalog per
# bucket. The daemon listens before old objects are converted. A move
# copies the file-data hash and rewrites only the header hash. A damaged
# header or payload is not served, and the catalog row is left as it was.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl sqlite3

PORT=${MINOW_PORT:-19141}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-catalog-XXXXXX)
D0="$WORK/d0"
D1="$WORK/d1"
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
OBJD_PID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$LOG" ] && { echo "---- objd log ----" >&2; tail -50 "$LOG" >&2; }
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

mkdir -p "$D0" "$D1"
make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || fail "no parent/obj/objd"

# Raw file plus a v1 .meta, no catalog yet. Forty of them, so conversion
# is still running when the daemon starts accepting clients.
perl -MDigest::MD5 -e '
use strict;
my ($d0, $d1) = @ARGV;
for my $disk ($d0, $d1) {
    mkdir "$disk/buckets" or die $!;
    mkdir "$disk/buckets/old" or die $!;
}
for my $i (0 .. 39) {
    my $body = "legacy-$i\n";
    my $key = "n$i";
    my $path = "$d0/buckets/old/$key";
    open my $f, ">:raw", $path or die $!;
    print $f $body;
    close $f;
    my $etag = pack("H*", Digest::MD5::md5_hex($body));
    # STSH v1: magic, ver, flags, reserved, size, mtime, crc, xxh, xxh, etaglen
    my $meta = pack("V", 0x48535453) . pack("C", 1) . pack("C", 0) .
        pack("v", 0) . pack("Q<", length($body)) . pack("Q<", time) .
        pack("Q<", 0) . pack("Q<", 0) . pack("Q<", 0) . pack("v", 16) .
        $etag . pack("v", length($key)) . $key;
    open my $m, ">:raw", "$path.meta" or die $!;
    print $m $meta;
    close $m;
}
' "$D0" "$D1" || fail "seed legacy"

start_objd() {
    : > "$LOG"
    # shellcheck disable=SC2086
    env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
        OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
        "$@" \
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

start_objd
# Catalog files exist before the background conversion finishes.
[ -f "$D0/dbs/old.db" ] || fail "disk 0 has no old.db at listen"
[ -f "$D1/dbs/old.db" ] || fail "disk 1 has no old.db at listen"
left=$(find "$D0" "$D1" -name '*.meta' | wc -l | tr -d ' ')
echo "legacy .meta still present at listen: $left"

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
    : > "$_out"
    if [ "$_m" = "HEAD" ]; then
        curl -sS --http1.1 --head -D "$_hdr" -o "$_out" -m 20 \
            -H "Authorization: $authorization" \
            -H "x-amz-date: $amzdate" \
            -H "x-amz-content-sha256: $payloadhash" \
            "$@" \
            "$_url" >/dev/null || fail "curl $_m $_p"
    elif [ -n "$_b" ]; then
        curl -sS --http1.1 -D "$_hdr" -o "$_out" -m 30 -X "$_m" \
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
    awk 'toupper($1) ~ /^HTTP/ { c=$2 } END { print c }' "$_hdr"
}

printf 'legacy-0\n' > "$WORK/leg0"
c=$(code GET /old/n0)
[ "$c" = "200" ] || fail "legacy GET before or during conversion: $c"
cmp "$WORK/body.out" "$WORK/leg0" || fail "legacy bytes differ"
i=0
while [ "$i" -lt 80 ]; do
    n=$(find "$D0" "$D1" -name '*.meta' | wc -l | tr -d ' ')
    [ "$n" = "0" ] && break
    i=$((i + 1)); sleep 0.25
done
[ "$i" -lt 80 ] || fail "conversion left .meta files"
c=$(code GET /old/n0)
[ "$c" = "200" ] || fail "GET after conversion: $c"
cmp "$WORK/body.out" "$WORK/leg0" || fail "converted bytes differ"
perl - "$D0" "$D1" <<'PY' || fail "converted object is not v3 on both disks"
use Digest::SHA qw(sha1 sha1_hex);
my ($d0, $d1) = @ARGV;
sub leaf_root {
    my ($pay) = @_;
    my $leaf = 33554432;
    my $sha = Digest::SHA->new(1);
    return $sha->hexdigest if length($pay) == 0;
    my $off = 0;
    while ($off < length($pay)) {
        my $n = length($pay) - $off;
        $n = $leaf if $n > $leaf;
        $sha->add(sha1(substr($pay, $off, $n)));
        $off += $n;
    }
    return $sha->hexdigest;
}
for my $p ("$d0/buckets/old/n0", "$d1/buckets/old/n0") {
    open my $f, "<:raw", $p or die "open $p: $!";
    my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
    die "short $p" if length($h) != 92;
    die "magic $p" if substr($h, 0, 2) ne "M3" || unpack("v", substr($h, 2, 2)) != 3;
    die "obj hash $p" if substr($h, 12, 40) ne leaf_root($pay);
    my $blank = $h; substr($blank, 52, 40) = " " x 40;
    die "hdr hash $p" if substr($h, 52, 40) ne sha1_hex($blank);
    die "payload $p" if $pay ne "legacy-0\n";
}
PY
echo "ok: legacy served, then one-file conversion, both disks"

: > "$WORK/empty"
printf 'hello world' > "$WORK/hello"
c=$(code PUT /cat "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket cat: $c"
c=$(code PUT /cat/hello.txt "$WORK/hello")
[ "$c" = "200" ] || fail "put hello: $c"
[ ! -e "$D0/buckets/cat/hello.txt.meta" ] && [ ! -e "$D1/buckets/cat/hello.txt.meta" ] \
    || fail "new put wrote .meta"
perl - "$D0" "$D1" <<'PY' || fail "put hello is not a checked v3 object"
use Digest::SHA qw(sha1 sha1_hex);
my ($d0, $d1) = @ARGV;
sub leaf_root {
    my ($pay) = @_;
    my $sha = Digest::SHA->new(1);
    return $sha->hexdigest if length($pay) == 0;
    $sha->add(sha1($pay));
    return $sha->hexdigest;
}
for my $p ("$d0/buckets/cat/hello.txt", "$d1/buckets/cat/hello.txt") {
    open my $f, "<:raw", $p or die "open $p";
    my $hdr; read $f, $hdr, 92; local $/; my $pay = <$f> // "";
    die "payload" if $pay ne "hello world";
    die "magic" if substr($hdr, 0, 2) ne "M3";
    die "obj" if substr($hdr, 12, 40) ne leaf_root($pay);
    my $blank = $hdr; substr($blank, 52, 40) = " " x 40;
    die "hdr" if substr($hdr, 52, 40) ne sha1_hex($blank);
}
PY
for db in "$D0/dbs/cat.db" "$D1/dbs/cat.db"; do
    got=$(sqlite3 "$db" "SELECT k FROM obj WHERE k='hello.txt'")
    [ "$got" = "hello.txt" ] || fail "row missing in $db"
done
echo "ok: put is v3 on both disks, row stored, no .meta"

c=$(code PUT /cat/.catalog.sqlite "$WORK/hello")
[ "$c" = "200" ] || fail "put .catalog.sqlite: $c"
c=$(code GET /cat/.catalog.sqlite)
[ "$c" = "200" ] || fail "get .catalog.sqlite: $c"
cmp "$WORK/body.out" "$WORK/hello" || fail ".catalog.sqlite bytes"
echo "ok: key .catalog.sqlite"

c=$(code PUT /photos "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket photos: $c"
c=$(code PUT /photos.db "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket photos.db: $c"
printf 'plain' > "$WORK/plain"
printf 'dotted' > "$WORK/dotted"
c=$(code PUT /photos/a "$WORK/plain")
[ "$c" = "200" ] || fail "put photos/a: $c"
c=$(code PUT /photos.db/a "$WORK/dotted")
[ "$c" = "200" ] || fail "put photos.db/a: $c"
c=$(code GET /photos/a)
[ "$c" = "200" ] || fail "get photos/a: $c"
cmp "$WORK/body.out" "$WORK/plain" || fail "photos bytes"
c=$(code GET /photos.db/a)
[ "$c" = "200" ] || fail "get photos.db/a: $c"
cmp "$WORK/body.out" "$WORK/dotted" || fail "photos.db bytes"
[ -f "$D0/dbs/photos.db" ] && [ -f "$D0/dbs/photos.db.db" ] \
    || fail "catalog files"
[ -f "$D0/buckets/photos/a" ] && [ -f "$D0/buckets/photos.db/a" ] \
    || fail "bucket directories"
[ -f "$D1/dbs/photos.db" ] && [ -f "$D1/buckets/photos.db/a" ] \
    || fail "mirror layout"
echo "ok: bucket photos and bucket photos.db both store objects"

SIGN_HEADERS="$(printf '%s\n%s' 'content-type:text/plain' 'x-amz-meta-color:blue')"
c=$(code PUT /cat/typed "$WORK/hello" \
    -H "Content-Type: text/plain" -H "x-amz-meta-color: blue")
[ "$c" = "200" ] || fail "put with headers: $c"
SIGN_HEADERS=""
c=$(code HEAD /cat/typed)
[ "$c" = "200" ] || fail "head typed: $c"
grep -i '^content-type: text/plain' "$WORK/hdr.out" >/dev/null \
    || fail "HEAD missing Content-Type"
grep -i '^x-amz-meta-color: blue' "$WORK/hdr.out" >/dev/null \
    || fail "HEAD missing x-amz-meta-color"
c=$(code GET /cat/typed)
[ "$c" = "200" ] || fail "get typed: $c"
cmp "$WORK/body.out" "$WORK/hello" || fail "typed body"
grep -i '^content-type: text/plain' "$WORK/hdr.out" >/dev/null \
    || fail "GET missing Content-Type"
grep -i '^x-amz-meta-color: blue' "$WORK/hdr.out" >/dev/null \
    || fail "GET missing x-amz-meta-color"
echo "ok: Content-Type and x-amz-meta round trip"

set --
i=0
while [ "$i" -lt 33 ]; do
    set -- "$@" -H "x-amz-meta-n$i: v"
    i=$((i + 1))
done
c=$(code PUT /cat/toobig "$WORK/hello" "$@")
[ "$c" = "400" ] || fail "over-cap meta: $c"
[ ! -e "$D0/buckets/cat/toobig" ] && [ ! -e "$D1/buckets/cat/toobig" ] || fail "over-cap stored a file"
got=$(sqlite3 "$D0/dbs/cat.db" "SELECT COUNT(*) FROM obj WHERE k='toobig'")
[ "$got" = "0" ] || fail "over-cap stored a row"
echo "ok: over-cap metadata is 400 and stores nothing"

# Move copies the file-data hash and rewrites the header hash.
c=$(code PUT /mova "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket mova: $c"
c=$(code PUT /movb "$WORK/empty")
[ "$c" = "200" ] || fail "mkbucket movb: $c"
printf 'pad' > "$WORK/pad"
c=$(code PUT /movb/pad "$WORK/pad")
[ "$c" = "200" ] || fail "put pad: $c"
printf 'move-me' > "$WORK/move"
c=$(code PUT /mova/src "$WORK/move")
[ "$c" = "200" ] || fail "put move src: $c"
printf 'stay' > "$WORK/stay"
c=$(code PUT /mova/inside "$WORK/stay")
[ "$c" = "200" ] || fail "put inside: $c"
perl - "$D0" "$D1" > "$WORK/hashes" <<'PY' || fail "hash src"
use Digest::SHA qw(sha1_hex);
my ($d0, $d1) = @ARGV;
for my $key ("src", "inside") {
    for my $disk ($d0, $d1) {
        my $p = "$disk/buckets/mova/$key";
        next unless -f $p;
        open my $f, "<:raw", $p or die $!;
        my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
        my $blank = $h; substr($blank, 52, 40) = " " x 40;
        print "$key $disk obj=", sha1_hex($pay), " hdr=", sha1_hex($blank), "\n";
    }
}
PY
stop_objd
cat > "$WORK/mover.c" <<'EOF'
#include "stash.h"
#include <string.h>
int
main(int argc, char **argv)
{
	struct stash_config cfg;
	int rc;

	if (argc != 6)
		return 2;
	memset(&cfg, 0, sizeof cfg);
	cfg.data_dir = argv[1];
	cfg.buf_size = 65536;
	cfg.pool_count = 4;
	cfg.fsync_data = 1;
	rc = stash_init(&cfg);
	if (rc != 0)
		return 3;
	rc = stash_object_move(argv[2], argv[3], argv[4], argv[5]);
	return rc == 0 ? 0 : 4;
}
EOF
cc -I"$ROOT/libstash" -I/usr/local/include -o "$WORK/mover" "$WORK/mover.c" \
    "$ROOT/libstash/obj/libstash.a" -L/usr/local/lib -lsqlite3 -lcrypto -lpthread \
    || fail "compile mover"
"$WORK/mover" "$D0:$D1" mova src movb dest || fail "move across buckets"
"$WORK/mover" "$D0:$D1" mova inside mova inside2 || fail "move inside bucket"
start_objd
c=$(code GET /movb/dest)
[ "$c" = "200" ] || fail "get moved: $c"
cmp "$WORK/body.out" "$WORK/move" || fail "moved bytes"
c=$(code GET /mova/src)
[ "$c" != "200" ] || fail "source still served"
c=$(code GET /mova/inside2)
[ "$c" = "200" ] || fail "get inside move: $c"
cmp "$WORK/body.out" "$WORK/stay" || fail "inside move bytes"
c=$(code GET /mova/inside)
[ "$c" != "200" ] || fail "inside source still served"
perl - "$D0" "$D1" "$WORK/hashes" <<'PY' || fail "move hashes"
use Digest::SHA qw(sha1_hex);
my ($d0, $d1, $rec) = @ARGV;
open my $r, "<", $rec or die $!;
my %old;
while (<$r>) {
    /^(src|inside) (.*) obj=(\S+) hdr=(\S+)/ or die $_;
    push @{$old{$1}}, [$3, $4];
}
my %rel = ("movb/dest" => "src", "mova/inside2" => "inside");
for my $rel (keys %rel) {
    my $name = $rel{$rel};
    my @want = @{$old{$name} || []};
    die "no recorded hash for $name" unless @want;
    for my $disk ($d0, $d1) {
        my $p = "$disk/buckets/$rel";
        die "missing $p" unless -f $p;
        open my $f, "<:raw", $p or die $!;
        my $h; read $f, $h, 92; local $/; my $pay = <$f> // "";
        my $blank = $h; substr($blank, 52, 40) = " " x 40;
        my $oh = sha1_hex($pay);
        my $hh = sha1_hex($blank);
        die "obj hash $p" if $oh ne $want[0][0];
        for my $w (@want) {
            die "header hash unchanged $p" if $hh eq $w->[1];
        }
    }
}
for my $disk ($d0, $d1) {
    die "src remains" if -e "$disk/buckets/mova/src";
    die "inside remains" if -e "$disk/buckets/mova/inside";
}
PY
echo "ok: move across buckets and inside one bucket"

# Fuzz one object. An untouched key still returns its bytes.
printf 'fuzz-me-please' > "$WORK/fuzz"
printf 'clean-neighbor' > "$WORK/clean"
c=$(code PUT /cat/fuzz "$WORK/fuzz")
[ "$c" = "200" ] || fail "put fuzz: $c"
c=$(code PUT /cat/clean "$WORK/clean")
[ "$c" = "200" ] || fail "put clean: $c"
cp "$D0/buckets/cat/fuzz" "$WORK/fuzz0"
cp "$D1/buckets/cat/fuzz" "$WORK/fuzz1"
row0=$(sqlite3 "$D0/dbs/cat.db" "SELECT k,size,obj_sha1 FROM obj WHERE k='fuzz'")
row1=$(sqlite3 "$D1/dbs/cat.db" "SELECT k,size,obj_sha1 FROM obj WHERE k='fuzz'")
flip() {
    perl -e '
        my ($p, $off) = @ARGV;
        open my $f, "+<:raw", $p or die $!;
        seek $f, $off, 0 or die $!;
        my $b; read $f, $b, 1 or die $!;
        seek $f, $off, 0 or die $!;
        print $f chr(ord($b) ^ 0x01);
    ' "$1" "$2"
}
restore_fuzz() {
    cp "$WORK/fuzz0" "$D0/buckets/cat/fuzz"
    cp "$WORK/fuzz1" "$D1/buckets/cat/fuzz"
}
not_served() {
    c=$(code GET /cat/fuzz)
    [ "$c" != "200" ] || fail "$1 was served (GET $c)"
    c=$(code HEAD /cat/fuzz)
    [ "$c" != "200" ] || fail "$1 was served (HEAD $c)"
    c=$(code GET /cat/clean)
    [ "$c" = "200" ] || fail "clean GET during $1: $c"
    cmp "$WORK/body.out" "$WORK/clean" || fail "clean bytes during $1"
    a=$(sqlite3 "$D0/dbs/cat.db" "SELECT k,size,obj_sha1 FROM obj WHERE k='fuzz'")
    b=$(sqlite3 "$D1/dbs/cat.db" "SELECT k,size,obj_sha1 FROM obj WHERE k='fuzz'")
    [ "$a" = "$row0" ] && [ "$b" = "$row1" ] || fail "catalog row changed on $1"
    restore_fuzz
}
flip "$D0/buckets/cat/fuzz" 92
flip "$D1/buckets/cat/fuzz" 92
not_served "payload bit"
flip "$D0/buckets/cat/fuzz" 12
flip "$D1/buckets/cat/fuzz" 12
not_served "file-data hash"
flip "$D0/buckets/cat/fuzz" 52
flip "$D1/buckets/cat/fuzz" 52
not_served "header hash"
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; seek $f,4,0; print $f "\xff"x8' "$D0/buckets/cat/fuzz"
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; seek $f,4,0; print $f "\xff"x8' "$D1/buckets/cat/fuzz"
not_served "rowid"
flip "$D0/buckets/cat/fuzz" 0
flip "$D1/buckets/cat/fuzz" 0
not_served "magic"
flip "$D0/buckets/cat/fuzz" 2
flip "$D1/buckets/cat/fuzz" 2
not_served "version"
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; truncate $f,40 or die' "$D0/buckets/cat/fuzz"
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; truncate $f,40 or die' "$D1/buckets/cat/fuzz"
not_served "truncated header"
restore_fuzz
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; truncate $f,100 or die' "$D0/buckets/cat/fuzz"
perl -e 'open my $f,"+<:raw",$ARGV[0] or die; truncate $f,100 or die' "$D1/buckets/cat/fuzz"
not_served "truncated payload"
printf 'replaced' > "$WORK/repl"
c=$(code PUT /cat/fuzz "$WORK/repl")
[ "$c" = "200" ] || fail "put after fuzz: $c"
c=$(code GET /cat/fuzz)
[ "$c" = "200" ] || fail "get replacement: $c"
cmp "$WORK/body.out" "$WORK/repl" || fail "replacement bytes"
echo "ok: fuzz fails closed, clean object survives, put replaces"

# Kill the shuttle after the catalog sync and before the rename.
stop_objd
printf 'first' > "$WORK/first"
printf 'second' > "$WORK/second"
start_objd OBJD_SHUTTLES=1 STASH_TEST_RENAME_DELAY_MS=1500
c=$(code PUT /cat/gap "$WORK/first")
[ "$c" = "200" ] || fail "first gap put: $c"
# A dropped shuttle makes curl fail. That is the window under test,
# not a failed assertion.
(
    fail() { exit 0; }
    code PUT /cat/gap "$WORK/second" >/dev/null
) &
putpid=$!
sleep 0.4
s=$(regress_child_of "$OBJD_PID" shuttle | head -1)
[ -n "$s" ] || fail "no shuttle to kill"
kill -9 "$s"
wait "$putpid" 2>/dev/null || true
c=$(code GET /cat/gap) || true
if [ "$c" = "200" ]; then
    cmp "$WORK/body.out" "$WORK/first" || fail "gap GET served a torn object"
fi
i=0
while [ "$i" -lt 50 ]; do
    c=$(code PUT /cat/gap "$WORK/second") || true
    [ "$c" = "200" ] && break
    i=$((i + 1)); sleep 0.2
done
[ "$c" = "200" ] || fail "put after killed rename did not recover: $c"
c=$(code GET /cat/gap)
[ "$c" = "200" ] || fail "get after recovery: $c"
cmp "$WORK/body.out" "$WORK/second" || fail "recovered bytes"
echo "ok: kill before rename does not serve a torn object"

echo "27-catalog passed"
