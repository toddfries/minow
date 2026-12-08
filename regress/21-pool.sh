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

# regress/21-pool.sh - storage worker pool, client timeouts, worker death.
#
#  1. OBJD_STORAGE_WORKERS=3: a GET whose client stops reading holds one
#     worker; ListBuckets and ListObjects still answer in < 1s.
#  2. Control, OBJD_STORAGE_WORKERS=1: the same list waits behind the
#     stalled GET until OBJD_IO_TIMEOUT (2s without progress) frees the
#     worker, long before the client resumes (20s). This shows
#     check 1 can fail, and that the client timeout works.
#  3. kill -9 of the only worker while it serves the stalled GET: the
#     client sees the connection close (short body), a request sent while
#     no worker is up gets 503 (not a silent close), the worker restarts
#     and requests work.
#  4. Writers and readers on one key with 4 workers: every 200 GET has a
#     body whose MD5 is its ETag and whose length is its Content-Length
#     (data and .meta never mixed between two PUTs). STASH_TEST_RENAME_DELAY_MS
#     widens the gap between the two renames; with the parent's per-key
#     locks disabled this check fails (tried by hand).
#
# Class of bug: one storage process serializing every request, a stalled
# client holding storage for ever, net waiting for ever on a dead worker,
# a request dropped without an answer, a PUT/PUT or PUT/GET race on one key
# pairing one PUT's data with another's .meta.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl rclone

PORT=${MINOW_PORT:-19094}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-pool-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
SIGN="$ROOT/regress/sigv4-sign.pl"
OBJD_PID=""
BGPIDS=""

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
    for p in $BGPIDS; do kill "$p" 2>/dev/null || true; done
    stop_objd
    regress_cleanup
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

mkdir -p "$DATA"
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || OBJD="perl $ROOT/parent/objd.pl"

start_objd() {
    # start_objd WORKERS
    : > "$LOG"
    # shellcheck disable=SC2086
    env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" OBJD_STORAGE_WORKERS="$1" \
        STASH_TEST_RENAME_DELAY_MS="${2:-0}" \
        OBJD_IO_TIMEOUT=2 OBJD_RESTART_BASE=1 \
        OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
        $OBJD >"$LOG" 2>&1 &
    OBJD_PID=$!
    regress_track_pid $OBJD_PID
    i=0
    while [ "$i" -lt 100 ]; do
        grep -q "net: listening" "$LOG" 2>/dev/null && return 0
        kill -0 "$OBJD_PID" 2>/dev/null || fail "objd exited"
        i=$((i + 1)); sleep 0.1
    done
    fail "objd did not listen"
}

# curl_signed METHOD PATH [BODYFILE] [curl args...]: prints http code
curl_signed() {
    _m=$1; _p=$2; _b=${3:-}
    shift 2; [ $# -gt 0 ] && shift
    eval "$(perl "$SIGN" "$_m" "$_p" "$HOST" "$_b")"
    if [ -n "$_b" ]; then
        set -- --data-binary "@$_b" "$@"
    fi
    curl -sS -m 20 -X "$_m" -H "Authorization: $authorization" \
        -H "x-amz-date: $amzdate" -H "x-amz-content-sha256: $payloadhash" \
        "$@" "http://$HOST$_p"
}

# seconds (fractional) for one signed GET
list_time() {
    curl_signed GET "$1" "" -o /dev/null -w "%{http_code} %{time_total}\n"
}

# Stalled reader: GET, read 1 KiB, then sit; prints "got N" at EOF.
cat > "$WORK/stall.pl" <<'STALL'
use strict;
use warnings;
use Socket qw(AF_INET SOCK_STREAM SOL_SOCKET SO_RCVBUF inet_aton pack_sockaddr_in);
my ($host, $port, $auth, $date, $ph, $path, $hold) = @ARGV;
# A small receive buffer, set before connect so the window scale matches,
# makes the server's writes block soon.
socket(my $s, AF_INET, SOCK_STREAM, 0) or die "socket: $!";
setsockopt($s, SOL_SOCKET, SO_RCVBUF, 8192) or die "rcvbuf: $!";
connect($s, pack_sockaddr_in($port, inet_aton($host))) or die "connect: $!";
binmode $s;
syswrite($s, "GET $path HTTP/1.1\r\nHost: $host:$port\r\nAuthorization: $auth\r\n"
    . "x-amz-date: $date\r\nx-amz-content-sha256: $ph\r\n\r\n");
sysread($s, my $b, 1024);
my $name = $path; $name =~ s{.*/}{};
open my $r, ">", "$name.ready"; close $r;
sleep $hold;
my $all = $b;
my $want;
while (1) {
    if (!defined $want && $all =~ /\r\n\r\n/) {
        my ($h) = $all =~ /\A(.*?\r\n\r\n)/s;
        my ($cl) = $h =~ /Content-Length:\s*(\d+)/i;
        $want = length($h) + ($cl // 0);
    }
    last if defined $want && length($all) >= $want;
    my $n = sysread($s, $b, 1 << 20);
    last if !$n;
    $all .= $b;
}
my ($h) = $all =~ /\A(.*?\r\n\r\n)/s;
print "got ", length($all) - length($h // ""), "\n";
STALL

stall_get() {
    # stall_get PATH HOLD OUTFILE
    eval "$(perl "$SIGN" GET "$1" "$HOST")"
    (cd "$WORK" && perl "$WORK/stall.pl" 127.0.0.1 "$PORT" "$authorization" \
        "$amzdate" "$payloadhash" "$1" "$2" > "$3" 2>&1) &
    BGPIDS="$BGPIDS $!"
    STALL_PID=$!
    i=0
    while [ ! -f "$WORK/$(basename "$1").ready" ] && [ "$i" -lt 50 ]; do
        i=$((i + 1)); sleep 0.1
    done
    rm -f "$WORK/$(basename "$1").ready"
    sleep 0.5    # let the worker fill the socket and block
}

RC="$WORK/rclone.conf"
cat > "$RC" <<EOF
[m]
type = s3
provider = Minio
env_auth = false
access_key_id = minow
secret_access_key = change-me
endpoint = http://127.0.0.1:$PORT
force_path_style = true
EOF

# ---- 1. pool of 3: list is not stuck behind a stalled GET ----
start_objd 3
rclone --config "$RC" mkdir m:pool || fail "mkdir"
dd if=/dev/urandom of="$WORK/big" bs=1048576 count=64 2>/dev/null
rclone --config "$RC" --s3-upload-cutoff 100M copyto "$WORK/big" m:pool/big \
    || fail "upload big"

stall_get /pool/big 6 "$WORK/stall1.out"
for path in / /pool; do
    set -- $(list_time "$path")
    [ "$1" = 200 ] || fail "list $path during stalled GET: $1"
    perl -e 'exit($ARGV[0] < 1 ? 0 : 1)' "$2" \
        || fail "list $path took $2 s behind a stalled GET with 3 workers"
    echo "ok: 3 workers: list $path in $2 s while a GET is stalled"
done
wait "$STALL_PID" 2>/dev/null || true
stop_objd

# ---- 2. control: one worker, the list waits for the client timeout ----
start_objd 1
stall_get /pool/big 20 "$WORK/stall2.out"
set -- $(list_time /pool)
[ "$1" = 200 ] || fail "list with 1 worker: $1"
# The send timeout restarts while the kernel still takes bytes, so the
# worker gives up a few seconds after the window closes, well before the
# client wakes up (20 s).
perl -e 'exit($ARGV[0] >= 1.0 && $ARGV[0] < 15 ? 0 : 1)' "$2" \
    || fail "1 worker: list took $2 s; want >= 1 s (stuck behind the GET) and < 15 s (io timeout)"
echo "ok: 1 worker: list waits $2 s behind the stalled GET, freed by the 2 s client timeout"
wait "$STALL_PID" 2>/dev/null || true
grep -q "^storage: [0-9a-f]*\.1 GET pool/big " "$LOG" \
    || fail "no storage line for the timed-out GET"
got=$(sed -n 's/^got //p' "$WORK/stall2.out")
[ -n "$got" ] && [ "$got" -lt 67108864 ] \
    || fail "timed-out GET delivered '$got' bytes, want a short body"
# The broken response must close the connection, not park it for the
# next request until the 30 s header timeout.
ms=$(sed -n 's/^net: [0-9a-f]* close requests=1 ms=\([0-9]*\)$/\1/p' "$LOG" | head -1)
[ -n "$ms" ] && [ "$ms" -lt 15000 ] \
    || fail "timed-out GET: net closed the connection after '$ms' ms, want it closed with the response"
echo "ok: timed-out GET closed after $got of 67108864 bytes (connection ${ms} ms)"

# ---- 3. the only worker dies mid-request ----
stall_get /pool/big 3 "$WORK/stall3.out"
w=""
for p in $(pgrep -P "$OBJD_PID"); do
    [ "$(ps -o args= -p "$p")" = "objd: storage" ] && w=$p
done
[ -n "$w" ] || fail "no storage worker"
kill -9 "$w"
sleep 0.2
code=$(curl_signed GET /pool "" -o /dev/null -w "%{http_code}") || true
[ "$code" = 503 ] || fail "request with no worker up: '$code', want 503"
grep -q "objd: [0-9a-f]*\.[0-9a-zA-Z]* 503 no storage process" "$LOG" \
    || fail "no 503 log line"
echo "ok: no storage worker: 503 (not a silent close)"
wait "$STALL_PID" 2>/dev/null || true
got=$(sed -n 's/^got //p' "$WORK/stall3.out")
[ -n "$got" ] && [ "$got" -lt 67108864 ] \
    || fail "GET on a killed worker got '$got' bytes, want a closed short body"
grep -q "objd: [0-9a-f]*\.1 aborted: storage0 exited" "$LOG" \
    || fail "no 'aborted' line for the killed worker's request"
grep -q "^net: [0-9a-f]* close requests=1 " "$LOG" \
    || fail "net did not close the aborted connection"
echo "ok: worker killed mid-GET: client connection closed after $got bytes"
i=0
code=""
while [ "$i" -lt 50 ]; do
    code=$(curl_signed GET /pool "" -o /dev/null -w "%{http_code}") || true
    [ "$code" = 200 ] && break
    i=$((i + 1)); sleep 0.2
done
[ "$code" = 200 ] || fail "requests do not work after the worker restarted"
echo "ok: worker restarted, requests work"
stop_objd

# ---- 4. one key, many writers and readers, 4 workers ----
# 100 ms between the data and the .meta rename of each PUT: without the
# per-key locks a GET in that gap pairs new data with the old .meta.
start_objd 4 100
for n in 1 2 3 4 5 6; do
    dd if=/dev/urandom of="$WORK/v$n" bs=65536 count=$((n * 5)) 2>/dev/null
done
cat > "$WORK/reader.sh" <<'READER'
#!/bin/sh
# reader.sh N: N GETs of /pool/hot; checks MD5 == ETag and length
. "$WORK/env.sh"
i=0
while [ "$i" -lt "$1" ]; do
    i=$((i + 1))
    rm -f "$WORK/r.$$" "$WORK/h.$$"
    code=$(curl_signed GET /pool/hot "" -o "$WORK/r.$$" -D "$WORK/h.$$" \
        -w "%{http_code}") || continue
    [ "$code" = 200 ] || continue
    etag=$(tr -d '\r"' < "$WORK/h.$$" | sed -n 's/^[Ee][Tt][Aa][Gg]: *//p')
    clen=$(tr -d '\r' < "$WORK/h.$$" | sed -n 's/^[Cc]ontent-[Ll]ength: *//p')
    md5=$(perl -MDigest::MD5 -e 'open my $f, "<:raw", $ARGV[0] or exit 1;
        print Digest::MD5->new->addfile($f)->hexdigest' "$WORK/r.$$")
    len=$(wc -c < "$WORK/r.$$" | tr -d ' ')
    if [ "$md5" != "$etag" ] || [ "$len" != "$clen" ]; then
        echo "MISMATCH md5=$md5 etag=$etag len=$len clen=$clen"
    else
        echo "GOOD $len"
    fi
done
rm -f "$WORK/r.$$" "$WORK/h.$$"
READER
{
    echo "WORK='$WORK'; HOST='$HOST'; SIGN='$SIGN'"
    sed -n '/^curl_signed() {/,/^}/p' "$ROOT/regress/21-pool.sh"
} > "$WORK/env.sh"
export WORK
good=0
for round in 1 2 3; do
    pids=""
    for n in 1 2 3 4 5 6; do
        curl_signed PUT /pool/hot "$WORK/v$n" -o /dev/null >/dev/null &
        pids="$pids $!"
    done
    curl_signed DELETE /pool/hot "" -o /dev/null >/dev/null &
    pids="$pids $!"
    sh "$WORK/reader.sh" 8 > "$WORK/reader.$round" 2>&1 &
    pids="$pids $!"
    sh "$WORK/reader.sh" 8 >> "$WORK/reader.$round" 2>&1 &
    pids="$pids $!"
    for p in $pids; do wait "$p" || true; done
    if grep -q MISMATCH "$WORK/reader.$round"; then
        cat "$WORK/reader.$round" >&2
        fail "round $round: a GET body does not match its ETag/length"
    fi
    grep -q "cannot open\|not found" "$WORK/reader.$round" &&
        { cat "$WORK/reader.$round" >&2; fail "reader did not run"; }
    good=$((good + $(grep -c '^GOOD ' "$WORK/reader.$round" || true)))
done
[ "$good" -gt 0 ] || fail "no GET of the hot key returned 200 (nothing checked)"
# the last state is a whole object or none
sh "$WORK/reader.sh" 1 > "$WORK/reader.final" 2>&1 ||
    { cat "$WORK/reader.final" >&2; fail "final reader failed"; }
grep -q MISMATCH "$WORK/reader.final" && fail "final object inconsistent"
ls "$DATA/pool" | grep -q '\.tmp\.' && fail "temp files left in the bucket"
echo "ok: 4 workers, 6 PUTs + DELETE + 16 GETs on one key x3: $good whole bodies, all match ETag and length"
echo "21-pool passed"
