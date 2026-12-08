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

# regress/24-idle.sh - idle timers are seconds since the last byte.
#
#  1. Trickle request headers 1 byte/s with OBJD_IO_TIMEOUT=3: total
#     elapsed > 3s but last-byte idle < 3s, so the request is answered
#     (403 unsigned), not 408.
#  2. One byte then silence longer than io_timeout: 408.
#  3. OBJD_MAX_CONNS=1: a second connection is 503.
#  4. Body trickled 1 byte/s with timeout 3: PUT succeeds.
#
# Class of bug: a 30s-from-accept header timer cutting off a slow but
# working client; a short body timer; using short timers as a connection
# cap instead of max_conns.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl

PORT=${MINOW_PORT:-19096}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-idle-XXXXXX)
DATA="$WORK/data"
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

mkdir -p "$DATA"
make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/acl" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || OBJD="perl $ROOT/parent/objd.pl"

start_objd() {
    : > "$LOG"
    env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
        OBJD_IO_TIMEOUT=3 OBJD_KEEPALIVE_IDLE=3 OBJD_MAX_CONNS=1 \
        OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
        $OBJD >"$LOG" 2>&1 &
    OBJD_PID=$!
    regress_track_pid $OBJD_PID
    i=0
    while [ "$i" -lt 50 ]; do
        grep -q "net: listening" "$LOG" 2>/dev/null && return 0
        kill -0 "$OBJD_PID" 2>/dev/null || fail "objd exited"
        i=$((i + 1)); sleep 0.1
    done
    fail "objd did not listen"
}

start_objd

# 1. Trickle a short unsigned request, 1 byte per second. ~30 bytes takes
# well over 3s total; last-byte idle is 1s. Must not be 408.
code=$(perl -e '
use IO::Socket::INET;
use Time::HiRes qw(sleep);
my $s = IO::Socket::INET->new(PeerAddr => $ARGV[0], Proto => "tcp")
    or die "connect: $!\n";
my $req = "GET / HTTP/1.1\r\nHost: $ARGV[0]\r\n\r\n";
for my $i (0 .. length($req) - 1) {
    syswrite($s, substr($req, $i, 1)) or die "write: $!\n";
    sleep 0.25;
}
my $buf = "";
alarm 15;
while (sysread($s, my $c, 1)) { $buf .= $c; last if $buf =~ /\r\n\r\n/; }
$buf =~ m{\AHTTP/1\.\d (\d+)} or die "no status: $buf\n";
print $1, "\n";
' "$HOST") || fail "trickle headers: perl"
[ "$code" != "408" ] || fail "trickle headers got 408 (idle timer is total elapsed)"
[ "$code" = "403" ] || [ "$code" = "200" ] || fail "trickle headers: HTTP $code"

# 2. One byte then silence > io_timeout -> 408.
code=$(perl -e '
use IO::Socket::INET;
use Time::HiRes qw(sleep);
my $s = IO::Socket::INET->new(PeerAddr => $ARGV[0], Proto => "tcp")
    or die "connect: $!\n";
syswrite($s, "G") or die "write: $!\n";
sleep 5;
my $buf = "";
eval {
    local $SIG{ALRM} = sub { die "alarm\n" };
    alarm 8;
    while (sysread($s, my $c, 1)) { $buf .= $c; last if $buf =~ /\r\n\r\n/; }
    alarm 0;
};
$buf =~ m{\AHTTP/1\.\d (\d+)} ? print "$1\n" : print "000\n";
' "$HOST") || fail "silence: perl"
[ "$code" = "408" ] || fail "silence: expected 408, got $code"

# 3. max_conns=1: hold one incomplete connection, a second is 503.
hold=$(perl -e '
use IO::Socket::INET;
my $s = IO::Socket::INET->new(PeerAddr => $ARGV[0], Proto => "tcp")
    or die "connect: $!\n";
syswrite($s, "GET / HTTP/1.1\r\n") or die "write: $!\n";
sleep 8;
' "$HOST") &
HOLD_PID=$!
sleep 0.3
code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" "http://$HOST/" || true)
kill "$HOLD_PID" 2>/dev/null || true
wait "$HOLD_PID" 2>/dev/null || true
[ "$code" = "503" ] || fail "max_conns: expected 503, got $code"

# 4. Trickle a 4-byte PUT body, 1 byte/s, timeout 3. Last-byte idle is 1s.
printf 'abcd' > "$WORK/body"
eval "$(perl "$SIGN" PUT /idle/t.txt "$HOST" "$WORK/body")"
code=$(perl -e '
use IO::Socket::INET;
use Time::HiRes qw(sleep);
my ($host, $auth, $date, $hash) = @ARGV;
my $s = IO::Socket::INET->new(PeerAddr => $host, Proto => "tcp")
    or die "connect: $!\n";
my $hdr = "PUT /idle/t.txt HTTP/1.1\r\nHost: $host\r\n"
    . "Authorization: $auth\r\nx-amz-date: $date\r\n"
    . "x-amz-content-sha256: $hash\r\nContent-Length: 4\r\n\r\n";
syswrite($s, $hdr) or die "hdr: $!\n";
for my $b (split //, "abcd") {
    syswrite($s, $b) or die "body: $!\n";
    sleep 1;
}
my $buf = "";
alarm 20;
while (sysread($s, my $c, 1)) { $buf .= $c; last if $buf =~ /\r\n\r\n/; }
$buf =~ m{\AHTTP/1\.\d (\d+)} or die "no status: $buf\n";
print $1, "\n";
' "$HOST" "$authorization" "$amzdate" "$payloadhash") || fail "trickle body: perl"
[ "$code" = "200" ] || fail "trickle body: expected 200, got $code"

echo "ok: idle timers are since last byte; max_conns 503"
