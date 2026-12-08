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

# regress/19-connlog.sh - connection logging (pass 8D).
#
# Approved stderr format (values illustrative):
#   net: 3f9c2a71d04e88b1 connect from 203.0.113.7:51544
#   net: 3f9c2a71d04e88b1.1 GET brp/archive/a.tar clen=0
#   acl: 3f9c2a71d04e88b1.1 allow ak=AKBRP01
#   storage: 3f9c2a71d04e88b1.1 GET brp/archive/a.tar 200 bytes=73400320 ms=812
#   acl: 3f9c2a71d04e88b1.2 deny missing authorization PUT /brp/x ak=-
#   net: 3f9c2a71d04e88b1 close requests=3 ms=1290
#
# Checks: base-62 rollovers (.9 -> .a, .z -> .A, .Z -> .10, .ZZ -> .100);
# one keep-alive connection with connect, .1, .2, .3 and close on the same
# id; two connections get different random ids (and ids are not a counter);
# deny lines for header-auth and presigned requests, with no signature or
# secret anywhere in stderr; newline/control bytes in a path cannot forge a
# log line; startup lines unchanged.
#
# Class of bug: a counter used as the connection id, a request number that
# is decimal or rolls over in the wrong order, ids mixed between
# connections, a presigned signature or a secret written to the log, a
# client that injects log lines through the path.
#
# Environment overrides:
#   OBJD_USER    service user (default: the invoking user, id -un)
#   MINOW_OBJD   objd command (default parent/obj/objd, else perl parent/objd.pl)
#   MINOW_WRAP   prefix command, e.g. "fakeroot"

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl curl

PORT=${MINOW_PORT:-19090}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-connlog-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
OBJD_PID=""
SIGN="$ROOT/regress/sigv4-sign.pl"

fail() {
    echo "FAIL: $1" >&2
    if [ -f "$LOG" ]; then
        echo "---- objd log ----" >&2
        tail -60 "$LOG" >&2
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

mkdir -p "$DATA"

# ---- base-62 unit test ----
perl -Ilib -MStash -e '
    my @cases = (
        [1, "1"], [9, "9"], [10, "a"], [35, "z"], [36, "A"], [61, "Z"],
        [62, "10"], [63, "11"], [3843, "ZZ"], [3844, "100"],
        [238327, "ZZZ"], [238328, "1000"], [0, "0"],
    );
    my $bad = 0;
    for my $c (@cases) {
        my $got = Stash::base62($c->[0]);
        if ($got ne $c->[1]) {
            print STDERR "base62($c->[0]) = $got, want $c->[1]\n";
            $bad++;
        }
    }
    # every value from 1 to 4000 is distinct and the order is stable
    my %seen;
    for my $n (1 .. 4000) {
        my $s = Stash::base62($n);
        $bad++ if $seen{$s}++;
    }
    exit($bad ? 1 : 0);
' || fail "base-62 encoder"
echo "ok: base-62 rollovers .9->.a .z->.A .Z->.10 .ZZ->.100"

# random ids: 16 hex digits, all different in 200 draws
perl -Ilib -MStash -e '
    my %seen;
    for (1 .. 200) {
        my $id = Stash::conn_id();
        exit 1 if $id !~ /\A[0-9a-f]{16}\z/;
        exit 1 if $seen{$id}++;
    }
' || fail "Stash::conn_id is not 16 hex digits or repeats"
echo "ok: Stash::conn_id gives distinct 16-hex-digit ids"

# ---- objd ----
if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

ready=0
i=0
while [ "$i" -lt 100 ]; do
    grep -q "net: listening" "$LOG" 2>/dev/null && { ready=1; break; }
    kill -0 "$OBJD_PID" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.1
done
[ "$ready" -eq 1 ] || fail "objd did not listen"

# startup lines unchanged
grep -q "^objd .* starting$" "$LOG" || fail "missing 'objd ... starting'"
grep -q "^Listen: $HOST$" "$LOG" || fail "missing 'Listen:' line"
grep -q "^storage: started, data_dir=" "$LOG" || fail "missing storage started"
grep -q "^acl: started$" "$LOG" || fail "missing acl started"
grep -q "^log: started$" "$LOG" || fail "missing log started"
echo "ok: startup lines unchanged"

# signed request headers for GET /b/k, PUT, etc. via the signer
sign() {
    # sign METHOD PATH [QUERY]
    eval "$(SIGN_QUERY="${3:-}" perl "$SIGN" "$1" "$2" "$HOST")"
}

# Keep-alive session: a perl client on one TCP connection sends three
# signed requests (GET /, PUT object, GET object) and closes.
cat > "$WORK/client.pl" <<'CLIENT'
use strict;
use warnings;
use IO::Socket::INET;
my ($host, $port, $auth, $date, $ph, $mode) = @ARGV;
my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port,
    Proto => "tcp") or die "connect: $!";
sub rd_resp {
    my $h = "";
    while ($h !~ /\r\n\r\n\z/) {
        my $n = sysread($s, my $b, 1);
        return "" if !defined $n || $n == 0;
        $h .= $b;
    }
    my ($cl) = $h =~ /\r\nContent-Length:\s*(\d+)/i;
    $cl ||= 0;
    my $got = 0;
    while ($got < $cl) {
        my $n = sysread($s, my $b, $cl - $got);
        last if !defined $n || $n == 0;
        $got += $n;
    }
    return $h;
}
my @reqs;
if ($mode eq "three") {
    @reqs = (
        "GET / HTTP/1.1\r\nHost: $host:$port\r\nAuthorization: $auth\r\nx-amz-date: $date\r\nx-amz-content-sha256: $ph\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: $host:$port\r\nAuthorization: $auth\r\nConnection: keep-alive\r\nx-amz-date: $date\r\nx-amz-content-sha256: $ph\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: $host:$port\r\nAuthorization: $auth\r\nx-amz-date: $date\r\nx-amz-content-sha256: $ph\r\n\r\n",
    );
} else {
    @reqs = (
        "GET / HTTP/1.1\r\nHost: $host:$port\r\nAuthorization: $auth\r\nx-amz-date: $date\r\nx-amz-content-sha256: $ph\r\n\r\n",
    );
}
my $i = 0;
for my $r (@reqs) {
    $i++;
    print $s $r;
    my $resp = rd_resp();
    my ($st) = $resp =~ /\AHTTP\/1\.[01] (\d{3})/;
    print "resp$i=", ($st // "none"), "\n";
    print "conn$i=", ($resp =~ /\r\nConnection:\s*close/i ? "close" : "none"), "\n";
}
close $s;
CLIENT

sign GET /
perl "$WORK/client.pl" 127.0.0.1 "$PORT" "$authorization" "$amzdate" "$payloadhash" three > "$WORK/cli.out" || fail "client"
grep -q "resp1=200" "$WORK/cli.out" || fail "keep-alive request 1: $(tr '\n' ' ' < "$WORK/cli.out")"
grep -q "resp2=200" "$WORK/cli.out" || fail "keep-alive request 2: $(tr '\n' ' ' < "$WORK/cli.out")"
grep -q "resp3=200" "$WORK/cli.out" || fail "keep-alive request 3: $(tr '\n' ' ' < "$WORK/cli.out")"
grep -q "conn1=none" "$WORK/cli.out" || fail "response 1 says Connection: close on a keep-alive request"
sleep 1

# the connection id of the first keep-alive session
id1=$(sed -n 's/^net: \([0-9a-f]\{16\}\) connect from .*/\1/p' "$LOG" | head -1)
[ -n "$id1" ] || fail "no 'net: <id> connect from' line"
for n in 1 2 3; do
    grep -q "^net: $id1\.$n GET / clen=0$" "$LOG" || fail "missing 'net: $id1.$n GET / clen=0'"
    grep -q "^acl: $id1\.$n allow ak=minow$" "$LOG" || fail "missing 'acl: $id1.$n allow ak=minow'"
    grep -q "^storage: $id1\.$n GET / 200 bytes=[0-9][0-9]* ms=[0-9][0-9]*$" "$LOG" \
        || fail "missing storage line for $id1.$n"
done
grep -q "^net: $id1 close requests=3 ms=[0-9][0-9]*$" "$LOG" \
    || fail "missing 'net: $id1 close requests=3 ms=...'"
echo "ok: one keep-alive connection: connect, .1, .2, .3 and close share id $id1"

# order of the lines of that connection
grep -E "^(net|acl|storage): $id1[ .]" "$LOG" | sed 's/^/  /' > "$WORK/seq.txt"
cat "$WORK/seq.txt"

# second connection: different id
perl "$WORK/client.pl" 127.0.0.1 "$PORT" "$authorization" "$amzdate" "$payloadhash" one > "$WORK/cli2.out" || fail "client 2"
sleep 1
nid=$(grep -c "^net: [0-9a-f]\{16\} connect from " "$LOG")
[ "$nid" -eq 2 ] || fail "expected 2 connect lines, got $nid"
id2=$(sed -n 's/^net: \([0-9a-f]\{16\}\) connect from .*/\1/p' "$LOG" | sed -n 2p)
[ "$id1" != "$id2" ] || fail "two connections share id $id1"
echo "ok: two connections have different ids ($id1, $id2)"

# ids are not a counter: the numeric difference of two ids is not small
perl -e 'my ($a, $b) = @ARGV; my $d = abs(hex($a) - hex($b)); exit($d > 1000 ? 0 : 1)' "$id1" "$id2" \
    || fail "connection ids $id1 and $id2 are suspiciously close (counter?)"
echo "ok: ids are not consecutive"

# ---- deny lines ----
# unsigned (no Authorization header)
code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" -X PUT --data-binary x "http://$HOST/brp/x") || true
[ "$code" = "403" ] || fail "unsigned PUT: $code"
# presigned-style query: signature and credential in the query string
SIGHEX=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef
code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" \
    "http://$HOST/brp/x?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKPRE%2F20261207%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=$SIGHEX") || true
[ "$code" = "403" ] || fail "presigned-style GET: $code"
# header auth with a bad signature, known key
sign GET /brp/x
bad=$(echo "$authorization" | sed 's/Signature=.*/Signature=0000000000000000000000000000000000000000000000000000000000000000/')
code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" -H "Authorization: $bad" \
    -H "x-amz-date: $amzdate" -H "x-amz-content-sha256: $payloadhash" "http://$HOST/brp/x") || true
[ "$code" = "403" ] || fail "bad signature GET: $code"
sleep 1
grep -q "^acl: [0-9a-f]\{16\}\.1 deny missing authorization PUT /brp/x ak=-$" "$LOG" \
    || fail "missing deny line for unsigned PUT"
grep -q "^acl: [0-9a-f]\{16\}\.1 deny missing authorization GET /brp/x ak=AKPRE$" "$LOG" \
    || fail "missing deny line with ak=AKPRE for presigned-style request"
grep -q "^acl: [0-9a-f]\{16\}\.1 deny signature GET /brp/x ak=minow$" "$LOG" \
    || fail "missing deny line for bad signature"
echo "ok: deny lines carry method, /path and ak="

# no signature or secret anywhere in stderr
if grep -q "$SIGHEX" "$LOG"; then fail "presigned signature appears in the log"; fi
if grep -qi "X-Amz-Signature" "$LOG"; then fail "X-Amz-Signature appears in the log"; fi
if grep -q "Signature=" "$LOG"; then fail "Signature= appears in the log"; fi
secret=$(sed -n 's/^[[:space:]]*credential[[:space:]]*=[^:]*://p' "$OBJD_CONF" | head -1)
if [ -n "$secret" ] && grep -qF "$secret" "$LOG"; then fail "the secret appears in the log"; fi
if grep -q "X-Amz-Credential" "$LOG"; then fail "presigned query appears in the log"; fi
echo "ok: no signature, presigned query or secret in stderr"

# ---- log injection: control bytes in the path ----
code=$(curl -sS -m 5 -o /dev/null -w "%{http_code}" --path-as-is \
    "http://$HOST/brp/a%0Aacl:%20forged%20line" ) || true
sleep 1
if grep -q "forged line" "$LOG" && grep -q "^acl: forged line" "$LOG"; then
    fail "a newline in the path forged a log line"
fi
if grep -q "$(printf '\r')" "$LOG"; then fail "carriage return in log"; fi
echo "ok: control bytes in a path cannot forge a log line (status $code)"

echo "PASS: 19-connlog"
