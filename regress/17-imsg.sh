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

# regress/17-imsg.sh - imsg(3) framing between objd processes.
#
# Part 1 forks the shape by hand: a parent and one exec'd child on one
# AF_UNIX socketpair, both on Stash::Imsg. The parent sends one typed
# MSG_REQUEST carrying one fd (a pipe) and the reserved header (64-bit
# connection id, peer address/port); the child writes through the fd,
# answers MSG_ACK and exits on MSG_SHUTDOWN. pgrep -xf must find the
# child's title. Oversized (> STASH_IMSG_MAX) and type 0 composes must fail.
#
# Part 2 runs objd: all five pgrep -xf titles, an unsigned GET answered
# 403 (net -> parent -> acl -> parent -> net) and a signed ListBuckets
# answered 200 (client fd net -> parent -> storage).
#
# Class of bug: lost or merged messages, an fd not passed or closed early,
# a 64-bit field truncated, oversized payloads accepted, or a child that
# keeps "perl ..." as its title.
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
regress_need perl pgrep curl

PORT=${MINOW_PORT:-19088}
HOST="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/minow-imsg-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
OBJD_PID=""
SIGN="$ROOT/regress/sigv4-sign.pl"

fail() {
    echo "FAIL: $1" >&2
    if [ -f "$LOG" ]; then
        echo "---- objd log ----" >&2
        tail -40 "$LOG" >&2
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

# ---- part 1: hand-forked shape ----
cat > "$WORK/child.pl" <<'CHILD'
use strict;
use warnings;
use lib "lib";
use POSIX ();
use Stash;
Stash::set_title("objd17", "child");
my $ib = Stash::Imsg->new(0) or POSIX::_exit(2);
my ($t, $d, $fd) = $ib->recv;
POSIX::_exit(3) if !defined $t || $t != Stash::MSG_REQUEST || $fd < 0;
my ($id, $addr, $port, $rest) = Stash::req_unpack($d);
POSIX::_exit(4) if !defined $rest;
my $line = "fd-ok id=$id addr=$addr port=$port rest=" .
    join("|", split(/\0/, $rest)) . "\n";
POSIX::write($fd, $line, length($line)) == length($line) or POSIX::_exit(5);
POSIX::close($fd);
$ib->send(Stash::MSG_ACK, "1\0OK") == 1 or POSIX::_exit(6);
($t) = $ib->recv;
POSIX::_exit(defined $t && $t == Stash::MSG_SHUTDOWN ? 0 : 7);
CHILD

cat > "$WORK/shape.pl" <<'SHAPE'
use strict;
use warnings;
use lib "lib";
use POSIX ();
use Socket qw(AF_UNIX SOCK_STREAM);
use Fcntl qw(F_SETFD);
use Stash;
$| = 1;
my $child_script = shift;
socketpair(my $ps, my $cs, AF_UNIX, SOCK_STREAM, 0) or die "socketpair: $!";
my $pid = fork() // die "fork: $!";
if ($pid == 0) {
    open STDIN, "<&", $cs or POSIX::_exit(1);
    fcntl(STDIN, F_SETFD, 0);
    close $cs;
    close $ps;
    exec($^X, $child_script) or POSIX::_exit(1);
}
close $cs;
my $ib = Stash::Imsg->new(fileno($ps)) or die "imsgbuf_init: $!";

# Oversized and type 0 must be refused before anything is sent.
my $big = "x" x 1114113;    # one byte over the STASH_IMSG_MAX payload cap
die "oversized compose accepted\n" if $ib->compose(Stash::MSG_ACK, $big, -1) == 1;
die "type 0 compose accepted\n" if $ib->compose(0, "", -1) == 1;

# Wait for the child's title.
my $seen = 0;
for (1 .. 50) {
    my $out = `pgrep -xf "objd17: child" 2>/dev/null`;
    if (grep { $_ == $pid } split /\s+/, $out) { $seen = 1; last; }
    select(undef, undef, undef, 0.1);
}
die "pgrep -xf \"objd17: child\" did not find pid $pid\n" if !$seen;
print "ok: pgrep -xf \"objd17: child\" is pid $pid\n";

pipe(my $r, my $w) or die "pipe: $!";
my $id = 1099511627781;    # 2^40 + 5: needs all 64 bits
my $msg = Stash::req_pack($id, "2001:db8::1", 65000, "GET\0b\0k\0000");
$ib->send(Stash::MSG_REQUEST, $msg, fileno($w)) == 1 or die "send: $!";
close $w;    # compose dup'd it; the child's copy is the only writer left
my $line = <$r>;
die "no line through the passed fd\n" if !defined $line;
chomp $line;
# The connection id travels as 8 bytes and comes back as 16 hex digits.
my $idhex = sprintf("%016x", $id);
my $want = "fd-ok id=$idhex addr=2001:db8::1 port=65000 rest=GET|b|k|0";
die "fd line '$line', want '$want'\n" if $line ne $want;
print "ok: one MSG_REQUEST with one fd; reserved fields round-trip\n";
my ($t, $d) = $ib->recv;
die "want MSG_ACK, got " . ($t // "EOF") . "\n"
    if !defined $t || $t != Stash::MSG_ACK || $d ne "1\0OK";
print "ok: MSG_ACK back\n";
$ib->send(Stash::MSG_SHUTDOWN, "", -1) == 1 or die "send shutdown: $!";
waitpid($pid, 0);
die "child exit " . ($? >> 8) . "\n" if $? != 0;
print "ok: child exited 0 on MSG_SHUTDOWN\n";
SHAPE

perl "$WORK/shape.pl" "$WORK/child.pl" || fail "hand-forked imsg shape"

# ---- part 2: objd ----
if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_FOREGROUND=1 OBJD_STORAGE_WORKERS=2 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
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
sleep 1

mine="$OBJD_PID $(pgrep -P "$OBJD_PID" 2>/dev/null || true)"
for role in parent net acl storage log; do
    want="objd: $role"
    # OBJD_STORAGE_WORKERS=2: two storage workers, one of each other role
    expect=1
    [ "$role" = storage ] && expect=2
    n=0
    for p in $(pgrep -xf "$want" 2>/dev/null || true); do
        for m in $mine; do
            [ "$p" = "$m" ] && n=$((n + 1))
        done
    done
    [ "$n" -eq "$expect" ] || fail "pgrep -xf \"$want\": $n of our processes, want $expect"
    echo "ok: pgrep -xf \"$want\""
done

code=$(curl -sS -m 5 --http1.1 -o /dev/null -w "%{http_code}" \
    "http://$HOST/") || fail "unsigned curl failed"
[ "$code" = "403" ] || fail "unsigned GET /: $code, want 403"
echo "ok: unsigned GET / is 403 (AUTH_REQ/AUTH_REPLY)"

eval "$(perl "$SIGN" GET / "$HOST")"
code=$(curl -sS -m 5 --http1.1 -o "$WORK/out" -w "%{http_code}" \
    -H "Authorization: $authorization" -H "x-amz-date: $amzdate" \
    -H "x-amz-content-sha256: $payloadhash" "http://$HOST/") \
    || fail "signed curl failed"
[ "$code" = "200" ] || fail "signed GET /: $code, want 200"
grep -q "ListAllMyBucketsResult" "$WORK/out" || fail "ListBuckets body"
echo "ok: signed ListBuckets is 200 (MSG_REQUEST + client fd to storage)"

echo "PASS: 17-imsg"
