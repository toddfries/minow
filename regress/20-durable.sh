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

# regress/20-durable.sh - write ordering: fsync file, rename, fsync dir,
# then reply; on both mirror disks; for PUT, UploadPart and Complete.
#
# libstash writes one line per step to $STASH_FS_TRACE (regress hook):
#   <pid> fsync <path> | rename <from> <to> | dirsync <dir> | reply <status>
# The checker requires, within one worker's request (that pid's lines,
# up to its reply). Another worker's reply must not forget an fsync
# this worker already did:
#   - every rename source was fsynced before the rename;
#   - every rename is followed by a dirsync of the target's directory
#     before the reply;
#   - both disks of a two-disk data_dir got a rename for each PUT.
# The checker is first run on hand-made bad traces so it is known to fail.
#
# Class of bug: a 200 sent while the new directory entry is only in the
# page cache (lost on power failure), a mirror copy that skips the
# directory fsync, a rename before the data is on disk.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl rclone

PORT=${MINOW_PORT:-19092}
WORK=$(mktemp -d /tmp/minow-durable-XXXXXX)
D0="$WORK/d0"
D1="$WORK/d1"
LOG="$WORK/objd.log"
TRACE="$WORK/fs.trace"
OBJD_PID=""

fail() {
    echo "FAIL: $1" >&2
    [ -f "$TRACE" ] && { echo "---- trace ----" >&2; tail -40 "$TRACE" >&2; }
    [ -f "$LOG" ] && { echo "---- objd log ----" >&2; tail -40 "$LOG" >&2; }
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

mkdir -p "$D0" "$D1"

cat > "$WORK/check.pl" <<'CHECK'
use strict;
use warnings;
# check.pl TRACE D0 D1 MIN_REPLIES
my ($trace, $d0, $d1, $min) = @ARGV;
open my $fh, "<", $trace or die "open $trace: $!\n";
my (%synced, %pending, %renames, %catalogs, $bad, $replies, $puts);
$bad = 0; $replies = 0; $puts = 0;
sub dirof { my $p = shift; $p =~ s{/[^/]*\z}{}; $p }
while (my $l = <$fh>) {
    chomp $l;
    my ($pid, $ev, @a) = split / /, $l;
    next if !defined $pid || $pid eq "";
    if ($ev eq "fsync") {
        $synced{$pid}{$a[0]} = 1;
    } elsif ($ev eq "rename") {
        if (!$synced{$pid}{$a[0]}) {
            print "rename before fsync: $a[0]\n"; $bad++;
        }
        push @{$pending{$pid}}, $a[1];
        push @{$renames{$pid}}, $a[1];
    } elsif ($ev eq "dirsync") {
        @{$pending{$pid}} = grep { dirof($_) ne $a[0] } @{$pending{$pid} || []};
    } elsif ($ev eq "catalog") {
        push @{$catalogs{$pid}}, $a[0];
    } elsif ($ev eq "reply") {
        $replies++;
        for my $p (@{$pending{$pid} || []}) {
            print "reply $a[0] before dirsync of " . dirof($p) . "\n"; $bad++;
        }
        # a PUT of an object (not .meta, not a part) must hit both disks
        my @objs = grep { !/\.meta\z/ && !m{/\.multipart/} } @{$renames{$pid} || []};
        if (@objs) {
            $puts++;
            my $h0 = grep { index($_, "$d0/") == 0 } @objs;
            my $h1 = grep { index($_, "$d1/") == 0 } @objs;
            if (!$h0 || !$h1) {
                print "object not renamed on both disks: @objs\n"; $bad++;
            }
            my $c0 = grep { index($_, "$d0/") == 0 } @{$catalogs{$pid} || []};
            my $c1 = grep { index($_, "$d1/") == 0 } @{$catalogs{$pid} || []};
            if (!$c0 || !$c1) {
                print "catalog not synced on both disks before reply\n";
                $bad++;
            }
        }
        $pending{$pid} = [];
        $renames{$pid} = [];
        $synced{$pid} = {};
        $catalogs{$pid} = [];
    }
}
if ($replies < $min) { print "only $replies replies traced\n"; $bad++; }
print "replies=$replies puts=$puts\n";
exit($bad ? 1 : 0);
CHECK

# ---- the checker must reject bad orders ----
printf '1 fsync %s/b/t\n1 rename %s/b/t %s/b/k\n1 reply 200\n' \
    "$D0" "$D0" "$D0" > "$WORK/bad1"
printf '1 rename %s/b/t %s/b/k\n1 dirsync %s/b\n1 reply 200\n' \
    "$D0" "$D0" "$D0" > "$WORK/bad2"
printf '1 fsync %s/b/t\n1 rename %s/b/t %s/b/k\n1 reply 200\n1 dirsync %s/b\n' \
    "$D0" "$D0" "$D0" "$D0" > "$WORK/bad3"
printf '1 fsync %s/b/t\n1 rename %s/b/t %s/b/k\n1 dirsync %s/b\n1 reply 200\n' \
    "$D0" "$D0" "$D0" "$D0" > "$WORK/bad4"
for b in bad1 bad2 bad3 bad4; do
    if perl "$WORK/check.pl" "$WORK/$b" "$D0" "$D1" 1 >/dev/null; then
        fail "checker accepted $b"
    fi
done
printf '1 fsync %s/b/t\n1 catalog %s/b.db\n1 fsync %s/b/t2\n1 catalog %s/b.db\n1 rename %s/b/t %s/b/k\n1 dirsync %s/b\n1 rename %s/b/t2 %s/b/k\n1 dirsync %s/b\n1 reply 200\n' \
    "$D0" "$D0" "$D1" "$D1" "$D0" "$D0" "$D0" "$D1" "$D1" "$D1" > "$WORK/good"
perl "$WORK/check.pl" "$WORK/good" "$D0" "$D1" 1 >/dev/null ||
    fail "checker rejected a good trace"
echo "ok: order checker rejects missing/late dirsync, unsynced rename, one disk"

# ---- objd on two disks with the trace hook ----
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || OBJD="perl $ROOT/parent/objd.pl"
# shellcheck disable=SC2086
env OBJD_FOREGROUND=1 OBJD_LISTEN="127.0.0.1:$PORT" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$D0:$D1" \
    STASH_FS_TRACE="$TRACE" $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID
i=0
while [ "$i" -lt 100 ]; do
    grep -q "net: listening" "$LOG" 2>/dev/null && break
    kill -0 "$OBJD_PID" 2>/dev/null || fail "objd exited"
    i=$((i + 1)); sleep 0.1
done
grep -q "net: listening" "$LOG" || fail "objd did not listen"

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
R="rclone --config $RC --s3-upload-cutoff 5M --s3-chunk-size 5M --low-level-retries 1 --retries 1"

$R mkdir m:dur || fail "mkdir"
echo hello > "$WORK/small"
dd if=/dev/urandom of="$WORK/big" bs=1048576 count=11 2>/dev/null
for k in a b c d e f; do
    $R copyto "$WORK/small" "m:dur/$k" || fail "put $k"
done
$R copyto "$WORK/big" m:dur/sub/big || fail "multipart put"
$R copyto m:dur/sub/big "$WORK/big.out" || fail "get big"
cmp "$WORK/big" "$WORK/big.out" || fail "big object differs"
grep -q "/.multipart/" "$TRACE" || fail "no UploadPart in trace (multipart not used?)"

perl "$WORK/check.pl" "$TRACE" "$D0" "$D1" 8 || fail "write order"
echo "ok: PUT, UploadPart and Complete: fsync file, rename, fsync dir, reply (both disks)"
echo "20-durable passed"
