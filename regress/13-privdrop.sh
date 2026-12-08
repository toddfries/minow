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

# regress/13-privdrop.sh - objd privilege drop as root, as the configured
# user, and as some other user.
#
# Class of bug: a non-root objd whose configured user is itself dies in
# setgroups ("Operation not permitted"), or a non-root objd configured for
# another user starts children before refusing, or the root path stops
# dropping privileges.
#
# Runs objd from the source tree (perl parent/objd.pl). The root path runs
# only when this script is root.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf

WORK=$(mktemp -d /tmp/minow-privdrop-XXXXXX)
OBJD_PID=""
PORT=${MINOW_PORT:-19083}
HOST="127.0.0.1:$PORT"

fail() {
    echo "FAIL: $1" >&2
    [ -f "$WORK/log" ] && cat "$WORK/log" >&2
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
    regress_cleanup
    stop_objd
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

ME=$(id -un)
# A user that exists and is not us.
OTHER=""
for u in root daemon bin nobody todd; do
    if [ "$u" != "$ME" ] && id -u "$u" >/dev/null 2>&1; then
        OTHER=$u
        break
    fi
done

# 1. The decision itself, for every combination.
perl -Ilib -MObjdPriv -e '
    my @cases = (
        [0, 0, "drop"], [0, 1000, "drop"],
        [1000, 1000, "skip"], [1001, 1001, "skip"],
        [1000, 0, "fail"], [1000, 1001, "fail"],
    );
    for my $c (@cases) {
        my $got = ObjdPriv::plan($c->[0], $c->[1]);
        die "plan($c->[0], $c->[1]) = $got, want $c->[2]\n" if $got ne $c->[2];
    }
    print "plan table ok\n";
' || fail "plan table"

start_objd() {
    # start_objd USER
    : > "$WORK/log"
    OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" OBJD_USER="$1" \
        OBJD_DATA_DIR="$WORK/data" perl parent/objd.pl >"$WORK/log" 2>&1 &
    OBJD_PID=$!
    i=0
    while [ "$i" -lt 10 ]; do
        grep -q "net: listening" "$WORK/log" 2>/dev/null && return 0
        kill -0 "$OBJD_PID" 2>/dev/null || return 1
        i=$((i + 1))
        sleep 1
    done
    return 1
}

if [ "$(id -u)" -ne 0 ]; then
    # 2. Non-root, configured user is us: starts, logs the skip.
    start_objd "$ME" || fail "non-root objd as $ME did not listen"
    grep -q "objd: privilege drop skipped: not root, already running as $ME" "$WORK/log" \
        || fail "no skip message from parent"
    for c in net acl storage log; do
        grep -q "^$c: privilege drop skipped" "$WORK/log" \
            || fail "no skip message from $c"
    done
    grep -q "setgroups" "$WORK/log" && fail "setgroups error while skipping"
    kids=$(pgrep -P "$OBJD_PID" | wc -l)
    [ "$kids" -ge 4 ] || fail "expected 4 children, got $kids"
    stop_objd
    echo "non-root, same user: started"

    # 3. Non-root, configured user is someone else: refuses, no children.
    if [ -n "$OTHER" ]; then
        if start_objd "$OTHER"; then
            fail "non-root objd configured as $OTHER started"
        fi
        wait "$OBJD_PID" 2>/dev/null || true
        OBJD_PID=""
        grep -q "only root can switch users" "$WORK/log" \
            || fail "no clear refusal message"
        grep -q "Launched" "$WORK/log" && fail "children launched before refusal"
        echo "non-root, other user ($OTHER): refused before launch"
    else
        echo "non-root, other user: skipped (no other user found)"
    fi
    echo "root path: skipped (not root)"
else
    # 4. Root: drops to the configured user, in parent and children.
    TARGET=${OTHER:-root}
    start_objd "$TARGET" || fail "root objd did not listen"
    grep -q "objd: dropped privileges to $TARGET" "$WORK/log" \
        || fail "parent did not drop"
    grep -q "skipped" "$WORK/log" && fail "root path skipped the drop"
    tuid=$(id -u "$TARGET")
    for p in $OBJD_PID $(pgrep -P "$OBJD_PID"); do
        u=$(ps -o uid= -p "$p" | tr -d ' ')
        [ "$u" = "$tuid" ] || fail "pid $p runs as uid $u, want $tuid"
    done
    stop_objd
    echo "root: dropped to $TARGET"
fi

echo "13-privdrop: passed"
