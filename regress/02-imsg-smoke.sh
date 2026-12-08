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

# regress/02-imsg-smoke.sh - Test imsg protocol between processes
# ISC License

set -e

echo "=== Testing imsg protocol ==="

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# acl reads its credential from this file, not from code.
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_tmpdir
OBJD_LOG="$REGRESS_TMPDIR/objd.log"

# Start objd in background
OBJD_FOREGROUND=1 OBJD_LISTEN=127.0.0.1:19000 OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR=/tmp/minow_test ./parent/obj/objd >"$OBJD_LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

# Give it time to start
sleep 2

# Test basic connectivity
echo "Testing net process..."
# This is a placeholder - real test would send HTTP request
# For now just verify processes are alive
kill -0 $OBJD_PID 2>/dev/null || { echo "objd died"; exit 1; }

# Check children are running
sleep 1
CHILD_COUNT=$(pgrep -P $OBJD_PID | wc -l)
if [ "$CHILD_COUNT" -lt 3 ]; then
    echo "Expected at least 3 children, got $CHILD_COUNT"
    kill $OBJD_PID
    exit 1
fi

echo "imsg protocol: parent + $CHILD_COUNT children alive"

# Shutdown: SIGTERM, then check the log for warnings from the shutdown path.
kill $OBJD_PID 2>/dev/null
wait $OBJD_PID 2>/dev/null || true
sleep 1
cat "$OBJD_LOG"
if grep -q "Can't kill" "$OBJD_LOG"; then
    echo "FAIL: objd warned while shutting down" >&2
    exit 1
fi
if ! grep -q "Shutting down" "$OBJD_LOG"; then
    echo "FAIL: objd did not run its shutdown path" >&2
    exit 1
fi
regress_stop_pids
if command -v nc >/dev/null 2>&1 && nc -z 127.0.0.1 19000 >/dev/null 2>&1; then
    echo "FAIL: something still listening on 19000 after shutdown" >&2
    exit 1
fi

echo "imsg smoke test passed"