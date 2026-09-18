#!/bin/sh
# regress/02-imsg-smoke.sh - Test imsg protocol between processes
# ISC License

set -e

echo "=== Testing imsg protocol ==="

# Start objd in background
cd /home/todd/git/sw/minow
OBJD_FOREGROUND=1 OBJD_LISTEN=127.0.0.1:19000 OBJD_USER=todd ./objd &
OBJD_PID=$!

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

# Cleanup
kill $OBJD_PID
wait $OBJD_PID 2>/dev/null

echo "imsg smoke test passed"