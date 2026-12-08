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

# regress/03-rclone-basic.sh - rclone basic operations
# ISC License

set -e

echo "=== Testing rclone basic operations ==="

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
# acl reads its credential from this file, not from code.
. "$ROOT/regress/common.sh"
regress_conf   # 0600 temp copy of regress/minow.conf
regress_need rclone

rm -rf /tmp/minow_test /tmp/testdata /tmp/hello.out
mkdir -p /tmp/minow_test

# Start objd in background
OBJD_FOREGROUND=1 OBJD_LISTEN=127.0.0.1:19001 OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR=/tmp/minow_test ./parent/obj/objd &
OBJD_PID=$!
regress_track_pid $OBJD_PID

# Give it time to start
sleep 2

# Create rclone config
cat > /tmp/rclone.conf << 'EOF'
[minow]
type = s3
provider = Other
env_auth = false
access_key_id = minow
secret_access_key = change-me
endpoint = http://127.0.0.1:19001
force_path_style = true
acl = private
EOF

# Create test data
mkdir -p /tmp/testdata
echo "hello world" > /tmp/testdata/hello.txt
echo "test content" > /tmp/testdata/test.bin
dd if=/dev/zero of=/tmp/testdata/4k.bin bs=4096 count=1 2>/dev/null

# Test rclone mkdir
rclone --config /tmp/rclone.conf mkdir minow:regress

# Test rclone copy
rclone --config /tmp/rclone.conf copy /tmp/testdata/hello.txt minow:regress/

# Test rclone copy back. copyto names the file; copy would make a directory.
rm -rf /tmp/hello.out
rclone --config /tmp/rclone.conf copyto minow:regress/hello.txt /tmp/hello.out

# Verify content
cmp /tmp/testdata/hello.txt /tmp/hello.out

# Test rclone ls
rclone --config /tmp/rclone.conf ls minow:regress

# Test rclone lsjson
rclone --config /tmp/rclone.conf lsjson minow:regress

# Test rclone deletefile
rclone --config /tmp/rclone.conf deletefile minow:regress/hello.txt

# Cleanup
kill $OBJD_PID 2>/dev/null
wait $OBJD_PID 2>/dev/null || true
rm -rf /tmp/minow_test /tmp/testdata /tmp/hello.out /tmp/rclone.conf

echo "rclone basic operations passed"