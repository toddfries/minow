#!/bin/sh
# regress/00-build.sh - Build test
# ISC License

set -e

echo "=== Testing build ==="

# Clean build
make clean >/dev/null 2>&1
make >/dev/null 2>&1

# Check binaries exist
test -x objd
test -x stashctl
test -f libstash/libstash.a

echo "Build test passed"