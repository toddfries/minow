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

# regress/11-minowctl.sh - objctl key gen, offline.
# The live key commands are regress/30-objctl.sh.
# key gen does not open a socket and does not write a conf file.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CTL="$ROOT/objctl-dir/objctl.pl"
. "$ROOT/regress/common.sh"
WORK=$(mktemp -d /tmp/minow-objctl-keygen-XXXXXX)
trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

# 1. key gen prints one credential line and writes no file.
perl "$CTL" key gen >"$WORK/o" 2>"$WORK/e" || fail "key gen"
[ "$(grep -c '^credential=' "$WORK/o")" = 1 ] || fail "key gen output"
grep -q '^credential=[A-Z0-9]\{20\}:[A-Za-z0-9/+]\{40\}$' "$WORK/o" \
    || fail "key gen format"
[ ! -e "$WORK/minow.conf" ] || fail "key gen wrote a conf"

# 2. Unknown command is a usage error.
if perl "$CTL" bogus >"$WORK/o" 2>"$WORK/e"; then
    fail "unknown command accepted"
fi

# 3. Line counting is portable: regress_count_lines ignores the leading
# blanks OpenBSD wc prints, and numeric tests (-ge/-lt) tolerate them.
printf 'a\nb\n' > "$WORK/two"
regress_expect_lines "$WORK/two" 2 "count helper on two lines"
: > "$WORK/none"
regress_expect_lines "$WORK/none" 0 "count helper on empty file"
_padded="      2"
[ "$_padded" -ge 2 ] || fail "numeric test does not tolerate padded wc output"
if [ "$_padded" = 2 ]; then
    fail "padded string unexpectedly equal to 2"
fi
if (regress_expect_lines "$WORK/two" 3 "negative check") 2>"$WORK/neg"; then
    fail "regress_expect_lines passed a wrong count"
fi
grep -q "expected 3 lines, got 2" "$WORK/neg" || fail "no expected/actual in failure"

echo "11-minowctl: passed"
