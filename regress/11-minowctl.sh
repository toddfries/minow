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

# regress/11-minowctl.sh - minowctl keygen/list against a temp conf.
# Never touches /etc/minow.conf.
#
# Class of bug: a secret leaks through list or stderr, --add loses existing
# lines or concurrent additions, the conf ends up readable by others, or a
# symlinked conf is followed.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CTL="$ROOT/minowctl-dir/minowctl.pl"
. "$ROOT/regress/common.sh"
WORK=$(mktemp -d /tmp/minow-minowctl-XXXXXX)
trap 'chmod -R u+rwx "$WORK" 2>/dev/null; rm -rf "$WORK"' EXIT

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

mode_of() {
    stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

# Secrets of every credential= line in a conf, for leak checks.
secrets_of() {
    sed -n 's/^[[:space:]]*credential[[:space:]]*=[^:]*://p' "$1"
}

no_secret_in() {
    # no_secret_in CONF FILE...: none of CONF's secrets appears in FILEs.
    # No pipeline, so the exit status of the loop is checked.
    _c=$1
    shift
    secrets_of "$_c" > "$WORK/secrets"
    while IFS= read -r s; do
        [ -n "$s" ] || continue
        for f in "$@"; do
            if grep -qF -- "$s" "$f"; then
                fail "a secret from $_c is in $f"
            fi
        done
    done < "$WORK/secrets"
    rm -f "$WORK/secrets"
}

C="$WORK/minow.conf"

# 1. list on a missing conf fails and creates nothing.
if perl "$CTL" list --conf "$C" >"$WORK/o" 2>"$WORK/e"; then
    fail "list on missing conf succeeded"
fi
[ ! -e "$C" ] || fail "list created the conf"

# 2. keygen without --add prints one credential line and writes no file.
perl "$CTL" keygen --conf "$C" >"$WORK/o" 2>"$WORK/e" || fail "keygen"
[ "$(grep -c '^credential=' "$WORK/o")" = 1 ] || fail "keygen output"
grep -q '^credential=[A-Z0-9]\{20\}:[A-Za-z0-9/+]\{40\}$' "$WORK/o" \
    || fail "keygen format"
[ ! -e "$C" ] || fail "keygen without --add wrote the conf"

# 3. --add creates the conf 0600 and keeps earlier content (no final newline).
printf '# header\ncredential=OLDKEY:oldsecret-value' > "$C"
chmod 644 "$C"
perl "$CTL" keygen --add --conf "$C" >"$WORK/o" 2>"$WORK/e" || fail "keygen --add"
[ "$(mode_of "$C")" = 600 ] || fail "--add left mode $(mode_of "$C")"
[ "$(sed -n 1p "$C")" = "# header" ] || fail "comment lost"
[ "$(sed -n 2p "$C")" = "credential=OLDKEY:oldsecret-value" ] \
    || fail "existing credential changed or glued to the new line"
[ "$(grep -c '^credential=' "$C")" = 2 ] || fail "expected 2 credentials"
no_secret_in "$C" "$WORK/e"

# 4. list shows access keys only.
perl "$CTL" list --conf "$C" >"$WORK/o" 2>"$WORK/e" || fail "list"
[ "$(sed -n 1p "$WORK/o")" = OLDKEY ] || fail "list order"
regress_expect_lines "$WORK/o" 2 "list count"
no_secret_in "$C" "$WORK/o" "$WORK/e"

# 5. Symlinked conf is refused by --add and list; the target is unchanged.
ln -s "$C" "$WORK/link.conf"
cp "$C" "$WORK/before"
if perl "$CTL" keygen --add --conf "$WORK/link.conf" >"$WORK/o" 2>"$WORK/e"; then
    fail "--add followed a symlink"
fi
if perl "$CTL" list --conf "$WORK/link.conf" >"$WORK/o" 2>"$WORK/e"; then
    fail "list followed a symlink"
fi
cmp -s "$C" "$WORK/before" || fail "symlink target changed"
[ -L "$WORK/link.conf" ] || fail "symlink replaced"

# 6. OBJD_CONF is honoured, and /etc is never the target here.
OBJD_CONF="$C" perl "$CTL" list >"$WORK/o" 2>"$WORK/e" || fail "OBJD_CONF list"
regress_expect_lines "$WORK/o" 2 "OBJD_CONF list count"

# 7. Concurrent --add runs do not lose each other's credential.
P="$WORK/parallel.conf"
i=0
while [ "$i" -lt 6 ]; do
    perl "$CTL" keygen --add --conf "$P" >/dev/null 2>&1 &
    i=$((i + 1))
done
wait
[ "$(grep -c '^credential=' "$P")" = 6 ] || fail "parallel --add lost a line"
sed 's/:.*//' "$P" | sort | uniq -d > "$WORK/dup"
regress_expect_lines "$WORK/dup" 0 "duplicate key"
[ "$(mode_of "$P")" = 600 ] || fail "parallel mode $(mode_of "$P")"

# 8. No temp files left behind.
if ls -a "$WORK" | grep -q '\.minowctl\.'; then
    fail "temp file left behind"
fi

# 9. --add is refused for list; unknown command is a usage error.
if perl "$CTL" list --add --conf "$C" >/dev/null 2>&1; then
    fail "list --add accepted"
fi
if perl "$CTL" bogus --conf "$C" >/dev/null 2>&1; then
    fail "unknown command accepted"
fi

# 10. Line counting is portable: regress_count_lines ignores the leading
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
