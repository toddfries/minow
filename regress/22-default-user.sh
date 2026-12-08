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

# regress/22-default-user.sh - the service user defaults to _stash.
#
# The user comes from the environment (OBJD_USER) or the configuration;
# with nothing set it is _stash, in objd and in every child's fallback,
# and the manuals say so. No personal user name is a default anywhere in
# the source: the only "todd" words left are the author address and
# paths on the development hosts.
#
# Class of bug: a developer's login hardcoded as the default user.

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_tmpdir
regress_install_trap
regress_need perl

fail() { echo "FAIL: $1" >&2; exit 1; }

# 1. objd with no OBJD_USER: "User: _stash". A bad listen address makes
#    it stop during startup even where _stash exists and we are root.
out="$REGRESS_TMPDIR/out"
rc=0
(unset OBJD_USER; env OBJD_FOREGROUND=1 OBJD_LISTEN=not-an-address \
    OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/none" \
    OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
grep -q "^User: _stash$" "$out" || { cat "$out" >&2; fail "objd default user is not _stash"; }
[ "$rc" -ne 0 ] || fail "objd with a bad listen address exited 0"
echo "ok: objd with OBJD_USER unset uses _stash"

# 2. Every child falls back to _stash when the config has no user=.
for c in net acl storage log; do
    d=$(sed -n 's/.*\$cfg{user} \/\/ "\([^"]*\)".*/\1/p' "$c/$c.pl")
    [ "$d" = "_stash" ] || fail "$c/$c.pl falls back to user '$d', want _stash"
done
echo "ok: net, acl, storage, log fall back to _stash"

# 3. The manuals.
for m in parent/objd.8 parent/minow.conf.5; do
    awk '/^\.It (Ev OBJD_USER|Ic user)/ { f = 1; next }
        f && /^Default:/ { print; exit }' "$m" > "$REGRESS_TMPDIR/d"
    grep -q "^Default: _stash$" "$REGRESS_TMPDIR/d" \
        || fail "$m: user default is '$(cat "$REGRESS_TMPDIR/d")', want _stash"
done
echo "ok: objd.8 and minow.conf.5 say the default user is _stash"

# 4. No "todd" word in the source except the author address and paths
#    on the development hosts (/home/todd/...). This script is skipped.
find . -name .git -prune -o -name obj -prune -o \
    -name 22-default-user.sh -prune -o -type f \( \
    -name '*.pl' -o -name '*.pm' -o -name '*.c' -o -name '*.h' -o \
    -name '*.xs' -o -name '*.sh' -o -name '*.[1-9]' -o -name '*.md' -o \
    -name '*.conf' -o -name 'Makefile*' -o -path './etc/*' \) -print |
    xargs grep -nw todd 2>/dev/null |
    grep -v 'todd@fries\.net' | grep -v '/home/todd' > "$REGRESS_TMPDIR/hits" || true
if [ -s "$REGRESS_TMPDIR/hits" ]; then
    cat "$REGRESS_TMPDIR/hits" >&2
    fail "a 'todd' user name is still in the source"
fi
echo "ok: no 'todd' user name in the source (author address and /home/todd paths excepted)"
echo "22-default-user passed"
