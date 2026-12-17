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


# 5. Precedence (Todd): configuration file, overridden by the
#    environment (OBJD_USER), overridden by the command line once -u is
#    wired up (proposed, awaiting Todd's OK).
ME=$(id -un)
printf 'credential=minow:change-me\nuser = %s\n' "$ME" > "$REGRESS_TMPDIR/conf-user"
chmod 600 "$REGRESS_TMPDIR/conf-user"
user_line() {
    # user_line OUT: the user objd reports
    sed -n 's/^User: //p' "$1" | head -1
}
rc=0
(unset OBJD_USER; env OBJD_FOREGROUND=1 OBJD_LISTEN=not-an-address \
    OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/conf-user" \
    OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
[ "$(user_line "$out")" = "$ME" ] || { cat "$out" >&2; fail "user= in the conf: got '$(user_line "$out")', want $ME"; }
echo "ok: user= in the configuration file is used when OBJD_USER is unset"

rc=0
(env OBJD_USER=envuser OBJD_FOREGROUND=1 OBJD_LISTEN=not-an-address \
    OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/conf-user" \
    OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
[ "$(user_line "$out")" = "envuser" ] || { cat "$out" >&2; fail "OBJD_USER over user=: got '$(user_line "$out")', want envuser"; }
echo "ok: OBJD_USER overrides user= in the configuration file"

# An empty OBJD_USER does not override the configuration file.
rc=0
(env OBJD_USER= OBJD_FOREGROUND=1 OBJD_LISTEN=not-an-address \
    OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/conf-user" \
    OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
[ "$(user_line "$out")" = "$ME" ] || { cat "$out" >&2; fail "empty OBJD_USER: got '$(user_line "$out")', want $ME"; }
echo "ok: an empty OBJD_USER leaves user= in effect"

# listen, data_dir, and foreground come from the file. The environment
# still wins when it is set.
DD="$REGRESS_TMPDIR/fromconf"
mkdir -p "$DD"
printf 'credential=minow:change-me\nuser = %s\nlisten = "[::1]:19022"\ndata_dir = %s\nforeground = 1\n' \
    "$ME" "$DD" > "$REGRESS_TMPDIR/conf-run"
chmod 600 "$REGRESS_TMPDIR/conf-run"
set +m
rc=0
(unset OBJD_USER OBJD_LISTEN OBJD_DATA_DIR OBJD_FOREGROUND
 env OBJD_CONF="$REGRESS_TMPDIR/conf-run" OBJD_STARTUP_TIMEOUT=8 \
    perl parent/objd.pl) >"$out" 2>&1 &
_pid=$!
i=0
while [ "$i" -lt 40 ]; do
    grep -q "net: listening on \\[::1\\]:19022" "$out" 2>/dev/null && break
    kill -0 "$_pid" 2>/dev/null || break
    i=$((i + 1))
    sleep 0.25
done
_stop() {
    _kids=$(pgrep -P "$_pid" 2>/dev/null || true)
    kill -9 "$_pid" $_kids 2>/dev/null || true
    wait "$_pid" 2>/dev/null || true
}
grep -q "^Listen: \\[::1\\]:19022$" "$out" || { _stop; cat "$out" >&2; fail "listen= not used"; }
grep -q "^Data dir: $DD\$" "$out" || { _stop; cat "$out" >&2; fail "data_dir= not used"; }
grep -q "net: listening on \\[::1\\]:19022" "$out" || { _stop; cat "$out" >&2; fail "foreground=1 did not keep net's log"; }
grep -q 'bad OBJD_LISTEN' "$out" && { _stop; cat "$out" >&2; fail "quotes stayed on listen="; }
_stop
echo "ok: listen, data_dir, and foreground come from the configuration file"

rc=0
(unset OBJD_USER
 env OBJD_FOREGROUND=1 OBJD_LISTEN=not-an-address \
    OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/conf-run" \
    OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
grep -q "^Listen: not-an-address$" "$out" || { cat "$out" >&2; fail "OBJD_LISTEN did not override listen="; }
grep -q "^Data dir: $REGRESS_TMPDIR/data\$" "$out" || { cat "$out" >&2; fail "OBJD_DATA_DIR did not override data_dir="; }
echo "ok: OBJD_LISTEN and OBJD_DATA_DIR override the configuration file"

# The chosen user reaches the children: a conf user that is not us and
# we are not root -> refused before any child starts.
if [ "$(id -u)" -ne 0 ]; then
    printf 'credential=minow:change-me\nuser = root\n' > "$REGRESS_TMPDIR/conf-root"
    rc=0
    (unset OBJD_USER; env OBJD_FOREGROUND=1 OBJD_LISTEN=127.0.0.1:19096 \
        OBJD_DATA_DIR="$REGRESS_TMPDIR/data" OBJD_CONF="$REGRESS_TMPDIR/conf-root" \
        OBJD_STARTUP_TIMEOUT=5 perl parent/objd.pl) >"$out" 2>&1 || rc=$?
    [ "$rc" -ne 0 ] || fail "conf user=root as non-root started"
    grep -q "Launched" "$out" && fail "children launched before refusal"
    echo "ok: non-root with user=root in the conf is refused, no children"
fi
echo "22-default-user passed"
