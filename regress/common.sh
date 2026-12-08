# regress/common.sh - helpers sourced by regress/*.sh. Not run directly.
# ISC License
#
#   . "$ROOT/regress/common.sh"
#   regress_need curl rclone      # SKIP: <tool> not installed, exit 0
#   regress_conf                  # OBJD_CONF = 0600 temp copy of minow.conf
#   regress_track_pid PID         # killed on EXIT, INT, TERM, HUP
#   n=$(regress_count_lines FILE) # line count, no padding
#   regress_expect_lines FILE N LABEL   # fail with expected/actual
#
# regress_conf and regress_track_pid install the cleanup trap. Scripts that
# set their own trap should call regress_cleanup from it.

REGRESS_TMPDIR=""
REGRESS_PIDS=""

regress_tmpdir() {
    if [ -z "$REGRESS_TMPDIR" ]; then
        REGRESS_TMPDIR=$(mktemp -d /tmp/minow-regress-XXXXXX) || exit 1
    fi
}

regress_need() {
    for _t in "$@"; do
        if ! command -v "$_t" >/dev/null 2>&1; then
            echo "SKIP: $_t not installed"
            exit 0
        fi
    done
}

regress_conf() {
    regress_tmpdir
    _src="${ROOT:?regress_conf: ROOT not set}/regress/minow.conf"
    _dst="$REGRESS_TMPDIR/minow.conf"
    (umask 077 && cat "$_src" > "$_dst") || exit 1
    chmod 600 "$_dst"
    OBJD_CONF="$_dst"
    export OBJD_CONF
    regress_install_trap
}

regress_track_pid() {
    REGRESS_PIDS="$REGRESS_PIDS $1"
    regress_install_trap
}

regress_stop_pids() {
    for _p in $REGRESS_PIDS; do
        case "$_p" in
        ""|*[!0-9]*) continue ;;
        esac
        _kids=$(pgrep -P "$_p" 2>/dev/null || true)
        kill "$_p" $_kids 2>/dev/null || true
    done
    sleep 1
    for _p in $REGRESS_PIDS; do
        case "$_p" in
        ""|*[!0-9]*) continue ;;
        esac
        _kids=$(pgrep -P "$_p" 2>/dev/null || true)
        kill -9 "$_p" $_kids 2>/dev/null || true
        wait "$_p" 2>/dev/null || true
    done
    REGRESS_PIDS=""
}

regress_cleanup() {
    regress_stop_pids
    if [ -n "$REGRESS_TMPDIR" ]; then
        chmod -R u+rwx "$REGRESS_TMPDIR" 2>/dev/null || true
        rm -rf "$REGRESS_TMPDIR"
        REGRESS_TMPDIR=""
    fi
}

# Installed once: a script that sets its own trap after regress_conf
# (and calls regress_cleanup from it) keeps that trap when it later calls
# regress_track_pid.
regress_install_trap() {
    [ -n "${REGRESS_TRAP_SET:-}" ] && return 0
    REGRESS_TRAP_SET=1
    trap 'regress_cleanup' EXIT
    trap 'regress_cleanup; exit 130' INT
    trap 'regress_cleanup; exit 143' TERM
    trap 'regress_cleanup; exit 129' HUP
}

# OpenBSD wc pads its counts to a 7-wide field with leading blanks
# ("      2"), GNU wc does not ("2"), so [ "$(wc -l < f)" = 2 ] fails on
# OpenBSD. Count in Perl instead.
regress_count_lines() {
    perl -lne 'END { print $. + 0 }' "$1"
}

regress_expect_lines() {
    _n=$(regress_count_lines "$1")
    if [ "$_n" != "$2" ]; then
        echo "FAIL: $3: expected $2 lines, got $_n" >&2
        exit 1
    fi
}
