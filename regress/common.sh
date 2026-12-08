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

# Process titles without ps. OpenBSD ps right-aligns and pads its
# columns, so "$(ps -o args= -p PID)" can be " objd: net" and an exact
# string compare in the shell fails although pgrep -xf "objd: net"
# matches (store0, efd7c42: 18-supervise "no child titled objd: net").
# pgrep -xf "objd: ROLE" gives the pids with that exact title.

# regress_kids PARENT: pids of PARENT's children, one per line.
regress_kids() {
    pgrep -P "$1" 2>/dev/null || true
}

# regress_titled TITLE: pids titled exactly TITLE, one per line.
regress_titled() {
    pgrep -xf "$1" 2>/dev/null || true
}

# regress_child_of PARENT ROLE: PARENT's children titled "objd: ROLE".
regress_child_of() {
    _rk_kids=" $(regress_kids "$1" | tr '\n' ' ') "
    for _rk_p in $(regress_titled "objd: $2"); do
        case "$_rk_kids" in
        *" $_rk_p "*) echo "$_rk_p" ;;
        esac
    done
}

# regress_count_lines_of STRING: number of non-empty lines in STRING
# (no padding, unlike OpenBSD wc/grep -c).
regress_count_lines_of() {
    printf '%s\n' "$1" | perl -lne 'chomp; $n++ if $_ ne ""; END { print $n + 0 }'
}

# regress_tree PID DEPTH: PID and its descendants down to DEPTH levels
# (DEPTH 2 covers a wrapper, the objd parent and its children), one per
# line. Perl splits on whitespace, so padding from OpenBSD tools is
# dropped, and only numeric pids are followed.
regress_tree() {
    perl -e '
        my ($root, $depth) = @ARGV;
        my @level = grep { /^[0-9]+$/ } ($root);
        my %seen;
        for (my $d = 0; $d <= $depth && @level; $d++) {
            my @next;
            for my $p (@level) {
                next if $seen{$p}++;
                print "$p\n";
                push @next, grep { /^[0-9]+$/ } split /\s+/,
                    scalar(`pgrep -P $p 2>/dev/null`);
            }
            @level = @next;
        }
    ' "$1" "$2"
}

# regress_parent_of PID: PID if it is titled "objd: parent", else the
# first descendant (two levels down) titled "objd: parent" (a wrapper or
# env between the shell and objd). Prints nothing if there is none.
regress_parent_of() {
    _rp_titled=" $(regress_titled "objd: parent" | tr '\n' ' ') "
    for _rp_d in $(regress_tree "$1" 2); do
        case "$_rp_titled" in
        *" $_rp_d "*) echo "$_rp_d"; return 0 ;;
        esac
    done
    return 0
}
