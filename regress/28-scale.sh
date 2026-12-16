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

# regress/28-scale.sh - timed upload, download, and delete, doubling
# from 2 bytes through 4 GiB. Off by default: not in REGRESS_SCRIPTS.
# Storage defaults to /usr/obj. The journal is $HOME/tmp/objd-scale.csv.
#
#   sh regress/28-scale.sh
#   sh regress/28-scale.sh resume
#
# Between sizes, $HOME/tmp/pause waits until that file is removed.
# $HOME/tmp/shutdown stops objd, writes the next size into
# $HOME/tmp/objd-scale.state, and exits so a later `resume` continues.
# A download that is already slow at 256 MiB does not need to continue
# to 4 GiB. A sweep that reaches 4 GiB with no such slowdown is the
# new baseline for the next optimization.
# A shutdown during a transfer kills that transfer and retries the
# same size on resume.
#
# rclone cat reads a remote object to stdout. rclone rcat writes stdin
# to the remote. The timed upload is therefore rcat, and the timed
# download is cat. deletefile removes the one object.

set -e
set -o pipefail
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need perl rclone

DATA=${SCALE_DATA:-/usr/obj}
MAX=${SCALE_MAX:-4294967296}
CSV=${SCALE_CSV:-"$HOME/tmp/objd-scale.csv"}
STATE=${SCALE_STATE:-"$HOME/tmp/objd-scale.state"}
PROGRESS=${SCALE_PROGRESS:-"$HOME/tmp/objd-scale.progress"}
PORT=${SCALE_PORT:-19190}
HOST="127.0.0.1:$PORT"
LOG=${SCALE_LOG:-"$HOME/tmp/objd-scale-objd.log"}
BUCKET=regressbucket
KEY=testfile
REMOTE="remote-test:${BUCKET}/${KEY}"
OBJD_PID=""
WORK=$(mktemp -d /tmp/minow-scale-XXXXXX)
RC="$WORK/rclone.conf"

now() {
    perl -MTime::HiRes=time -e 'printf "%.6f\n", time'
}

secs_between() {
    perl -e 'printf "%.3f\n", ($ARGV[1] - $ARGV[0])' "$1" "$2"
}

bytes_per_sec() {
    perl -e 'my ($n, $s) = @ARGV; $s = 0.001 if $s < 0.001; printf "%.0f\n", $n / $s' "$1" "$2"
}

avail_bytes() {
    df -k "$DATA" | awk 'NR == 2 { print $4 * 1024 }'
}

stop_objd() {
    if [ -n "$OBJD_PID" ]; then
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill $OBJD_PID $kids 2>/dev/null || true
        sleep 1
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill -9 $OBJD_PID $kids 2>/dev/null || true
        wait "$OBJD_PID" 2>/dev/null || true
        OBJD_PID=""
    fi
}

cleanup() {
    stop_objd
    regress_cleanup
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

save_state() {
    _status=$1
    _next=$2
    mkdir -p "$(dirname "$STATE")"
    tmp="$STATE.$$"
    cat > "$tmp" <<EOF
status=$_status
next_size=$_next
data=$DATA
csv=$CSV
port=$PORT
EOF
    mv -f "$tmp" "$STATE"
}

read_state() {
    status=""
    next_size=""
    # shellcheck disable=SC1090
    . "$STATE"
}

want_stop() {
    [ -e "$HOME/tmp/shutdown" ]
}

# Kill a pipeline subshell and the dd/rclone under it.
kill_job() {
    _p=$1
    [ -n "$_p" ] || return 0
    _kids=$(pgrep -P "$_p" 2>/dev/null || true)
    kill $_p $_kids 2>/dev/null || true
    sleep 1
    _kids=$(pgrep -P "$_p" 2>/dev/null || true)
    kill -9 $_p $_kids 2>/dev/null || true
    wait "$_p" 2>/dev/null || true
}

# Pages of swap at the start of this size. Growth from here is the signal,
# because a previous run may already have pushed other processes out.
MEM_SWAP_BASE=0
mem_snap() {
    MEM_SWAP_BASE=$(vmstat -s | awk '/ swap pages in use$/ { print $1 }')
    MEM_SWAP_BASE=${MEM_SWAP_BASE:-0}
}

# 0 when this transfer is driving the machine into swap, or almost no
# reclaimable RAM is left. 1 when it is still safe to continue.
mem_low() {
    _free=$(vmstat -s | awk '/ pages free$/ { print $1 }')
    _inact=$(vmstat -s | awk '/ pages inactive$/ { print $1 }')
    _swap=$(vmstat -s | awk '/ swap pages in use$/ { print $1 }')
    _free=${_free:-0}
    _inact=${_inact:-0}
    _swap=${_swap:-0}
    _grow=$((_swap - MEM_SWAP_BASE))
    if [ "$_grow" -gt 32768 ]; then
        echo "mem low: swap grew by $_grow pages (now $_swap)" >&2
        return 0
    fi
    if [ "$((_free + _inact))" -lt 16384 ]; then
        echo "mem low: free $_free inactive $_inact pages" >&2
        return 0
    fi
    return 1
}

# Sum CPU seconds and RSS (kilobytes) of the objd process tree.
# Prints: cpu_seconds max_single_rss sum_rss
objd_sample() {
    ps -axo pid,ppid,time,rss,command | OBJD_PID="$OBJD_PID" perl -e '
        my $root = $ENV{OBJD_PID} || 0;
        my (%pid, %ppid, %cpu, %rss);
        while (<STDIN>) {
            next unless /^ *(\d+) +(\d+) +(\S+) +(\d+) /;
            $pid{$1} = 1; $ppid{$1} = $2; $cpu{$1} = $3; $rss{$1} = $4;
        }
        my %keep = ($root => 1);
        my $grew = 1;
        while ($grew) {
            $grew = 0;
            for my $p (keys %pid) {
                next if $keep{$p};
                if ($keep{$ppid{$p} || 0}) { $keep{$p} = 1; $grew = 1; }
            }
        }
        sub sec {
            my $t = shift;
            return $1*3600 + $2*60 + $3 if $t =~ /^(\d+):(\d+):(\d+(?:\.\d+)?)$/;
            return $1*60 + $2 if $t =~ /^(\d+):(\d+(?:\.\d+)?)$/;
            return $t =~ /^(\d+(?:\.\d+)?)$/ ? $1 : 0;
        }
        my ($c, $mx, $sm) = (0, 0, 0);
        for my $p (keys %keep) {
            next unless $pid{$p};
            my $s = sec($cpu{$p});
            $c += $s;
            $mx = $rss{$p} if $rss{$p} > $mx;
            $sm += $rss{$p};
        }
        printf "%.3f %d %d\n", $c, $mx, $sm;
    '
}

ACCT_CPU0=0
ACCT_RSS_MAX=0
ACCT_RSS_SUM=0
acct_begin() {
    ACCT_CPU0=$(objd_sample | awk '{ print $1 }')
    ACCT_RSS_MAX=0
    ACCT_RSS_SUM=0
    acct_note
}
acct_note() {
    set -- $(objd_sample)
    [ "${2:-0}" -gt "$ACCT_RSS_MAX" ] && ACCT_RSS_MAX=$2
    [ "${3:-0}" -gt "$ACCT_RSS_SUM" ] && ACCT_RSS_SUM=$3
}
acct_end() {
    set -- $(objd_sample)
    [ "${2:-0}" -gt "$ACCT_RSS_MAX" ] && ACCT_RSS_MAX=$2
    [ "${3:-0}" -gt "$ACCT_RSS_SUM" ] && ACCT_RSS_SUM=$3
    perl -e 'printf "%.3f\n", $ARGV[0] - $ARGV[1]' "${1:-0}" "$ACCT_CPU0"
}

# Run a command. The child records its own wall clock so the shutdown
# poll does not round the measurement up. Prints "<seconds> <rc>".
# Writes "$WORK/acct.out": cpu_seconds max_rss_kb rss_sum_kb
# Returns 75 if $HOME/tmp/shutdown appeared during the command.
# Returns 76 if memory got low and the command was killed.
run_timed() {
    (
        _t0=$(now)
        set +e
        "$@" >"$WORK/cmd.out" 2>"$WORK/cmd.err"
        _rc=$?
        set -e
        _t1=$(now)
        echo "$_t0 $_t1 $_rc" > "$WORK/time.out"
        exit "$_rc"
    ) &
    _pid=$!
    _ticks=0
    acct_begin
    while kill -0 "$_pid" 2>/dev/null; do
        if want_stop; then
            kill_job "$_pid"
            echo "shutdown"
            return 75
        fi
        _ticks=$((_ticks + 1))
        if [ "$((_ticks % 10))" -eq 0 ]; then
            acct_note
        fi
        if [ "$((_ticks % 10))" -eq 0 ] && mem_low; then
            kill_job "$_pid"
            echo "memlow"
            return 76
        fi
        sleep 0.2
    done
    set +e
    wait "$_pid"
    set -e
    if [ ! -f "$WORK/time.out" ]; then
        echo "0 1"
        return 0
    fi
    read _t0 _t1 _rc < "$WORK/time.out"
    _cpu=$(acct_end "$(objd_sample | awk '{ print $1 }')")
    echo "$_cpu $ACCT_RSS_MAX $ACCT_RSS_SUM" > "$WORK/acct.out"
    echo "$(secs_between "$_t0" "$_t1") $_rc"
}

hold_if_paused() {
    if [ -e "$HOME/tmp/pause" ]; then
        echo "paused: $HOME/tmp/pause exists"
        while [ -e "$HOME/tmp/pause" ]; do
            if want_stop; then
                return 75
            fi
            sleep 2
        done
        echo "resumed"
    fi
    if want_stop; then
        return 75
    fi
    return 0
}

upload_cmd() {
    _sz=$1
    if [ "$_sz" -lt 1048576 ]; then
        dd if=/dev/random bs="$_sz" count=1 2>"$WORK/dd-up.err" \
            | rclone --config "$RC" -q --retries 1 --low-level-retries 1 \
                --timeout 168h rcat "$REMOTE"
    else
        dd if=/dev/random bs=1048576 count="$((_sz / 1048576))" \
            2>"$WORK/dd-up.err" \
            | rclone --config "$RC" -q --retries 1 --low-level-retries 1 \
                --timeout 168h rcat "$REMOTE"
    fi
}

download_cmd() {
    # One stream. The default opens four range GETs above 256 MiB,
    # which multiplies the cache the download holds.
    rclone --config "$RC" -q --retries 1 --low-level-retries 1 \
        --timeout 168h --multi-thread-streams 1 \
        --multi-thread-cutoff 4G cat "$REMOTE" \
        | dd of=/dev/null bs=1m 2>"$WORK/dd-down.err"
}

delete_cmd() {
    rclone --config "$RC" -q --retries 1 --low-level-retries 1 \
        --timeout 168h deletefile "$REMOTE"
}

mkdir -p "$HOME/tmp" "$DATA"
if [ ! -w "$DATA" ]; then
    echo "FAIL: $DATA is not writable" >&2
    exit 1
fi

SIZE=${SCALE_START:-2}
MODE=fresh
if [ "${1:-}" = "resume" ]; then
    if [ ! -f "$STATE" ]; then
        echo "FAIL: no state at $STATE" >&2
        exit 1
    fi
    read_state
    if [ "$status" = "done" ]; then
        echo "already finished. journal: $CSV"
        cat "$CSV"
        exit 0
    fi
    SIZE=${next_size:-2}
    MODE=resume
    echo "resume at $SIZE bytes"
elif [ -f "$STATE" ]; then
    read_state
    if [ "$status" = "done" ]; then
        echo "journal already complete: $CSV"
        echo "Remove $STATE to start a new sweep."
        exit 0
    fi
    echo "state is $status at size ${next_size:-?} ($STATE)." >&2
    echo "Run: sh regress/28-scale.sh resume" >&2
    exit 1
fi

if [ "$MODE" = "fresh" ]; then
    : > "$LOG"
    mkdir -p "$(dirname "$CSV")"
    echo "time,size_bytes,upload_s,download_s,delete_s,upload_Bps,download_Bps,upload_rc,download_rc,delete_rc,avail_bytes,upload_cpu_s,download_cpu_s,delete_cpu_s,upload_maxrss_kb,download_maxrss_kb,delete_maxrss_kb,upload_rsssum_kb,download_rsssum_kb,delete_rsssum_kb" > "$CSV"
else
    : >> "$LOG"
fi

make -C "$ROOT/libstash" >/dev/null
make -C "$ROOT/parent" >/dev/null
OBJD="$ROOT/parent/obj/objd"
[ -x "$OBJD" ] || { echo "FAIL: no $OBJD" >&2; exit 1; }

env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    "$OBJD" >>"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid "$OBJD_PID"
i=0
while [ "$i" -lt 80 ]; do
    grep -q "net: listening" "$LOG" 2>/dev/null && break
    kill -0 "$OBJD_PID" 2>/dev/null || {
        echo "FAIL: objd exited" >&2
        tail -30 "$LOG" >&2
        exit 1
    }
    i=$((i + 1))
    sleep 0.1
done
grep -q "net: listening" "$LOG" || { echo "FAIL: objd did not listen" >&2; exit 1; }

cat > "$RC" <<EOF
[remote-test]
type = s3
provider = Minio
env_auth = false
access_key_id = minow
secret_access_key = change-me
endpoint = http://$HOST
force_path_style = true
EOF

rclone --config "$RC" -q mkdir "remote-test:${BUCKET}" || {
    echo "FAIL: mkdir bucket" >&2
    exit 1
}

echo "objd pid $OBJD_PID data $DATA journal $CSV max $MAX start $SIZE"

while [ "$SIZE" -le "$MAX" ]; do
    mem_snap
    if mem_low; then
        save_state mem "$SIZE"
        echo "stopped: memory low before $SIZE"
        cat "$CSV"
        exit 0
    fi
    if ! hold_if_paused; then
        save_state paused "$SIZE"
        echo "stopped before $SIZE. resume with: sh regress/28-scale.sh resume"
        exit 0
    fi
    save_state running "$SIZE"
    echo "$SIZE upload $(now)" > "$PROGRESS"
    echo "---- size $SIZE upload ----"
    set +e
    _up=$(run_timed upload_cmd "$SIZE")
    _ur=$?
    set -e
    if [ "$_ur" -eq 76 ] || [ "$_up" = "memlow" ]; then
        save_state mem "$SIZE"
        echo "stopped: memory low during upload of $SIZE"
        cat "$CSV"
        exit 0
    fi
    if [ "$_ur" -eq 75 ] || [ "$_up" = "shutdown" ]; then
        save_state paused "$SIZE"
        echo "stopped during upload of $SIZE. resume with: sh regress/28-scale.sh resume"
        exit 0
    fi
    up_s=$(echo "$_up" | awk '{ print $1 }')
    up_rc=$(echo "$_up" | awk '{ print $2 }')
    read up_cpu up_rss up_rsssum < "$WORK/acct.out"

    echo "$SIZE download $(now)" > "$PROGRESS"
    echo "---- size $SIZE download ----"
    set +e
    _down=$(run_timed download_cmd)
    _dr=$?
    set -e
    if [ "$_dr" -eq 76 ] || [ "$_down" = "memlow" ]; then
        save_state mem "$SIZE"
        echo "stopped: memory low during download of $SIZE"
        cat "$CSV"
        exit 0
    fi
    if [ "$_dr" -eq 75 ] || [ "$_down" = "shutdown" ]; then
        save_state paused "$SIZE"
        echo "stopped during download of $SIZE. resume with: sh regress/28-scale.sh resume"
        exit 0
    fi
    down_s=$(echo "$_down" | awk '{ print $1 }')
    down_rc=$(echo "$_down" | awk '{ print $2 }')
    read down_cpu down_rss down_rsssum < "$WORK/acct.out"

    echo "$SIZE delete $(now)" > "$PROGRESS"
    set +e
    _del=$(run_timed delete_cmd)
    _lr=$?
    set -e
    if [ "$_lr" -eq 76 ] || [ "$_del" = "memlow" ]; then
        save_state mem "$SIZE"
        echo "stopped: memory low during delete of $SIZE"
        cat "$CSV"
        exit 0
    fi
    if [ "$_lr" -eq 75 ] || [ "$_del" = "shutdown" ]; then
        save_state paused "$SIZE"
        echo "stopped during delete of $SIZE. resume with: sh regress/28-scale.sh resume"
        exit 0
    fi
    del_s=$(echo "$_del" | awk '{ print $1 }')
    del_rc=$(echo "$_del" | awk '{ print $2 }')
    read del_cpu del_rss del_rsssum < "$WORK/acct.out"
    # acct.out is whatever the last phase wrote. Re-read each phase
    # from the copies taken just after that phase.
    up_bps=$(bytes_per_sec "$SIZE" "$up_s")
    down_bps=$(bytes_per_sec "$SIZE" "$down_s")
    avail=$(avail_bytes)
    stamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    echo "$stamp,$SIZE,$up_s,$down_s,$del_s,$up_bps,$down_bps,$up_rc,$down_rc,$del_rc,$avail,$up_cpu,$down_cpu,$del_cpu,$up_rss,$down_rss,$del_rss,$up_rsssum,$down_rsssum,$del_rsssum" >> "$CSV"
    echo "size=$SIZE upload=${up_s}s cpu=${up_cpu}s rss=${up_rss}k download=${down_s}s cpu=${down_cpu}s rss=${down_rss}k delete=${del_s}s rc=$up_rc/$down_rc/$del_rc"
    if [ "$up_rc" != "0" ] || [ "$down_rc" != "0" ] || [ "$del_rc" != "0" ]; then
        echo "---- cmd stderr ----" >&2
        cat "$WORK/cmd.err" >&2 || true
        echo "---- dd upload ----" >&2
        cat "$WORK/dd-up.err" >&2 || true
        echo "---- dd download ----" >&2
        cat "$WORK/dd-down.err" >&2 || true
        save_state failed "$SIZE"
        echo "stopped on error at $SIZE. journal: $CSV"
        cat "$CSV"
        exit 1
    fi
    SIZE=$((SIZE * 2))
done

save_state done 0
echo "scale finished. journal: $CSV"
cat "$CSV"
