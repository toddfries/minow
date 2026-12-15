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

# regress/14-list-v1-v2.sh - ListObjects V1 (no list-type) and
# ListObjectsV2 (list-type=2) over one bucket with more than 1000 keys.
#
# Class of bug: a V1 client (rclone provider=Other) that follows
# NextMarker, or the last key when there is no NextMarker, never gets past
# page 1 (IsTruncated=true forever) or misses or repeats keys; V1 and V2
# return different key sets for the same bucket; encoding-type=url is
# ignored in either version.
#
# Tools: sh, curl, perl (core modules only). rclone is optional and only
# used for a cross-check when installed.
#
# Environment overrides:
#   OBJD_USER    service user (default: the invoking user, id -un)
#   MINOW_OBJD   objd command (default parent/obj/objd, else perl parent/objd.pl)
#   MINOW_WRAP   prefix command, e.g. "fakeroot"

set -e
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
. "$ROOT/regress/common.sh"
regress_conf
regress_need curl perl

PORT=${MINOW_PORT:-19084}
HOST="127.0.0.1:$PORT"
export HOST
WORK=$(mktemp -d /tmp/minow-listv1-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
OBJD_PID=""
NKEYS=2505

fail() {
    echo "FAIL: $1" >&2
    if [ -f "$LOG" ]; then
        echo "---- objd log ----" >&2
        tail -40 "$LOG" >&2
    fi
    exit 1
}

cleanup() {
    regress_cleanup
    if [ -n "$OBJD_PID" ]; then
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill $OBJD_PID $kids 2>/dev/null || true
        sleep 1
        kids=$(pgrep -P "$OBJD_PID" 2>/dev/null || true)
        kill -9 $OBJD_PID $kids 2>/dev/null || true
        wait "$OBJD_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
trap 'cleanup; exit 129' HUP

# Populate the bucket on disk: 12 "directories" d00..d11 plus 5 top-level
# keys with a space and '&' so XML escaping and url encoding are exercised.
mkdir -p "$DATA/buckets/big"
perl -e '
    my ($d, $n) = @ARGV;
    for my $i (0 .. $n - 1) {
        my $sub = sprintf("d%02d", $i % 12);
        my $f;
        if ($i < 5) {
            $f = sprintf("top %04d&x.txt", $i);
        } else {
            mkdir "$d/$sub";
            $f = sprintf("%s/k%05d.bin", $sub, $i);
        }
        open my $fh, ">", "$d/$f" or die "$f: $!";
        close $fh;
    }
' "$DATA/buckets/big" "$NKEYS"
(cd "$DATA/buckets/big" && find . -type f | sed 's#^\./##' | LC_ALL=C sort) > "$WORK/fs.keys"
[ "$(regress_count_lines "$WORK/fs.keys")" -eq "$NKEYS" ] || fail "populate"

if [ -n "${MINOW_OBJD:-}" ]; then
    OBJD="$MINOW_OBJD"
elif [ -x "$ROOT/parent/obj/objd" ]; then
    OBJD="$ROOT/parent/obj/objd"
else
    OBJD="perl $ROOT/parent/objd.pl"
fi

# shellcheck disable=SC2086
${MINOW_WRAP:-} env OBJD_FOREGROUND=1 OBJD_LISTEN="$HOST" \
    OBJD_USER="${OBJD_USER:-$(id -un)}" OBJD_DATA_DIR="$DATA" \
    $OBJD >"$LOG" 2>&1 &
OBJD_PID=$!
regress_track_pid $OBJD_PID

ready=0
i=0
while [ "$i" -lt 10 ]; do
    if grep -q "net: listening" "$LOG" 2>/dev/null; then
        ready=1
        break
    fi
    kill -0 "$OBJD_PID" 2>/dev/null || break
    i=$((i + 1))
    sleep 1
done
[ "$ready" -eq 1 ] || fail "objd did not listen"

# walk MODE MAXKEYS DELIM ENC [EXTRA_QUERY]
#   MODE v1            follow NextMarker; if absent, the last Contents key
#   MODE v1nomarker    ignore NextMarker, always use the last Contents key
#   MODE v2            follow NextContinuationToken (list-type=2)
#   MODE v1from        V1, first page uses marker=EXTRA
#   MODE v2startafter  first page uses start-after=EXTRA
# Prints "pages=P keys=K common_prefixes=C distinct=D dups=X" and writes the
# decoded entries (CommonPrefixes prefixed "CP:") to $WORK/walk.out.
cat > "$WORK/walk.pl" <<'PL'
use strict; use warnings;
use Digest::SHA qw(sha256_hex hmac_sha256 hmac_sha256_hex);
my ($mode, $max, $delim, $enc, $extra) = @ARGV;
$max //= 1000; $delim //= ""; $enc //= ""; $extra //= "";
my $host = $ENV{HOST};
my $conf = $ENV{OBJD_CONF};
my ($ak, $sk) = do {
    open my $fh, "<", $conf or die "conf: $!";
    local $/; my $t = <$fh>;
    $t =~ /^credential=([^:\s]+):(\S+)/m or die "no credential\n";
    ($1, $2);
};
sub uri_enc { my $s = shift; $s =~ s/([^A-Za-z0-9\-_.~])/sprintf("%%%02X", ord($1))/ge; $s }
sub xml_dec {
    my $s = shift;
    $s =~ s/&(lt|gt|quot|apos|amp);/
        $1 eq "lt" ? "<" : $1 eq "gt" ? ">" : $1 eq "quot" ? '"' :
        $1 eq "apos" ? "'" : "&"/ge;
    $s
}
sub dec {
    my $s = xml_dec(shift);
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge if $enc eq "url";
    $s
}
sub sign_key {
    my ($s, $d) = @_;
    my $k = hmac_sha256($d, "AWS4" . $s);
    $k = hmac_sha256("us-east-1", $k);
    $k = hmac_sha256("s3", $k);
    hmac_sha256("aws4_request", $k);
}
sub get {
    my (%q) = @_;
    my $qs = join("&", map { uri_enc($_) . "=" . uri_enc($q{$_}) }
        sort keys %q);
    my @g = gmtime;
    my $dt = sprintf("%04d%02d%02dT%02d%02d%02dZ",
        $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]);
    my $ph = sha256_hex("");
    my $canon = "GET\n/big\n$qs\nhost:$host\nx-amz-content-sha256:$ph\n" .
        "x-amz-date:$dt\n\nhost;x-amz-content-sha256;x-amz-date\n$ph";
    my $scope = substr($dt, 0, 8) . "/us-east-1/s3/aws4_request";
    my $sts = "AWS4-HMAC-SHA256\n$dt\n$scope\n" . sha256_hex($canon);
    my $sig = hmac_sha256_hex($sts, sign_key($sk, substr($dt, 0, 8)));
    my $auth = "AWS4-HMAC-SHA256 Credential=$ak/$scope, " .
        "SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=$sig";
    my @cmd = ("curl", "-sS", "-m", "20", "--http1.1", "-w", "\n%{http_code}",
        "-H", "Authorization: $auth", "-H", "x-amz-date: $dt",
        "-H", "x-amz-content-sha256: $ph",
        "http://$host/big" . ($qs ne "" ? "?$qs" : ""));
    open my $fh, "-|", @cmd or die "curl: $!";
    local $/; my $out = <$fh>; close $fh;
    my ($code) = $out =~ /\n(\d+)\z/;
    $out =~ s/\n\d+\z//;
    die "LIST status $code\n$out" unless defined $code && $code eq "200";
    print STDERR $out if $ENV{RAW};
    return $out;
}
my $v2 = $mode =~ /^v2/;
my (@keys, @cps, %pages, $pages, $marker, $token, $page_sig);
for (my $n = 1; ; $n++) {
    die "LOOP: more than 50 pages, listing does not terminate\n" if $n > 50;
    my %q = ("max-keys" => $max);
    $q{delimiter} = $delim if $delim ne "";
    $q{"encoding-type"} = $enc if $enc ne "";
    if ($v2) {
        $q{"list-type"} = 2;
        $q{"continuation-token"} = $token if defined $token;
        $q{"start-after"} = $extra if $mode eq "v2startafter" && $n == 1;
    } else {
        $marker = $extra if $mode eq "v1from" && $n == 1;
        $q{marker} = $marker if defined $marker;
    }
    my $xml = get(%q);
    $pages++;
    die "LOOP: identical listing page repeated (page $pages)\n"
        if $pages{$xml}++;
    my @pk = map { dec($_) } ($xml =~ m{<Contents>\s*<Key>(.*?)</Key>}gs);
    my @pc = map { dec($_) } ($xml =~ m{<CommonPrefixes>\s*<Prefix>(.*?)</Prefix>}gs);
    push @keys, @pk;
    push @cps, map { "CP:" . $_ } @pc;
    if ($v2) {
        die "V2 page without KeyCount\n" unless $xml =~ /<KeyCount>/;
        die "V2 page has V1 <Marker>\n" if $xml =~ /<Marker>/;
    } else {
        die "V1 page has KeyCount\n" if $xml =~ /<KeyCount>/;
        die "V1 page has ContinuationToken\n" if $xml =~ /ContinuationToken/;
        die "V1 page without <Marker>\n" unless $xml =~ /<Marker>/;
    }
    if ($enc eq "url") {
        die "encoding-type=url not echoed\n"
            unless $xml =~ m{<EncodingType>url</EncodingType>};
    }
    my ($trunc) = $xml =~ m{<IsTruncated>(.*?)</IsTruncated>};
    die "no IsTruncated\n" unless defined $trunc;
    last unless $trunc eq "true";
    if ($v2) {
        ($token) = map { xml_dec($_) }
            $xml =~ m{<NextContinuationToken>(.*?)</NextContinuationToken>};
        die "truncated V2 page without NextContinuationToken\n"
            unless defined $token;
    } else {
        my ($nm) = map { dec($_) } $xml =~ m{<NextMarker>(.*?)</NextMarker>};
        if ($mode eq "v1nomarker" || !defined $nm) {
            die "truncated V1 page without NextMarker or Contents\n"
                unless @pk;
            $marker = $pk[-1];
        } else {
            $marker = $nm;
        }
    }
}
my @all = sort (@keys, @cps);
my %u; $u{$_}++ for @all;
my $dups = grep { $_ > 1 } values %u;
open my $o, ">", "$ENV{WORK}/walk.out" or die;
print $o "$_\n" for @all;
close $o;
printf "pages=%d keys=%d common_prefixes=%d distinct=%d dups=%d\n",
    $pages, scalar(@keys), scalar(@cps), scalar(keys %u), $dups;
PL
export WORK

walk() {
    perl "$WORK/walk.pl" "$@"
}

# Expected delimiter=/ entries: 5 top keys + 12 common prefixes.
{ sed -n '/^top /p' "$WORK/fs.keys"; for d in 00 01 02 03 04 05 06 07 08 09 10 11; do echo "CP:d$d/"; done; } | LC_ALL=C sort > "$WORK/fs.delim"

# 1. V1 flat listing, default max-keys: 3 pages, every key once.
r=$(walk v1 1000) || fail "V1 walk: $r"
[ "$r" = "pages=3 keys=$NKEYS common_prefixes=0 distinct=$NKEYS dups=0" ] \
    || fail "V1 flat: $r"
LC_ALL=C sort "$WORK/walk.out" > "$WORK/v1.flat"
diff "$WORK/fs.keys" "$WORK/v1.flat" >/dev/null || fail "V1 flat set differs from disk"

# 2. V2 flat listing unchanged: same set.
r=$(walk v2 1000) || fail "V2 walk: $r"
[ "$r" = "pages=3 keys=$NKEYS common_prefixes=0 distinct=$NKEYS dups=0" ] \
    || fail "V2 flat: $r"
diff "$WORK/fs.keys" "$WORK/walk.out" >/dev/null || fail "V2 flat set differs from disk"

# 3. V1 ignoring NextMarker (client falls back to last key).
r=$(walk v1nomarker 1000) || fail "V1 last-key walk: $r"
[ "$r" = "pages=3 keys=$NKEYS common_prefixes=0 distinct=$NKEYS dups=0" ] \
    || fail "V1 last-key: $r"

# 4. Delimiter=/ with small pages: page 1 ends on a CommonPrefix, so
#    NextMarker is that CommonPrefix. 17 entries over 3 pages.
r=$(walk v1 7 /) || fail "V1 delimiter walk: $r"
[ "$r" = "pages=3 keys=5 common_prefixes=12 distinct=17 dups=0" ] \
    || fail "V1 delimiter: $r"
diff "$WORK/fs.delim" "$WORK/walk.out" >/dev/null || fail "V1 delimiter set"
RAW=1 perl "$WORK/walk.pl" v1 7 / 2>&1 >/dev/null | grep -q '<NextMarker>d06/</NextMarker>' \
    || fail "V1 page ending on CommonPrefix lacks NextMarker d06/"

r=$(walk v2 7 /) || fail "V2 delimiter walk: $r"
[ "$r" = "pages=3 keys=5 common_prefixes=12 distinct=17 dups=0" ] \
    || fail "V2 delimiter: $r"
diff "$WORK/fs.delim" "$WORK/walk.out" >/dev/null || fail "V2 delimiter set"

# 5. Odd page size.
r=$(walk v1 333) || fail "V1 333 walk: $r"
[ "$r" = "pages=8 keys=$NKEYS common_prefixes=0 distinct=$NKEYS dups=0" ] \
    || fail "V1 max-keys=333: $r"

# 6. encoding-type=url in both versions, flat and with delimiter.
for m in v1 v2; do
    r=$(walk $m 1000 "" url) || fail "$m url walk: $r"
    [ "$r" = "pages=3 keys=$NKEYS common_prefixes=0 distinct=$NKEYS dups=0" ] \
        || fail "$m encoding-type=url: $r"
    diff "$WORK/fs.keys" "$WORK/walk.out" >/dev/null || fail "$m url set differs"
    r=$(walk $m 7 / url) || fail "$m url delimiter walk: $r"
    [ "$r" = "pages=3 keys=5 common_prefixes=12 distinct=17 dups=0" ] \
        || fail "$m url delimiter: $r"
done
RAW=1 perl "$WORK/walk.pl" v1 1000 "" url 2>&1 >/dev/null | grep -q '<Key>top%200000%26x.txt</Key>' \
    || fail "V1 url-encoded key missing (want top%200000%26x.txt)"
RAW=1 perl "$WORK/walk.pl" v2 1000 "" url 2>&1 >/dev/null | grep -q '<Key>top%200000%26x.txt</Key>' \
    || fail "V2 url-encoded key missing (want top%200000%26x.txt)"

# 7. Marker resume: V1 marker=<1000th key> and V2 start-after=<same key>
#    both return exactly keys 1001..N.
marker=$(perl -ne 'chomp; print if $. == 1000' "$WORK/fs.keys")
perl -ne 'print if $. > 1000' "$WORK/fs.keys" > "$WORK/after"
r=$(walk v1from 1000 "" "" "$marker") || fail "V1 marker resume: $r"
diff "$WORK/after" "$WORK/walk.out" >/dev/null || fail "V1 marker resume set: $r"
r=$(walk v2startafter 1000 "" "" "$marker") || fail "V2 start-after: $r"
diff "$WORK/after" "$WORK/walk.out" >/dev/null || fail "V2 start-after set: $r"
# marker on a key with space and '&'
r=$(walk v1from 1000 / "" "top 0001&x.txt") || fail "V1 marker escaped: $r"
[ "$r" = "pages=1 keys=3 common_prefixes=0 distinct=3 dups=0" ] \
    || fail "V1 marker after 'top 0001&x.txt': $r"

# 8. Optional cross-check with rclone, provider Other (V1) and Minio (V2).
if command -v rclone >/dev/null 2>&1; then
    for p in Other Minio; do
        perl -ne '/^credential=([^:\s]+):(\S+)/ and print "[t]\ntype = s3\nprovider = '"$p"'\nendpoint = http://'"$HOST"'\naccess_key_id = $1\nsecret_access_key = $2\n"' \
            "$OBJD_CONF" > "$WORK/rclone.conf"
        chmod 600 "$WORK/rclone.conf"
        rclone --config "$WORK/rclone.conf" --contimeout 5s --timeout 20s \
            lsf --recursive --files-only t:big > "$WORK/rclone.out" 2>"$WORK/rclone.err" \
            || fail "rclone provider=$p: $(cat "$WORK/rclone.err")"
        LC_ALL=C sort "$WORK/rclone.out" > "$WORK/rclone.sorted"
        diff "$WORK/fs.keys" "$WORK/rclone.sorted" >/dev/null \
            || fail "rclone provider=$p saw $(regress_count_lines "$WORK/rclone.sorted") keys, want $NKEYS"
    done
else
    echo "note: rclone not installed, skipping cross-check"
fi

echo "PASS: 14-list-v1-v2"
