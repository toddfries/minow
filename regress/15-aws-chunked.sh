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
# regress/15-aws-chunked.sh - HTTP/1.1 chunked and aws-chunked uploads
# (aws-cli 2.23+ default: Transfer-Encoding: chunked, Content-Encoding:
# aws-chunked, x-amz-content-sha256: STREAMING-UNSIGNED-PAYLOAD-TRAILER,
# x-amz-trailer: x-amz-checksum-crc64nvme, x-amz-decoded-content-length).
#
# Class of bug: chunked uploads rejected with 400/411; aws-chunked framing
# stored as object bytes; a bad checksum trailer, truncated chunk, bad hex
# size, oversized chunk, missing trailer or decoded-length mismatch stores
# an object or part (or replaces a good one); signed streaming hangs.
#
# Tools: sh, perl (core modules only). aws-cli is optional, cross-check only.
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
regress_need perl

PORT=${MINOW_PORT:-19085}
HOST="127.0.0.1:$PORT"
export HOST WORK
WORK=$(mktemp -d /tmp/minow-chunked-XXXXXX)
DATA="$WORK/data"
LOG="$WORK/objd.log"
OBJD_PID=""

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

mkdir -p "$DATA"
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

cat > "$WORK/t.pl" <<'PL'
use strict;
use warnings;
use Digest::SHA qw(sha256 sha256_hex hmac_sha256 hmac_sha256_hex sha1 sha512);
use Digest::MD5 qw(md5);
use IO::Socket::INET;

my $host = $ENV{HOST};
my $work = $ENV{WORK};
my $data = "$work/data";
my ($ak, $sk) = do {
    open my $fh, "<", $ENV{OBJD_CONF} or die "conf: $!";
    local $/;
    my $t = <$fh>;
    $t =~ /^credential=([^:\s]+):(\S+)/m or die "no credential\n";
    ($1, $2);
};
my $fails = 0;

sub ok {
    my ($cond, $label) = @_;
    if ($cond) {
        print "ok: $label\n";
    } else {
        print "FAIL: $label\n";
        $fails++;
    }
}

# ---- checksums (independent of libstash) ----
my @crc64tab;
{
    my $poly = unpack("Q>", pack("H*", "a5a59356d2e16d3a"));    # CRC-64/NVME reflected
    for my $i (0 .. 255) {
        my $c = $i;
        for (1 .. 8) {
            $c = ($c & 1) ? (($c >> 1) ^ $poly) : ($c >> 1);
        }
        push @crc64tab, $c;
    }
}
my $ALL1 = unpack("Q>", pack("H*", "ffffffffffffffff"));
sub crc64nvme {
    my $c = $ALL1;
    for my $b (unpack "C*", $_[0]) {
        $c = $crc64tab[($c ^ $b) & 0xff] ^ (($c >> 8) & ($ALL1 >> 8));
    }
    return $c ^ $ALL1;
}
sub crc32gen {
    my ($d, $poly) = @_;
    my $c = 0xFFFFFFFF;
    for my $b (unpack "C*", $d) {
        $c ^= $b;
        for (1 .. 8) {
            $c = ($c & 1) ? (($c >> 1) ^ $poly) : ($c >> 1);
        }
    }
    return ($c ^ 0xFFFFFFFF) & 0xFFFFFFFF;
}
sub b64 { my $s = $_[0]; require MIME::Base64; MIME::Base64::encode_base64($s, "") }
sub cksum {
    my ($alg, $d) = @_;
    return b64(pack("Q>", crc64nvme($d))) if $alg eq "crc64nvme";
    return b64(pack("N", crc32gen($d, 0xEDB88320))) if $alg eq "crc32";
    return b64(pack("N", crc32gen($d, 0x82F63B78))) if $alg eq "crc32c";
    return b64(sha1($d)) if $alg eq "sha1";
    return b64(sha256($d)) if $alg eq "sha256";
    return b64(sha512($d)) if $alg eq "sha512";
    return b64(md5($d)) if $alg eq "md5";
    die "alg $alg";
}

# ---- raw signed request ----
# req(METHOD, PATH, BODY, [extra header lines], payload_sha_token)
sub req {
    my ($method, $path, $body, $extra, $tok) = @_;
    $extra ||= [];
    my @g = gmtime;
    my $dt = sprintf("%04d%02d%02dT%02d%02d%02dZ",
        $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]);
    my %h = (host => $host, "x-amz-date" => $dt,
        "x-amz-content-sha256" => $tok);
    my ($p, $q) = split /\?/, $path, 2;
    $q = "" if !defined $q;
    my $qs = join("&", sort split /&/, $q);
    my $ch = join("", map { "$_:$h{$_}\n" } sort keys %h);
    my $signed = join(";", sort keys %h);
    my $canon = "$method\n$p\n$qs\n$ch\n$signed\n$tok";
    my $scope = substr($dt, 0, 8) . "/us-east-1/s3/aws4_request";
    my $sts = "AWS4-HMAC-SHA256\n$dt\n$scope\n" . sha256_hex($canon);
    my $k = hmac_sha256(substr($dt, 0, 8), "AWS4" . $sk);
    $k = hmac_sha256("us-east-1", $k);
    $k = hmac_sha256("s3", $k);
    $k = hmac_sha256("aws4_request", $k);
    my $sig = hmac_sha256_hex($sts, $k);
    my $r = "$method $path HTTP/1.1\r\n"
        . join("", map { "$_: $h{$_}\r\n" } sort keys %h)
        . join("", map { "$_\r\n" } @$extra)
        . "Authorization: AWS4-HMAC-SHA256 Credential=$ak/$scope, "
        . "SignedHeaders=$signed, Signature=$sig\r\n\r\n" . $body;
    my $s = IO::Socket::INET->new(PeerAddr => $host, Proto => "tcp",
        Timeout => 10) or die "connect: $!";
    $s->send($r);
    shutdown($s, 1);    # half-close: a truncated body ends here
    my $resp = "";
    my $deadline = time + 15;
    while (time < $deadline) {
        my $buf = "";
        my $n = $s->sysread($buf, 65536);
        last if !$n;
        $resp .= $buf;
    }
    my ($status) = $resp =~ m{\AHTTP/1\.[01] (\d{3})};
    my ($code) = $resp =~ m{<Code>([^<]*)</Code>};
    my ($crc) = $resp =~ /^x-amz-checksum-crc64nvme:\s*(\S+)/mi;
    return { status => $status // 0, code => $code // "",
        crc => $crc // "", raw => $resp };
}

sub aws_headers {
    my ($decoded, $trailer) = @_;
    my @h = ("Transfer-Encoding: chunked", "Content-Encoding: aws-chunked");
    push @h, "x-amz-decoded-content-length: $decoded" if defined $decoded;
    push @h, "x-amz-trailer: $trailer" if defined $trailer;
    return \@h;
}

sub chunked_body {
    my ($d, $chunk, $trailer_lines) = @_;
    my $out = "";
    for (my $o = 0; $o < length $d; $o += $chunk) {
        my $p = substr($d, $o, $chunk);
        $out .= sprintf("%x\r\n", length $p) . $p . "\r\n";
    }
    $out .= "0\r\n";
    $out .= "$_\r\n" for @{ $trailer_lines || [] };
    $out .= "\r\n";
    return $out;
}

my $STREAM = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
my $payload = join("", map { "minow aws-chunked test line $_\n" } 1 .. 400);
my $plen = length $payload;
my $crc_b64 = cksum("crc64nvme", $payload);

req("PUT", "/ck", "", ["Content-Length: 0"], "UNSIGNED-PAYLOAD");

# 1. Good aws-chunked upload, CRC64NVME trailer.
my $good = chunked_body($payload, 8192,
    ["x-amz-checksum-crc64nvme:$crc_b64"]);
my $r = req("PUT", "/ck/good.bin", $good,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 200, "good aws-chunked PUT status $r->{status}");
ok($r->{crc} eq $crc_b64, "PUT response x-amz-checksum-crc64nvme ($r->{crc})");
sub obj_bytes {
    my ($path) = @_;
    open my $f, "<:raw", $path or return undef;
    my $mag;
    read $f, $mag, 2;
    seek $f, (defined $mag && ($mag eq "M2" || $mag eq "M3")) ? 92 : 0, 0;
    local $/;
    return scalar <$f>;
}
my $stored = -f "$data/buckets/ck/good.bin" ? obj_bytes("$data/buckets/ck/good.bin") : undef;
print "stored=", defined $stored ? length($stored) : "missing",
    " payload=", length($payload), "\n";
ok(defined $stored && $stored eq $payload, "stored object equals decoded payload");

# 2. Bad CRC.
my $bad = chunked_body($payload, 8192,
    ["x-amz-checksum-crc64nvme:" . cksum("crc64nvme", $payload . "x")]);
$r = req("PUT", "/ck/badcrc.bin", $bad,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && $r->{code} eq "BadDigest",
    "bad CRC: $r->{status} $r->{code}");
ok(!-e "$data/buckets/ck/badcrc.bin", "bad CRC stores nothing");
# overwrite attempt on good.bin
$r = req("PUT", "/ck/good.bin", $bad,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && obj_bytes("$data/buckets/ck/good.bin") eq $payload,
    "bad CRC leaves existing object intact");

# 3. Truncated chunk (connection ends mid chunk data).
my $trunc = substr($good, 0, 5000);
$r = req("PUT", "/ck/trunc.bin", $trunc,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/trunc.bin",
    "truncated chunk: $r->{status} $r->{code}, nothing stored");

# 4. Bad hex size.
my $badhex = "zz\r\n" . substr($payload, 0, 10) . "\r\n0\r\n\r\n";
$r = req("PUT", "/ck/badhex.bin", $badhex,
    aws_headers(10, undef), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/badhex.bin",
    "bad hex size: $r->{status} $r->{code}, nothing stored");
my $bare_lf = "a\n0123456789\n0\n\n";
$r = req("PUT", "/ck/barelf.bin", $bare_lf, aws_headers(10, undef), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/barelf.bin",
    "bare LF chunk framing: $r->{status}, nothing stored");

# 5. Oversized chunk (declares more than x-amz-decoded-content-length).
my $over = sprintf("%x\r\n", $plen + 1000) . $payload . "\r\n0\r\n\r\n";
$r = req("PUT", "/ck/over.bin", $over, aws_headers($plen, undef), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/over.bin",
    "oversized chunk: $r->{status} $r->{code}, nothing stored");

# 6. Missing trailer (x-amz-trailer declares one, body has none).
my $notr = chunked_body($payload, 8192, []);
$r = req("PUT", "/ck/notrailer.bin", $notr,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/notrailer.bin",
    "missing trailer: $r->{status} $r->{code}, nothing stored");

# 7. Decoded length mismatch.
$r = req("PUT", "/ck/mismatch.bin", $good,
    aws_headers($plen + 1, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/mismatch.bin",
    "decoded length mismatch: $r->{status} $r->{code}, nothing stored");

# 8. Signed streaming: clear 400, no hang, nothing stored.
$r = req("PUT", "/ck/signed.bin", "",
    [@{ aws_headers($plen, "x-amz-checksum-crc64nvme") },
     "Expect: 100-continue"],
    "STREAMING-AWS4-HMAC-SHA256-PAYLOAD");
ok($r->{status} == 400 && $r->{code} eq "NotImplemented" &&
    $r->{raw} !~ /100 Continue/ && !-e "$data/buckets/ck/signed.bin",
    "signed streaming: $r->{status} $r->{code}");

# 9. Checksum algorithms: verified ones good/bad, others refused by name.
for my $alg (qw(crc32 crc32c sha1 sha256 sha512 md5)) {
    my $v = cksum($alg, $payload);
    my $b = chunked_body($payload, 8192, ["x-amz-checksum-$alg:$v"]);
    $r = req("PUT", "/ck/alg-$alg.bin", $b,
        aws_headers($plen, "x-amz-checksum-$alg"), $STREAM);
    ok($r->{status} == 200, "$alg trailer good: $r->{status} $r->{code}");
    my $wrong = ($v =~ /^A/ ? "B" : "A") . substr($v, 1);
    $b = chunked_body($payload, 8192, ["x-amz-checksum-$alg:$wrong"]);
    $r = req("PUT", "/ck/algbad-$alg.bin", $b,
        aws_headers($plen, "x-amz-checksum-$alg"), $STREAM);
    ok($r->{status} == 400 && $r->{code} eq "BadDigest" &&
        !-e "$data/buckets/ck/algbad-$alg.bin",
        "$alg trailer bad: $r->{status} $r->{code}");
}
for my $alg (qw(xxhash64 xxhash3 xxhash128)) {
    my $b = chunked_body($payload, 8192,
        ["x-amz-checksum-$alg:AAAAAAAAAAAAAAAAAAAAAA=="]);
    $r = req("PUT", "/ck/unsup-$alg.bin", $b,
        aws_headers($plen, "x-amz-checksum-$alg"), $STREAM);
    ok($r->{status} == 400 && $r->{code} eq "NotImplemented" &&
        $r->{raw} =~ /\Q$alg\E/ && !-e "$data/buckets/ck/unsup-$alg.bin",
        "$alg trailer refused by name: $r->{status} $r->{code}");
}

# 10. Plain HTTP chunked without aws-chunked, and plain Content-Length PUT.
my $pc = chunked_body($payload, 1000, []);
$r = req("PUT", "/ck/plainchunk.bin", $pc, ["Transfer-Encoding: chunked"],
    "UNSIGNED-PAYLOAD");
ok($r->{status} == 200 && $r->{crc} eq $crc_b64,
    "plain chunked PUT: $r->{status}");
$r = req("PUT", "/ck/plain.bin", $payload, ["Content-Length: $plen"],
    "UNSIGNED-PAYLOAD");
ok($r->{status} == 200 && $r->{crc} eq $crc_b64,
    "plain Content-Length PUT echoes crc64nvme: $r->{status} $r->{crc}");
$r = req("PUT", "/ck/both.bin", $payload,
    ["Transfer-Encoding: chunked", "Content-Length: $plen"],
    "UNSIGNED-PAYLOAD");
ok($r->{status} == 400, "Transfer-Encoding + Content-Length: $r->{status}");

# 11. Multipart UploadPart, aws-chunked.
$r = req("POST", "/ck/mp.bin?uploads=", "", ["Content-Length: 0"],
    "UNSIGNED-PAYLOAD");
my ($uid) = $r->{raw} =~ m{<UploadId>([^<]+)</UploadId>};
ok(defined $uid, "multipart init");
$uid //= "none";
my $part = chunked_body($payload, 8192,
    ["x-amz-checksum-crc64nvme:$crc_b64"]);
$r = req("PUT", "/ck/mp.bin?partNumber=1&uploadId=$uid", $part,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 200 && $r->{crc} eq $crc_b64,
    "UploadPart aws-chunked good: $r->{status}");
$r = req("PUT", "/ck/mp.bin?partNumber=1&uploadId=$uid", $bad,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
my $p1 = "$data/buckets/ck/.multipart/$uid/1";
ok($r->{status} == 400 && $r->{code} eq "BadDigest" && -f $p1 && do {
    open my $f, "<:raw", $p1; local $/; <$f> } eq $payload,
    "UploadPart bad CRC: $r->{status} $r->{code}, earlier part intact");
$r = req("PUT", "/ck/mp.bin?partNumber=2&uploadId=$uid", $trunc,
    aws_headers($plen, "x-amz-checksum-crc64nvme"), $STREAM);
ok($r->{status} == 400 && !-e "$data/buckets/ck/.multipart/$uid/2",
    "UploadPart truncated: $r->{status}, no part stored");

my @tmp = grep { /\.tmp\./ } glob("$data/buckets/ck/* $data/buckets/ck/.multipart/$uid/*");
ok(@tmp == 0, "no temp files left (@tmp)");

exit($fails ? 1 : 0);
PL
perl "$WORK/t.pl" || fail "aws-chunked cases"

echo "PASS: 15-aws-chunked"
