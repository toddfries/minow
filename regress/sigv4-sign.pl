#!/usr/bin/env perl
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

# Test signer. Not the server. Same SigV4 steps as libstash:
# key date is YYYYMMDD, HMAC is over the ASCII string-to-sign.
# Usage: sigv4-sign.pl --selftest
#        sigv4-sign.pl METHOD PATH HOST[:PORT] [BODYFILE [YYYYMMDDTHHMMSSZ]]
# Prints shell assignments. PATH must already be canonical (no raw space).

use strict;
use warnings;
use Digest::SHA qw(sha256_hex hmac_sha256 hmac_sha256_hex);

my $ACCESS = $ENV{SIGN_ACCESS};
$ACCESS = "minow" if !defined $ACCESS || $ACCESS eq "";
my $SECRET = $ENV{SIGN_SECRET};
$SECRET = "change-me" if !defined $SECRET || $SECRET eq "";

sub string_to_sign {
    my ($datetime, $canonical) = @_;
    my $date = substr($datetime, 0, 8);
    my $scope = "$date/us-east-1/s3/aws4_request";
    return "AWS4-HMAC-SHA256\n$datetime\n$scope\n" . sha256_hex($canonical);
}

sub signing_key {
    my ($secret, $date) = @_;
    my $kdate = hmac_sha256($date, "AWS4" . $secret);
    my $kregion = hmac_sha256("us-east-1", $kdate);
    my $kservice = hmac_sha256("s3", $kregion);
    return hmac_sha256("aws4_request", $kservice);
}

sub sign_canonical {
    my ($datetime, $canonical, $secret) = @_;
    my $date = substr($datetime, 0, 8);
    my $sts = string_to_sign($datetime, $canonical);
    return hmac_sha256_hex($sts, signing_key($secret, $date));
}

sub selftest {
    my $canon =
        "GET\n" .
        "/test.txt\n" .
        "\n" .
        "host:examplebucket.s3.amazonaws.com\n" .
        "range:bytes=0-9\n" .
        "x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n" .
        "x-amz-date:20130524T000000Z\n" .
        "\n" .
        "host;range;x-amz-content-sha256;x-amz-date\n" .
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    my $sig = sign_canonical("20130524T000000Z", $canon,
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
    my $expect = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
    if ($sig ne $expect) {
        print STDERR "selftest got $sig\n";
        exit 1;
    }
    exit 0;
}

sub now_amz {
    my @g = gmtime;
    return sprintf("%04d%02d%02dT%02d%02d%02dZ",
        $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0]);
}

sub sh_sq {
    my ($s) = @_;
    $s =~ s/'/'\\''/g;
    return "'$s'";
}

if (@ARGV && $ARGV[0] eq "--selftest") {
    selftest();
}

my ($method, $path, $host, $bodyfile, $date) = @ARGV;
die "usage: sigv4-sign.pl METHOD PATH HOST [BODYFILE [DATE]]\n"
    unless defined $method && defined $path && defined $host;
$method = uc $method;
die "path must already be canonical\n"
    if $path !~ m{\A/[A-Za-z0-9._~/%-]*\z};
$date = now_amz() if !defined $date || $date eq "";
die "bad date\n" if $date !~ /^\d{8}T\d{6}Z$/;

my $body = "";
if (defined $bodyfile && $bodyfile ne "" && $bodyfile ne "-") {
    open my $fh, "<:raw", $bodyfile or die "open $bodyfile: $!";
    local $/;
    $body = <$fh> // "";
    close $fh;
}
my $hash = sha256_hex($body);
# SIGN_HEADERS is extra signed headers, one "name:value" per line.
# Names are lowercased and the signed list is sorted, so the default
# set stays host;x-amz-content-sha256;x-amz-date when this is unset.
my %hdr = (
    host => $host,
    "x-amz-content-sha256" => $hash,
    "x-amz-date" => $date,
);
if (defined $ENV{SIGN_HEADERS} && $ENV{SIGN_HEADERS} ne "") {
    for my $line (split /\n/, $ENV{SIGN_HEADERS}) {
        next if $line eq "";
        my ($n, $v) = split /:/, $line, 2;
        die "bad SIGN_HEADERS line\n" if !defined $n || !defined $v;
        $n =~ s/\A\s+|\s+\z//g;
        $v =~ s/\A\s+|\s+\z//g;
        $hdr{lc $n} = $v;
    }
}
my $signed = join ";", sort keys %hdr;
my $canon_hdr = "";
for my $n (sort keys %hdr) {
    $canon_hdr .= "$n:$hdr{$n}\n";
}
my $query = $ENV{SIGN_QUERY} // "";
my $canon = "$method\n$path\n$query\n" .
    $canon_hdr .
    "\n$signed\n$hash";
my $sig = sign_canonical($date, $canon, $SECRET);
my $cred_date = substr($date, 0, 8);
my $auth = "AWS4-HMAC-SHA256 Credential=$ACCESS/$cred_date/us-east-1/s3/aws4_request, " .
    "SignedHeaders=$signed, Signature=$sig";

print "amzdate=", sh_sq($date), "\n";
print "payloadhash=", sh_sq($hash), "\n";
print "authorization=", sh_sq($auth), "\n";
