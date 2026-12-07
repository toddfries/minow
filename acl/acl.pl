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

# acl.pl - Authorization for objd
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);
BEGIN {
    for my $d ("lib", "../lib") {
        if (-f "$d/Stash.pm") {
            require lib;
            lib->import($d);
            last;
        }
    }
}
use Stash;
use Time::Local qw(timegm);
use FindBin qw($Bin);
require DynaLoader;

$| = 1;
binmode(STDIN, ":unix");
binmode(STDOUT, ":unix");

# Read config from parent via stdin (imsg format: len:4, type:1, payload)
my $config = "";
{
    my $hdr = read_full(4);
    die "no config header" unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    die "bad config length" if !defined $len || $len < 1 || $len > 16384;
    my $data = read_full($len);
    die "no config payload" unless defined $data;
    $config = substr($data, 1);
}
my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, $config;

# Read the credentials while still root: /etc/minow.conf is 0600 root.
# This has to come before the privilege drop below.
my $conf_path = $ENV{OBJD_CONF} // "/etc/minow.conf";
my %credentials = load_conf($conf_path);

my $user = $cfg{user} // "todd";
my @pw = getpwnam($user) or die "User $user not found";
# Supplementary groups first. The daemon starts as root and still carries
# root's groups (wheel, ...) until setgroups replaces them; setgid and
# setuid alone leave them in place. Then gid, then uid.
$) = "$pw[3] $pw[3]";
{
    my @g = split ' ', $);
    shift @g;
    die "setgroups: $!" if grep { $_ != $pw[3] } @g;
}
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

print STDERR "acl: started\n";

# %credentials (access key -> secret) comes from load_conf above.
# Unknown keys never reach HMAC. With none loaded every request is denied.

# FFI::Platypus is not installed. This .so is the libstash binding.
load_sigv4();
Stash::pledge("stdio unix recvfd") == 0 or die "acl: pledge: $!";

use constant SKEW_MAX => 900;

while (1) {
    my $hdr = read_full(4);
    last unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    last if !defined $len || $len < 1 || $len > 16384;
    my $data = read_full($len);
    last unless defined $data;

    my $type = ord(substr($data, 0, 1));
    my $payload = substr($data, 1);
    next unless $type == 2;

    decide_auth($payload);
}

# var=val lines; blank lines and lines starting with # are ignored and
# whitespace around the name and the value is trimmed (no trailing
# comments, so a secret may contain #). The only variable is
#   credential=ACCESSKEY:SECRET
# split on the first colon, so the secret may contain : and =. It may
# repeat. Returns access key => secret. On a missing or empty file the
# returned hash is empty and acl denies everything: there is no default.
sub load_conf {
    my ($path) = @_;
    my %cred;
    my $fh;
    if (!open($fh, "<", $path)) {
        print STDERR "acl: cannot read $path: $!; denying every request\n";
        return %cred;
    }
    my @st = stat($fh);
    if (@st && ($st[2] & 0077)) {
        printf STDERR "acl: warning: %s is mode %04o; it holds secrets, "
            . "use chmod 600 and owner root\n", $path, $st[2] & 07777;
    }
    my $n = 0;
    while (my $line = <$fh>) {
        $n++;
        $line =~ s/\r?\n\z//;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq "" || $line =~ /\A#/;
        my ($var, $val) = split /=/, $line, 2;
        if (!defined $val) {
            print STDERR "acl: $path:$n: not var=val, ignored\n";
            next;
        }
        $var =~ s/\s+\z//;
        $val =~ s/\A\s+//;
        if ($var ne "credential") {
            print STDERR "acl: $path:$n: unknown variable '$var', ignored\n";
            next;
        }
        my ($ak, $sk) = split /:/, $val, 2;
        if (!defined $sk || $ak eq "" || $sk eq "" || $ak =~ m{[/,\s]}) {
            print STDERR "acl: $path:$n: credential must be "
                . "ACCESSKEY:SECRET (key without / , or space), ignored\n";
            next;
        }
        print STDERR "acl: $path:$n: credential for '$ak' replaces an "
            . "earlier one\n" if exists $cred{$ak};
        $cred{$ak} = $sk;
    }
    close($fh);
    if (!%cred) {
        print STDERR "acl: no credential= in $path; denying every request\n";
    } else {
        print STDERR "acl: loaded " . scalar(keys %cred)
            . " credential(s) from $path\n";
    }
    return %cred;
}

sub read_full {
    my ($n) = @_;
    my $buf = "";
    while (length($buf) < $n) {
        my $got = sysread(STDIN, my $chunk, $n - length($buf));
        return if !defined $got || $got == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub load_sigv4 {
    my $path;
    for my $p ("$Bin/obj/StashSig.so", "$Bin/StashSig.so") {
        if (-f $p) { $path = $p; last; }
    }
    die "acl: StashSig.so not found\n" unless $path;
    my $lib = DynaLoader::dl_load_file($path, 0)
        or die "acl: dlopen $path: " . DynaLoader::dl_error() . "\n";
    my $sym = DynaLoader::dl_find_symbol($lib, "boot_StashSig")
        or die "acl: boot_StashSig missing in $path\n";
    my $xs = DynaLoader::dl_install_xsub("StashSig::bootstrap", $sym, $path);
    $xs->("StashSig", "0.1");
}

sub send_frame {
    my ($type, $data) = @_;
    my $payload = pack("C a*", $type, $data // "");
    my $msg = pack("N a*", length($payload), $payload);
    my $off = 0;
    while ($off < length($msg)) {
        my $n = syswrite(STDOUT, $msg, length($msg) - $off, $off);
        die "acl: write: $!\n" if !defined $n || $n == 0;
        $off += $n;
    }
}

# Leading 'A' so net does not treat this as a storage response.
sub reply_auth {
    my ($ok, $msg) = @_;
    $msg //= "";
    if ($ok) {
        print STDERR "acl: allow\n";
    } else {
        print STDERR "acl: deny $msg\n";
    }
    send_frame(3, join("\0", "A", $ok ? "1" : "0", $msg));
}

sub amz_epoch {
    my ($s) = @_;
    return if !defined $s || $s !~ /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/;
    my ($Y, $Mo, $D, $h, $mi, $se) = ($1, $2, $3, $4, $5, $6);
    return if $Mo < 1 || $Mo > 12 || $D < 1 || $D > 31;
    return if $h > 23 || $mi > 59 || $se > 60;
    return timegm($se, $mi, $h, $D, $Mo - 1, $Y);
}

sub decide_auth {
    my ($payload) = @_;
    my @parts = split /\0/, $payload;
    if (@parts < 7 || ($parts[0] // "") ne "AUTH") {
        reply_auth(0, "not auth");
        return;
    }
    my (undef, $method, $path, $query, undef, undef, $body_len, @rest) = @parts;
    if (!defined $body_len || $body_len !~ /^\d+$/) {
        reply_auth(0, "bad length");
        return;
    }
    my %headers;
    for my $part (@rest) {
        next if !defined $part || $part eq "";
        my ($k, $v) = split /=/, $part, 2;
        next unless defined $k && defined $v;
        $headers{lc($k)} = $v;
    }

    if (!%credentials) {
        reply_auth(0, "no credentials configured");
        return;
    }

    my $auth = $headers{authorization};
    if (!defined $auth || $auth eq "") {
        reply_auth(0, "missing authorization");
        return;
    }

    my ($access_key, $date, $region, $service, $signed, $signature);
    if ($auth =~ /^AWS4-HMAC-SHA256\s+Credential=([^,\s]+)\/(\d{8})\/([^\/\s,]+)\/([^\/\s,]+)\/aws4_request\s*,\s*SignedHeaders=([^,\s]+)\s*,\s*Signature=([0-9a-fA-F]{64})\s*$/) {
        ($access_key, $date, $region, $service, $signed, $signature) =
            ($1, $2, $3, $4, $5, $6);
    } else {
        my $key;
        $key = $1 if $auth =~ /Credential=([^\/\s,]+)\//;
        if (defined $key && !exists $credentials{$key}) {
            reply_auth(0, "unknown key");
            return;
        }
        reply_auth(0, "malformed authorization");
        return;
    }

    if (!exists $credentials{$access_key}) {
        reply_auth(0, "unknown key");
        return;
    }
    my $secret = $credentials{$access_key};

    if ($region ne "us-east-1" || $service ne "s3") {
        reply_auth(0, "bad scope");
        return;
    }

    my $amz = $headers{"x-amz-date"};
    if (defined $amz) {
        $amz =~ s/^[ \t]+//;
        $amz =~ s/[ \t]+\z//;
    }
    my $ts = amz_epoch($amz);
    if (!defined $ts) {
        reply_auth(0, "bad date");
        return;
    }
    if (substr($amz, 0, 8) ne $date) {
        reply_auth(0, "credential date");
        return;
    }
    my $delta = time() - $ts;
    $delta = -$delta if $delta < 0;
    if ($delta > SKEW_MAX) {
        reply_auth(0, "clock skew");
        return;
    }

    my %signed_set = map { $_ => 1 } split /;/, $signed;
    if (!$signed_set{host} || !$signed_set{"x-amz-date"}) {
        reply_auth(0, "signed headers");
        return;
    }

    my $ph = $headers{"x-amz-content-sha256"};
    $ph = "" if !defined $ph;
    if (StashSig::check_payload_hash($ph, $body_len + 0) != 0) {
        reply_auth(0, "payload hash");
        return;
    }

    my $blob = "";
    for my $k (keys %headers) {
        $blob .= $k . "\0" . ($headers{$k} // "") . "\0";
    }
    my $canon = StashSig::canonical($method, $path // "", $query // "",
                                    $blob, $signed, $ph);
    if (!defined $canon) {
        reply_auth(0, "canonical");
        return;
    }
    my $rc = StashSig::verify($access_key, $secret, $region, $service,
                              $amz, $signed, $signature, $canon);
    if ($rc != 0) {
        reply_auth(0, "signature");
        return;
    }
    reply_auth(1, "");
}
