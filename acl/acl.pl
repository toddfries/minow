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
# Process title "objd: acl" (before pledge).
Stash::set_title("objd", "acl");
use ObjdPriv;
use Time::Local qw(timegm);
use FindBin qw($Bin);
require DynaLoader;

$| = 1;
binmode(STDIN, ":unix");
binmode(STDOUT, ":unix");

# One imsgbuf on the parent socket (stdin and stdout are both that socket).
my $IB = Stash::Imsg->new(fileno(STDIN)) or die "acl: imsgbuf_init: $!\n";
my $config = "";
{
    my ($type, $payload, $fd) = $IB->recv;
    die "acl: no config\n" if !defined $type || $type != Stash::MSG_CONFIG;
    POSIX::close($fd) if defined $fd && $fd >= 0;
    $config = $payload // "";
}
my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, $config;

# Read the credentials while still root: /etc/minow.conf is 0600 root.
# This has to come before the privilege drop below.
my $conf_path = $ENV{OBJD_CONF} // "/etc/minow/minow.conf";
my %credentials = load_conf($conf_path);
my $state_dir = $cfg{state_dir} // "";
my $global_db = $state_dir ne "" ? "$state_dir/global.db" : "";
{
    my $mfd = $ENV{OBJD_MASTER_FD};
    if (defined $mfd && $mfd =~ /\A[0-9]+\z/ && $global_db ne "" &&
        open(my $mfh, "<&=", $mfd)) {
        my $key = "";
        my $n = read($mfh, $key, 32);
        if (defined $n && $n == 32) {
            if (Stash::global_open($global_db, $key) == 0) {
                for my $ak (keys %credentials) {
                    Stash::global_import($ak, $credentials{$ak});
                    Stash::wipe($credentials{$ak});
                }
                $credentials{_global} = 1;
            } else {
                print STDERR "acl: global db open failed\n";
            }
            Stash::wipe($key);
        }
    }
}

my $user = $cfg{user} // "_stash";
if ($credentials{_global} && $global_db ne "") {
    chmod 0600, $global_db;
    if ($> == 0) {
        my @pw = getpwnam($user);
        if (@pw) {
            chown $pw[2], $pw[3], $global_db;
            chown $pw[2], $pw[3], $state_dir if $state_dir ne "";
        }
    }
}
# The build tree's obj/ is often mode 0770 and owned by the person who
# ran make. _stash cannot search it. Load the verifier while this
# process can still read the file; the mapping survives the drop.
load_sigv4();
ObjdPriv::drop_privileges($user, "acl");

if (!%credentials) {
    print STDERR "acl: no keys in the configuration file or the global "
        . "database; denying every request\n";
}

print STDERR "acl: started\n";

# %credentials (access key -> secret) comes from load_conf above.
# Unknown keys never reach HMAC. With none loaded every request is denied.

# The global database stays open. The master key file does not: it was
# read from the descriptor the parent passed, and the path is root-only.
if ($state_dir ne "") {
    Stash::unveil($state_dir, "rwc") == 0 or die "acl: unveil state: $!";
}
Stash::unveil() == 0 or die "acl: unveil lock: $!";
Stash::pledge("stdio unix recvfd rpath wpath cpath flock") == 0
    or die "acl: pledge: $!";
$IB->send(Stash::MSG_ACK, "R\0acl") == 1 or die "acl: ready: $!\n";

use constant SKEW_MAX => 900;

# "id.N" of the request being decided, for the log lines.
my $LOG_LABEL = "";

# Access key named by the request, for "ak=": from the Authorization
# header's Credential=, else from a presigned query's X-Amz-Credential=.
# Only the key is taken; the signature and the rest of the query are never
# logged. "-" when there is none.
sub access_key_of {
    my ($headers, $query) = @_;
    my $ak;
    my $auth = $headers->{authorization};
    if (defined $auth && $auth =~ /Credential=\s*([^\/\s,]+)/) {
        $ak = $1;
    } elsif (defined $query) {
        for my $pair (split /&/, $query) {
            my ($k, $v) = split /=/, $pair, 2;
            next if !defined $k || lc($k) ne "x-amz-credential";
            $v //= "";
            $v =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;
            ($ak) = split /\//, $v, 2;
            last;
        }
    }
    return "-" if !defined $ak || $ak eq "";
    return Stash::log_clean($ak, 128);
}

# "/path" without the query string (a presigned query holds the signature).
sub path_of {
    my ($path) = @_;
    $path = "/" if !defined $path || $path eq "";
    return Stash::log_clean($path);
}

while (1) {
    my ($type, $payload, $fd) = $IB->recv;
    last if !defined $type || $type < 0;
    POSIX::close($fd) if defined $fd && $fd >= 0;
    last if $type == Stash::MSG_SHUTDOWN;
    if ($type == Stash::MSG_CTL) {
        my $reply = "err: no global db";
        if ($credentials{_global}) {
            $reply = Stash::global_ctl($payload // "") // "err: ctl";
        }
        $IB->send(Stash::MSG_CTL, $reply, -1);
        if (defined $payload && $payload ne "") {
            Stash::wipe($payload);
        }
        next;
    }
    next unless $type == Stash::MSG_AUTH_REQ;

    # The request header carries the connection id and request number.
    my ($cid, undef, undef, $rest, $reqno) = Stash::req_unpack($payload);
    $LOG_LABEL = defined $rest ? Stash::req_label($cid, $reqno) : "";
    decide_auth($rest // "");
    $LOG_LABEL = "";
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
    # A restarted acl cannot open $path (the parent dropped root), so objd
    # hands it the descriptor it opened as root, as OBJD_CONF_FD.
    my $cfd = $ENV{OBJD_CONF_FD};
    if (defined $cfd && $cfd =~ /\A[0-9]+\z/ && open($fh, "<&=", $cfd)) {
        seek($fh, 0, 0);
    } elsif (!open($fh, "<", $path)) {
        print STDERR "acl: cannot read $path: $!\n";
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
        $val =~ s/\A"(.*)"\z/$1/s if $val =~ /\A".*"\z/s;
        $val =~ s/\A'(.*)'\z/$1/s if $val =~ /\A'.*'\z/s;
        # user= and idle limits are read by the objd parent.
        next if $var eq "user" || $var eq "io_timeout"
            || $var eq "keepalive_idle" || $var eq "max_conns"
            || $var eq "sock_buf" || $var eq "listen"
            || $var eq "data_dir" || $var eq "foreground"
            || $var eq "patrol_bps" || $var eq "patrol_iops"
            || $var eq "patrol_interval" || $var eq "patrol_verify_days"
            || $var eq "patrol_scan_interval";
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
        print STDERR "acl: no credential= in $path\n";
    } else {
        print STDERR "acl: loaded " . scalar(keys %cred)
            . " credential(s) from $path\n";
    }
    return %cred;
}

sub load_sigv4 {
    my @try = ("$Bin/obj/StashSig.so", "$Bin/StashSig.so");
    my $path;
    for my $p (@try) {
        if (-f $p) { $path = $p; last; }
    }
    die "acl: StashSig.so not found (tried @try)\n" unless $path;
    my $lib = DynaLoader::dl_load_file($path, 0)
        or die "acl: dlopen $path: " . DynaLoader::dl_error() . "\n";
    my $sym = DynaLoader::dl_find_symbol($lib, "boot_StashSig")
        or die "acl: boot_StashSig missing in $path\n";
    my $xs = DynaLoader::dl_install_xsub("StashSig::bootstrap", $sym, $path);
    $xs->("StashSig", "0.1");
}

# Leading 'A' so net does not treat this as a storage response.
# $extra: { ak =>, method =>, path => } for the connection log line.
sub reply_auth {
    my ($ok, $msg, $extra, $place) = @_;
    $msg //= "";
    $extra //= {};
    $place //= "";
    my $label = $LOG_LABEL ne "" ? "$LOG_LABEL " : "";
    my $ak = $extra->{ak} // "-";
    if ($ok) {
        print STDERR "acl: ${label}allow ak=$ak\n";
    } else {
        print STDERR "acl: ${label}deny " . Stash::log_clean($msg, 64) . " "
            . Stash::log_clean($extra->{method} // "-", 16) . " "
            . path_of($extra->{path}) . " ak=$ak\n";
    }
    $IB->send(Stash::MSG_AUTH_REPLY,
        join("\0", "A", $ok ? "1" : "0", $msg, $place)) == 1
        or die "acl: imsg send: $!\n";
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
    my %logx;
    if (@parts < 7 || ($parts[0] // "") ne "AUTH") {
        reply_auth(0, "not auth", \%logx);
        return;
    }
    my (undef, $method, $path, $query, undef, undef, $body_len, @rest) = @parts;
    %logx = (method => $method, path => $path);
    if (!defined $body_len || $body_len !~ /^\d+$/) {
        reply_auth(0, "bad length", \%logx);
        return;
    }
    my %headers;
    for my $part (@rest) {
        next if !defined $part || $part eq "";
        my ($k, $v) = split /=/, $part, 2;
        next unless defined $k && defined $v;
        $headers{lc($k)} = $v;
    }
    $logx{ak} = access_key_of(\%headers, $query);

    if (!%credentials) {
        reply_auth(0, "no credentials configured", \%logx);
        return;
    }

    my $auth = $headers{authorization};
    if (!defined $auth || $auth eq "") {
        reply_auth(0, "missing authorization", \%logx);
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
            reply_auth(0, "unknown key", \%logx);
            return;
        }
        reply_auth(0, "malformed authorization", \%logx);
        return;
    }

    my $secret;
    my ($bucket) = ($path // "") =~ m{\A/([^/]+)};
    $bucket = "" if !defined $bucket;
    if ($credentials{_global}) {
        $secret = Stash::global_secret($access_key);
        if (!defined $secret) {
            reply_auth(0, "unknown key", \%logx);
            return;
        }
        if (Stash::global_permit($access_key, $bucket, $method // "") != 0) {
            Stash::wipe($secret);
            reply_auth(0, "denied", \%logx);
            return;
        }
    } elsif (!exists $credentials{$access_key}) {
        reply_auth(0, "unknown key", \%logx);
        return;
    } else {
        $secret = $credentials{$access_key};
    }

    if ($region ne "us-east-1" || $service ne "s3") {
        reply_auth(0, "bad scope", \%logx);
        return;
    }

    my $amz = $headers{"x-amz-date"};
    if (defined $amz) {
        $amz =~ s/^[ \t]+//;
        $amz =~ s/[ \t]+\z//;
    }
    my $ts = amz_epoch($amz);
    if (!defined $ts) {
        reply_auth(0, "bad date", \%logx);
        return;
    }
    if (substr($amz, 0, 8) ne $date) {
        reply_auth(0, "credential date", \%logx);
        return;
    }
    my $delta = time() - $ts;
    $delta = -$delta if $delta < 0;
    if ($delta > SKEW_MAX) {
        reply_auth(0, "clock skew", \%logx);
        return;
    }

    my %signed_set = map { $_ => 1 } split /;/, $signed;
    if (!$signed_set{host} || !$signed_set{"x-amz-date"}) {
        reply_auth(0, "signed headers", \%logx);
        return;
    }

    my $ph = $headers{"x-amz-content-sha256"};
    $ph = "" if !defined $ph;
    if (StashSig::check_payload_hash($ph, $body_len + 0) != 0) {
        reply_auth(0, "payload hash", \%logx);
        return;
    }

    my $blob = "";
    for my $k (keys %headers) {
        $blob .= $k . "\0" . ($headers{$k} // "") . "\0";
    }
    my $canon = StashSig::canonical($method, $path // "", $query // "",
                                    $blob, $signed, $ph);
    if (!defined $canon) {
        reply_auth(0, "canonical", \%logx);
        return;
    }
    my $rc = StashSig::verify($access_key, $secret, $region, $service,
                              $amz, $signed, $signature, $canon);
    if ($credentials{_global}) {
        Stash::wipe($secret);
    }
    if ($rc != 0) {
        reply_auth(0, "signature", \%logx);
        return;
    }
    my $place = "";
    if ($credentials{_global}) {
        my $p = Stash::global_place($bucket);
        $place = $p if defined $p && $p ne "";
    }
    reply_auth(1, "", \%logx, $place);
}
