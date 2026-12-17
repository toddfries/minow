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

# objctl - admin program for objd
use strict;
use warnings;
use Socket qw(AF_UNIX SOCK_STREAM pack_sockaddr_un);
use IO::Handle;

my $sock = $ENV{OBJD_CTL_SOCK} // "/var/run/objd/ctl.sock";
my @args = @ARGV;

sub usage {
    print STDERR <<'EOF';
usage: objctl key gen
       objctl key add
       objctl key list
       objctl key rm ACCESSKEY
       objctl sysctl [name]
       objctl shutdown
       objctl grant add KEY STORE [BUCKET] PERM
       objctl grant rm KEY STORE [BUCKET]
       objctl tenant add NAME
       objctl tenant rm NAME
       objctl subscription add TENANT NAME
       objctl subscription rm TENANT NAME
       objctl store add SUBSCRIPTION NAME
       objctl store rm SUBSCRIPTION NAME
       objctl bucket add STORE NAME
       objctl bucket rm STORE NAME
EOF
    exit 1;
}

sub rand_string {
    my ($alphabet, $n) = @_;
    my $out = "";
    open my $fh, "<", "/dev/urandom" or die "objctl: urandom: $!\n";
    while (length $out < $n) {
        my $b = "";
        read($fh, $b, 1) or die "objctl: urandom: $!\n";
        my $c = substr($alphabet, ord($b) % length($alphabet), 1);
        $out .= $c;
    }
    close $fh;
    return $out;
}

sub talk {
    my ($line) = @_;
    socket(my $s, AF_UNIX, SOCK_STREAM, 0) or die "objctl: socket: $!\n";
    connect($s, pack_sockaddr_un($sock)) or die "objctl: connect $sock: $!\n";
    $s->autoflush(1);
    print $s $line, "\n";
    local $/;
    my $reply = <$s>;
    close $s;
    die "objctl: no reply\n" if !defined $reply;
    if ($reply =~ /\Aerr: /) {
        print STDERR "objctl: $reply";
        exit 1;
    }
    print $reply;
}

usage() if !@args || $args[0] eq "-h" || $args[0] eq "--help";

if ($args[0] eq "key" && ($args[1] // "") eq "gen") {
    my $ak = rand_string("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 20);
    my $sk = rand_string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+", 40);
    print "credential=$ak:$sk\n";
    exit 0;
}

if ($args[0] eq "key" && ($args[1] // "") eq "add") {
    my $ak = rand_string("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 20);
    my $sk = rand_string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+", 40);
    talk("key add $ak $sk");
    print "credential=$ak:$sk\n";
    exit 0;
}

talk(join(" ", @args));
