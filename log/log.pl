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

# log.pl - Centralized logging for objd
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);

$| = 1;

# Read config from parent via stdin (imsg format: len:4, type:1, payload)
my $config = "";
{
    my $hdr = read_full(4);
    die "no config header" unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    die "bad config length" if !defined $len || $len < 1 || $len > 16384;
    my $data = read_full($len);
    die "no config payload" unless defined $data;
    # Format: len:4, type:1, payload...
    $config = substr($data, 1);
}
my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, $config;

# Drop privileges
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

print STDERR "log: started\n";

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr = read_full(4);
    last unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    last if !defined $len || $len < 1 || $len > 16384;
    my $data = read_full($len);
    last unless defined $data;
    
    # Format: len:4, type:1, payload...
    my $type = ord(substr($data, 0, 1));
    my $payload = substr($data, 1);
    
    # Just log it
    print STDERR "LOG: $payload\n";
    
    my $resp = "1\0OK";
    my $out_payload = pack("C a*", 3, $resp);
    my $out = pack("N a*", length($out_payload), $out_payload);
    print STDOUT $out;
}

sub read_full {
    my ($n) = @_;
    my $buf = "";
    while (length($buf) < $n) {
        my $chunk;
        my $got = read(STDIN, $chunk, $n - length($buf));
        return if !defined $got || $got == 0;
        $buf .= $chunk;
    }
    return $buf;
}