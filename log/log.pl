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

# Read config from parent via stdin (imsg format: 4-byte len + payload)
my $config = "";
{
    my $hdr;
    read(STDIN, $hdr, 4) == 4 or die "no config header";
    my ($len) = unpack("N", $hdr);
    read(STDIN, $config, $len) == $len or die "no config payload";
}
my %cfg = map { split /=/ } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "todd";
my @pw = getpwnam($user) or die "User $user not found";
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

print "log: started\n";

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr;
    last unless read(STDIN, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    last if $len > 16384;
    my $data;
    last unless read(STDIN, $data, $len) == $len;
    
    # Just log it
    print STDERR "LOG: $data\n";
    
    my $resp = "1\0OK";
    my $out = pack("N N/a*", 3, $resp);
    print STDOUT $out;
}