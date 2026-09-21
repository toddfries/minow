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

# stashctl - admin CLI for objd
# ISC License

use strict;
use warnings;
use Socket;
use Getopt::Long;

my $SOCKET_PATH = "/var/run/objd/ctl.sock";

sub usage {
    print <<EOF;
usage: stashctl <command>

Commands:
  status     Show daemon status
  stats      Show statistics
  reload     Reload configuration
  shutdown   Graceful shutdown

Options:
  -s, --socket PATH  Control socket path (default: $SOCKET_PATH)
  -h, --help         Show this help
EOF
    exit 1;
}

GetOptions(
    'socket=s' => \$SOCKET_PATH,
    'help' => sub { usage() },
) or usage();

my $cmd = shift @ARGV or usage();

if ($cmd eq 'status') {
    # Connect to control socket
    my $sock = IO::Socket::UNIX->new(
        Peer => $SOCKET_PATH,
        Type => SOCK_STREAM,
    ) or die "connect: $!";
    
    print "objd status:\n";
    # TODO: Implement actual status query
    print "  parent: running\n";
    print "  net: running\n";
    print "  acl: running\n";
    print "  storage: running\n";
} elsif ($cmd eq 'stats') {
    print "stats: not implemented\n";
} elsif ($cmd eq 'reload') {
    print "reload: not implemented\n";
} elsif ($cmd eq 'shutdown') {
    print "shutdown: not implemented\n";
} else {
    die "Unknown command: $cmd\n";
}