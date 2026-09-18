#!/usr/bin/env perl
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