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

# shuttle.pl - one vehicle on the disk leg of the circuit.
# The parent socket is control only. Object bytes move on the socketpair
# to net, and only inside libstash.

use strict;
use warnings;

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
Stash::set_title("objd", "shuttle");
use ObjdPriv;
use POSIX ();
use IO::Select;

$| = 1;
$SIG{PIPE} = "IGNORE";
$SIG{TERM} = $SIG{INT} = sub { exit 0; };

die "shuttle: must be started by objd\n" unless $ENV{OBJD_CHILD};
binmode(STDIN, ":unix");
binmode(STDOUT, ":unix");

my $IB = Stash::Imsg->new(fileno(STDIN)) or die "shuttle: imsgbuf_init: $!\n";
my ($type, $payload, $fd) = $IB->recv;
die "shuttle: no config\n" if !defined $type || $type != Stash::MSG_CONFIG;
POSIX::close($fd) if defined $fd && $fd >= 0;

my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, ($payload // "");
my $user = $cfg{user} // "_stash";
ObjdPriv::drop_privileges($user, "shuttle");

my $data_dir = $cfg{data_dir} // "/var/minow";
my $buf_size = $cfg{buf_size} // 262144;
my $pool_count = $cfg{pool_count} // 128;
my $fsync_data = $cfg{fsync_data} // 1;
my $rc = Stash::init($data_dir, $buf_size, $pool_count, $fsync_data);
die "shuttle: stash_init failed: $rc\n" if $rc != 0;
print STDERR "shuttle: started, data_dir=$data_dir\n";
for my $d (split /:/, $data_dir) {
    next if $d eq "";
    Stash::unveil($d, "rwc") == 0 or die "shuttle: unveil $d: $!";
}
Stash::unveil() == 0 or die "shuttle: unveil lock: $!";
# flock: SQLite takes its database lock with fcntl. Without this
# promise that call aborts the process.
Stash::pledge("stdio rpath wpath cpath flock recvfd") == 0
    or die "shuttle: pledge: $!";
$IB->send(Stash::MSG_ACK, "R\0shuttle") == 1 or die "shuttle: ready: $!\n";

my $link;

# A DATA frame can be larger than the space left in the socket. Read
# interest alone never retries that write, and net waits forever for the
# rest of the frame. Wait for write only while bytes are still queued,
# so an idle shuttle does not spin on a socket that is always writable.
while (1) {
    my $rin = "";
    my $win = "";
    my $lfd;
    vec($rin, fileno(STDIN), 1) = 1;
    if (defined $link) {
        $lfd = fileno($link);
        if (defined $lfd && $lfd >= 0) {
            vec($rin, $lfd, 1) = 1;
            vec($win, $lfd, 1) = 1 if Stash::circuit_shuttle_queued();
        }
    }
    my $n = CORE::select($rin, $win, undef, 1);
    next if !defined $n || $n <= 0;
    if (vec($rin, fileno(STDIN), 1)) {
        last if !parent_ready();
    }
    if (defined $lfd && $lfd >= 0 &&
        (vec($rin, $lfd, 1) || ($win ne "" && vec($win, $lfd, 1)))) {
        Stash::circuit_shuttle_once();
    }
}

sub parent_ready {
    return 0 if $IB->read <= 0;
    while (my ($mtype, $body, $cfd) = $IB->get) {
        if (!defined $mtype || $mtype < 0 || $mtype == Stash::MSG_SHUTDOWN) {
            POSIX::close($cfd) if defined $cfd && $cfd >= 0;
            exit 0;
        }
        if ($mtype == Stash::MSG_CIRCUIT && defined $body && $body =~ /\ALINK\0/) {
            if (defined $cfd && $cfd >= 0) {
                open($link, "<&=", $cfd) or die "shuttle: link fd: $!\n";
                if (Stash::circuit_shuttle_link(fileno($link)) != 0) {
                    print STDERR "shuttle: link setup failed\n";
                }
            }
            next;
        }
        POSIX::close($cfd) if defined $cfd && $cfd >= 0;
    }
    return 1;
}
