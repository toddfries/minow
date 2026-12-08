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
use FindBin qw($Bin);
BEGIN {
    for my $d ("$Bin/../lib", "lib", "../lib") {
        if (-f "$d/ObjdPriv.pm") {
            require lib;
            lib->import($d);
            last;
        }
    }
}
use POSIX ();
use ObjdPriv;
use Stash;
# Process title "objd: log" (before pledge).
Stash::set_title("objd", "log");

$| = 1;

# One imsgbuf on the parent socket (stdin and stdout are both that socket).
my $IB = Stash::Imsg->new(fileno(STDIN)) or die "log: imsgbuf_init: $!\n";
my $config = "";
{
    my ($type, $payload, $fd) = $IB->recv;
    die "log: no config\n" if !defined $type || $type != Stash::MSG_CONFIG;
    POSIX::close($fd) if defined $fd && $fd >= 0;
    $config = $payload // "";
}
my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "_stash";
ObjdPriv::drop_privileges($user, "log");

# Daemon mode (syslog=1 from the parent): lines go to syslog, ident
# "objd", facility daemon. Foreground: stderr, as before. The regress
# hook OBJD_SYSLOG_FILE appends the syslog lines to a file instead
# (opened before the pledge).
my $use_syslog = ($cfg{syslog} // "0") eq "1";
my $SINK;
if ($use_syslog) {
    my $hook = $ENV{OBJD_SYSLOG_FILE};
    if (defined $hook && $hook ne "") {
        open($SINK, ">>", $hook) or die "log: open $hook: $!\n";
        $SINK->autoflush(1);
    } else {
        Stash::syslog_open("objd");
    }
}

# syslog priority from the line, when it is obvious.
sub line_priority {
    my ($l) = @_;
    return "err" if $l =~ /\b(?:error|failed|failure|fatal|died|aborted)\b/i
        || $l =~ /\b[A-Z][A-Za-z ]*Error\b/;
    return "warning" if $l =~ /\bwarn(?:ing)?\b/i || $l =~ /\b503\b/
        || $l =~ /\bdeny\b/;
    return "info";
}

sub emit {
    my ($line) = @_;
    if (!$use_syslog) {
        print STDERR "$line\n";
        return;
    }
    # Same sanitizing as the connection log: printable ASCII, \xNN
    # otherwise, capped, so one message cannot forge another.
    my $clean = Stash::log_clean($line, 2048);
    my $pri = line_priority($clean);
    if ($SINK) {
        print $SINK "$pri $clean\n";
    } else {
        Stash::syslog_send($pri, $clean);
    }
}

emit("log: started");

# Stop on MSG_SHUTDOWN from the parent, not on SIGTERM, so lines queued
# before the shutdown are still written.
$SIG{TERM} = "IGNORE";

# log only reads and writes its socket and stderr.
Stash::pledge("stdio") == 0 or die "log: pledge: $!\n";
$IB->send(Stash::MSG_ACK, "R\0log") == 1 or die "log: ready: $!\n";

# Main loop: one imsg at a time from the parent, answered with MSG_ACK.
# The "LOG: " line is unchanged (the log format is not yet approved).
while (1) {
    my ($type, $payload, $fd) = $IB->recv;
    last if !defined $type || $type < 0;
    POSIX::close($fd) if defined $fd && $fd >= 0;

    # MSG_LOG: a stderr line of the parent or another child (daemon
    # mode). Anything else keeps the old "LOG: " prefix.
    if ($type == Stash::MSG_LOG) {
        emit($payload // "");
    } elsif (($payload // "") ne "") {
        emit("LOG: " . $payload);
    }
    last if $type == Stash::MSG_SHUTDOWN;

    $IB->send(Stash::MSG_ACK, "1\0OK") == 1 or last;
}
