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

# objd - Minimal Object Works parent daemon
# ISC License
# Forwards control imsg frames and, with SCM_RIGHTS, one client fd.
# Object bytes are not read here.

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
use ObjdPriv;
use Socket qw(AF_UNIX SOCK_STREAM);
use IO::Handle;
use Fcntl qw(F_SETFD);
use POSIX qw(setsid setuid setgid getpwnam sigprocmask SIG_BLOCK SIG_SETMASK SIGCHLD);

$| = 1;
$SIG{PIPE} = "IGNORE";

my $VERSION = "0.1.0";

my $LISTEN_ADDR = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
my $USER = $ENV{OBJD_USER} // "todd";
my $DATA_DIR = $ENV{OBJD_DATA_DIR} // "/var/minow";
my $BUF_SIZE = $ENV{OBJD_BUF_SIZE} // 65536;
my $POOL_COUNT = $ENV{OBJD_POOL_COUNT} // 128;
my $FSYNC_DATA = $ENV{OBJD_FSYNC_DATA} // 1;

# name -> { pid, sock }
my %children;

$SIG{TERM} = $SIG{INT} = sub { shutdown_all(); exit 0; };
$SIG{CHLD} = sub { reap_children() };
$SIG{HUP}  = sub { reload_config() };

# One duplex socketpair per child. stdin and stdout in the child are
# both this socket, so SCM_RIGHTS can ride with the control frame.
sub create_socketpair {
    socketpair(my $parent, my $child, AF_UNIX, SOCK_STREAM, 0)
        or die "socketpair: $!";
    $_->autoflush(1) for ($parent, $child);
    binmode($parent, ":unix");
    binmode($child, ":unix");
    return ($parent, $child);
}

sub launch_child {
    my ($name, $script, $parent_sock, $child_sock) = @_;

    my $pid = fork();
    die "fork: $!" unless defined $pid;

    if ($pid == 0) {
        open STDIN, "<&", $child_sock or die "dup stdin: $!";
        open STDOUT, ">&", $child_sock or die "dup stdout: $!";
        # dup() is specified to clear FD_CLOEXEC; say it again so exec
        # cannot drop the imsg socket.
        fcntl(STDIN, F_SETFD, 0) or die "fcntl stdin: $!";
        fcntl(STDOUT, F_SETFD, 0) or die "fcntl stdout: $!";
        close $child_sock;
        close $parent_sock;
        for my $fd (3 .. 255) {
            POSIX::close($fd);
        }
        exec($^X, $script) or die "exec $script: $!";
    }

    close $child_sock;
    $children{$name} = { pid => $pid, sock => $parent_sock };
    print "Launched $name (pid $pid)\n";
    return $pid;
}

sub imsg_send {
    my ($sock, $type, $data, $fd) = @_;
    return Stash::imsg_send(fileno($sock), $type, $data // "", $fd // -1);
}

sub forward {
    my ($ch, $type, $data, $fd, $label) = @_;
    if (!$ch) {
        print STDERR "objd: no $label process\n";
        POSIX::close($fd) if defined $fd && $fd >= 0;
        return;
    }
    my $rc = imsg_send($ch->{sock}, $type, $data, $fd);
    if ($rc != 0) {
        print STDERR "objd: forward to $label failed: $!\n";
    }
    POSIX::close($fd) if defined $fd && $fd >= 0;
}

# Type 4 (BODY) is not a data path. A client fd is forwarded, not bytes.
sub route_message {
    my ($src_name, $type, $data, $fd) = @_;
    $fd = -1 if !defined $fd;

    if ($type == 4) {
        print STDERR "objd: BODY frame from $src_name rejected\n";
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($src_name eq "net" && $type == 2) {
        my ($method) = split /\0/, $data, 2;
        if (defined $method && ($method eq "PUT" || $method eq "GET" ||
            $method eq "HEAD" || $method eq "DELETE" || $method eq "LIST" ||
            $method eq "MKBUCKET" || $method eq "RMBUCKET" ||
            $method eq "LISTBUCKETS" ||
            $method eq "MPU_INIT" ||
            $method eq "MPU_PART" || $method eq "MPU_COMPLETE" ||
            $method eq "MPU_ABORT")) {
            forward($children{storage}, 2, $data, $fd, "storage");
        } else {
            forward($children{acl}, 2, $data, -1, "acl");
            POSIX::close($fd) if $fd >= 0;
        }
        return;
    }
    if ($src_name eq "acl" && $type == 3) {
        forward($children{net}, 3, $data, -1, "net");
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    # storage writes HTTP on the client fd. It does not send the object back.
    if ($fd >= 0) {
        POSIX::close($fd);
    }
}

sub reap_children {
    while ((my $pid = waitpid(-1, POSIX::WNOHANG)) > 0) {
        for my $name (keys %children) {
            if ($children{$name}{pid} == $pid) {
                print "Child $name (pid $pid) exited\n";
                delete $children{$name};
                last;
            }
        }
    }
}

# Pids of children still in the table. Only defined, positive integers:
# a reaped child is deleted from %children, and a name whose socket closed
# is deleted too, so never signal anything that is not a live numeric pid.
sub child_pids {
    my @pids;
    for my $name (sort keys %children) {
        next unless exists $children{$name};
        my $pid = $children{$name}{pid};
        push @pids, $pid if defined $pid && $pid =~ /\A[1-9][0-9]*\z/;
    }
    return @pids;
}

sub shutdown_all {
    print "Shutting down...\n";
    # Block SIGCHLD while the table is read and children are signalled, so
    # the reaper cannot delete an entry between exists and the lookup (that
    # lookup would autovivify an empty entry and kill(undef) warns
    # "Can't kill a non-numeric process ID").
    my $block = POSIX::SigSet->new(SIGCHLD);
    my $old = POSIX::SigSet->new;
    sigprocmask(SIG_BLOCK, $block, $old);
    for my $name (sort keys %children) {
        next unless exists $children{$name};
        my $sock = $children{$name}{sock};
        imsg_send($sock, 5, "", -1) if defined $sock;
    }
    kill TERM => $_ for child_pids();
    sigprocmask(SIG_SETMASK, $old, undef);
    sleep 1;
    sigprocmask(SIG_BLOCK, $block, $old);
    kill KILL => $_ for child_pids();
    sigprocmask(SIG_SETMASK, $old, undef);
}

sub build_config {
    return join("\0",
        "data_dir=$DATA_DIR",
        "user=$USER",
        "buf_size=$BUF_SIZE",
        "pool_count=$POOL_COUNT",
        "fsync_data=$FSYNC_DATA",
        ""
    );
}

sub reload_config {
    print "Reloading config...\n";
    my $config = build_config();
    for my $name (keys %children) {
        imsg_send($children{$name}{sock}, 1, $config, -1);
    }
}

sub drop_privs {
    my ($user) = @_;
    ObjdPriv::drop_privileges($user, "objd");
}

print "objd $VERSION starting\n";
print "Listen: $LISTEN_ADDR\n";
print "User: $USER\n";
print "Data dir: $DATA_DIR\n";

my ($net_p, $net_c) = create_socketpair();
my ($acl_p, $acl_c) = create_socketpair();
my ($sto_p, $sto_c) = create_socketpair();
my ($log_p, $log_c) = create_socketpair();

# Refuse before any child starts when this process cannot run as $USER,
# so a non-root start for another user leaves no children behind.
ObjdPriv::check_can_run_as($USER, "objd");

$ENV{OBJD_CHILD} = 1;
launch_child("net", "net/net.pl", $net_p, $net_c);
launch_child("acl", "acl/acl.pl", $acl_p, $acl_c);
launch_child("storage", "storage/storage.pl", $sto_p, $sto_c);
launch_child("log", "log/log.pl", $log_p, $log_c);

if (!($ENV{OBJD_FOREGROUND} // 0)) {
    fork && exit;
    setsid();
    fork && exit;
    chdir "/";
    open STDIN, "<", "/dev/null";
    open STDOUT, ">", "/dev/null";
    open STDERR, ">", "/dev/null";
}

# Process title "objd: parent", after backgrounding. Children are exec'd
# and set their own role at the start of their run.
Stash::set_title("objd", "parent");

drop_privs($USER);

my $config = build_config();
for my $name (keys %children) {
    my $rc = imsg_send($children{$name}{sock}, 1, $config, -1);
    die "config to $name failed: $!\n" if $rc != 0;
}

print "objd running (pid $$)\n";
Stash::pledge("stdio proc sendfd recvfd") == 0 or die "objd: pledge: $!";
while (1) {
    reap_children();
    my @names = keys %children;
    my $rin = "";
    for my $name (@names) {
        vec($rin, fileno($children{$name}{sock}), 1) = 1;
    }
    my $nfound = select($rin, undef, undef, 1);
    if (!defined $nfound) {
        next if $!{EINTR};
        die "select: $!";
    }
    next if $nfound == 0;

    for my $name (@names) {
        my $ch = $children{$name};
        next unless $ch;
        my $sock = $ch->{sock};
        next unless vec($rin, fileno($sock), 1);
        my ($type, $payload, $fd) = Stash::imsg_recv(fileno($sock));
        if (!defined $type || $type < 0) {
            print STDERR "objd: $name closed\n";
            POSIX::close($fd) if defined $fd && $fd >= 0;
            delete $children{$name};
            next;
        }
        route_message($name, $type, $payload // "", $fd);
    }
}
