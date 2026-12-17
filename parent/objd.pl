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
# Forwards imsg(3) messages and, with SCM_RIGHTS, one client fd.
# Object bytes are not read here.

# objd - Minimal Object Works parent daemon
# ISC License
# Forwards imsg(3) messages and, with SCM_RIGHTS, one client fd.
# Object bytes are not read here.
#
# The parent supervises net, acl, storage and log: a child that exits is
# restarted with a backoff; startup is not "done" until every child sent
# its ready ACK, and the backgrounding process only exits 0 then.

use strict;
use warnings;

BEGIN {
    require FindBin;
    my $b = $FindBin::Bin;
    # Next to the script as well as the current directory, so objd starts
    # from any directory (rc.d, or a relative path run from elsewhere).
    for my $d ("lib", "../lib", "$b/../lib", "$b/../../lib") {
        if (-f "$d/Stash.pm") {
            require lib;
            require Cwd;
            # Absolute: the daemon does chdir("/") and its children (and
            # any replacement child) must still find Stash.pm and ObjdPriv.pm.
            my $abs = Cwd::abs_path($d);
            lib->import($abs);
            $ENV{PERL5LIB} = $abs . (defined $ENV{PERL5LIB} && length $ENV{PERL5LIB}
                ? ":$ENV{PERL5LIB}" : "");
            last;
        }
    }
}
use Stash;
use ObjdPriv;
use Socket qw(AF_UNIX SOCK_STREAM SOL_SOCKET MSG_DONTWAIT pack_sockaddr_un);
use IO::Handle;
use Fcntl qw(F_SETFD F_GETFL F_SETFL O_NONBLOCK O_CREAT O_EXCL O_WRONLY);
use Cwd ();
use FindBin qw($Bin);
use Time::HiRes ();
use POSIX qw(setsid setuid setgid getpwnam);

$| = 1;
$SIG{PIPE} = "IGNORE";

my $VERSION = "0.1.0";

sub abs_path_of {
    my ($p) = @_;
    return $p if $p =~ m{\A/};
    my $cwd = Cwd::getcwd();
    $cwd = "" if $cwd eq "/";
    return "$cwd/$p";
}

# Relative paths become absolute before chdir("/").
my $CONF_FH;
my $foreground;
my $DAEMON;

# Daemon mode: the parent's and the children's stderr is a pipe that the
# parent reads and forwards to the log child (MSG_LOG), which sends it to
# syslog. Without this those lines went to /dev/null.
my ($ERR_R, $ERR_W);
my $err_buf = "";
my @err_pending;       # lines waiting for a log child that is not ready
my $ERR_PENDING_MAX = 1000;
my $CONF_PATH = abs_path_of($ENV{OBJD_CONF} // "/etc/minow/minow.conf");
$ENV{OBJD_CONF} = $CONF_PATH;
my $LISTEN_ADDR;
# Setting precedence (Todd, 2026-12-07): the configuration file first,
# overridden by the environment, overridden by command-line arguments
# once those are wired up. A source that is unset or empty does not
# count. TODO(cli): Todd proposed -u for the user and has not approved it
# yet; when he does, pass it as the first (cli) argument below.
sub setting_pick {
    my ($cli, $env, $conf, $default) = @_;
    for my $v ($cli, $env, $conf) {
        return $v if defined $v && $v ne "";
    }
    return $default;
}

# Read as root by acl at its first start; a restarted acl cannot open
# it, so it inherits this descriptor. The parent reads user= from it.
open($CONF_FH, "<", $CONF_PATH) or $CONF_FH = undef;

# Settings the parent takes from the configuration file (acl reads
# credential= itself). Same syntax as acl: var=val, # comments.
sub read_conf_settings {
    my %s;
    return %s if !$CONF_FH;
    seek($CONF_FH, 0, 0);
    while (my $line = <$CONF_FH>) {
        $line =~ s/\r?\n\z//;
        $line =~ s/\A\s+//;
        $line =~ s/\s+\z//;
        next if $line eq "" || $line =~ /\A#/;
        my ($var, $val) = split /=/, $line, 2;
        next if !defined $val;
        $var =~ s/\s+\z//;
        $val =~ s/\A\s+//;
        # listen="[::1]:9000" is the shell form of the same value.
        $val =~ s/\A"(.*)"\z/$1/s if $val =~ /\A".*"\z/s;
        $val =~ s/\A'(.*)'\z/$1/s if $val =~ /\A'.*'\z/s;
        $s{user} = $val if $var eq "user";
        $s{io_timeout} = $val if $var eq "io_timeout";
        $s{keepalive_idle} = $val if $var eq "keepalive_idle";
        $s{max_conns} = $val if $var eq "max_conns";
        $s{sock_buf} = $val if $var eq "sock_buf";
        $s{patrol_bps} = $val if $var eq "patrol_bps";
        $s{patrol_iops} = $val if $var eq "patrol_iops";
        $s{patrol_interval} = $val if $var eq "patrol_interval";
        $s{patrol_verify_days} = $val if $var eq "patrol_verify_days";
        $s{patrol_scan_interval} = $val if $var eq "patrol_scan_interval";
        $s{listen} = $val if $var eq "listen";
        $s{data_dir} = $val if $var eq "data_dir";
        $s{foreground} = $val if $var eq "foreground";
    }
    seek($CONF_FH, 0, 0);
    return %s;
}
my %CONF = read_conf_settings();
my $CLI_USER;    # TODO(cli): -u, awaiting Todd's OK
my $USER = setting_pick($CLI_USER, $ENV{OBJD_USER}, $CONF{user}, "_stash");
$foreground = setting_pick(undef, $ENV{OBJD_FOREGROUND}, $CONF{foreground}, 0);
$DAEMON = (defined $foreground && $foreground ne "" && $foreground ne "0") ? 0 : 1;
$LISTEN_ADDR = setting_pick(undef, $ENV{OBJD_LISTEN}, $CONF{listen},
    "127.0.0.1:9000");
# net reads the listen address from the environment it inherits.
$ENV{OBJD_LISTEN} = $LISTEN_ADDR;
my $DATA_DIR = join(":", map { abs_path_of($_) }
    grep { $_ ne "" } split(/:/, setting_pick(undef, $ENV{OBJD_DATA_DIR},
    $CONF{data_dir}, "/var/minow")));
# 256 KiB copy chunks. The pool pre-allocates 16 and grows on demand,
# so this is not 128 full buffers at startup.
my $BUF_SIZE = $ENV{OBJD_BUF_SIZE} // 262144;
my $POOL_COUNT = $ENV{OBJD_POOL_COUNT} // 128;
my $FSYNC_DATA = $ENV{OBJD_FSYNC_DATA} // 1;

sub num_env {
    my ($v, $default) = @_;
    return $default if !defined $v || $v !~ /\A[0-9]+(?:\.[0-9]+)?\z/;
    return $v + 0;
}
# Restart delay for the nth quick failure in a row is
# min(MAX, BASE * 2 ** (n - 1)) seconds; a child that ran STABLE seconds
# starts over at n = 1. STARTUP bounds the wait for every child's ready ACK.
my $RESTART_BASE = num_env($ENV{OBJD_RESTART_BASE}, 1);
my $RESTART_MAX = num_env($ENV{OBJD_RESTART_MAX}, 30);
my $RESTART_STABLE = num_env($ENV{OBJD_RESTART_STABLE}, 30);
my $STARTUP_TIMEOUT = num_env($ENV{OBJD_STARTUP_TIMEOUT}, 20);

# Storage workers: each serves one request at a time; the parent hands a
# request to an idle worker and queues it while all are busy, so a long
# GET or a slow upload no longer holds up everything else.
my $STORAGE_WORKERS = int(num_env($ENV{OBJD_STORAGE_WORKERS}, 4));
$STORAGE_WORKERS = 1 if $STORAGE_WORKERS < 1;
$STORAGE_WORKERS = 64 if $STORAGE_WORKERS > 64;
# Shuttles ply the disk leg of the circuit. One pool for the machine,
# not one per connection. On a spinning disk set this to 2 per data disk.
my $SHUTTLES = int(num_env($ENV{OBJD_SHUTTLES}, 8));
$SHUTTLES = 1 if $SHUTTLES < 1;
$SHUTTLES = 64 if $SHUTTLES > 64;
# Requests waiting for a worker; beyond this the parent answers 503.
my $QUEUE_MAX = int(num_env($ENV{OBJD_QUEUE_MAX}, 256));
$QUEUE_MAX = 1 if $QUEUE_MAX < 1;
# Seconds since the last byte on a connection (headers, body, response).
# Same clock for keep-alive idle unless OBJD_KEEPALIVE_IDLE is set.
my $IO_TIMEOUT = int(setting_pick(undef, $ENV{OBJD_IO_TIMEOUT},
    $CONF{io_timeout}, 300));
$IO_TIMEOUT = 1 if $IO_TIMEOUT < 1;
my $KEEPALIVE_IDLE = int(setting_pick(undef, $ENV{OBJD_KEEPALIVE_IDLE},
    $CONF{keepalive_idle}, $IO_TIMEOUT));
$KEEPALIVE_IDLE = 1 if $KEEPALIVE_IDLE < 1;
# Live connections in net; over this, accept and 503.
my $MAX_CONNS = int(setting_pick(undef, $ENV{OBJD_MAX_CONNS},
    $CONF{max_conns}, 1024));
$MAX_CONNS = 1 if $MAX_CONNS < 1;
# Socket buffers at sb_max (2 MiB). A smaller SO_SNDBUF disables OpenBSD
# send-buffer autoscale and can pin a long flow at a few hundred KB/s.
my $SOCK_BUF = int(setting_pick(undef, $ENV{OBJD_SOCKBUF},
    $CONF{sock_buf}, 2 * 1024 * 1024));
# Patrol caps are read by the storage process from the environment.
$ENV{OBJD_PATROL_BPS} = setting_pick(undef, $ENV{OBJD_PATROL_BPS},
    $CONF{patrol_bps}, 4194304);
$ENV{OBJD_PATROL_IOPS} = setting_pick(undef, $ENV{OBJD_PATROL_IOPS},
    $CONF{patrol_iops}, 64);
$ENV{OBJD_PATROL_INTERVAL} = setting_pick(undef, $ENV{OBJD_PATROL_INTERVAL},
    $CONF{patrol_interval}, 3600);
$ENV{OBJD_PATROL_VERIFY_DAYS} = setting_pick(undef,
    $ENV{OBJD_PATROL_VERIFY_DAYS}, $CONF{patrol_verify_days}, 30);
$ENV{OBJD_PATROL_SCAN_INTERVAL} = setting_pick(undef,
    $ENV{OBJD_PATROL_SCAN_INTERVAL}, $CONF{patrol_scan_interval}, 86400);
$SOCK_BUF = 65536 if $SOCK_BUF < 65536;
$SOCK_BUF = 2 * 1024 * 1024 if $SOCK_BUF > 2 * 1024 * 1024;

my @STORAGE = map { "storage$_" } 0 .. $STORAGE_WORKERS - 1;
my @SHUTTLE = map { "shuttle$_" } 0 .. $SHUTTLES - 1;
my @CHILD_ORDER = ("net", "acl", @STORAGE, @SHUTTLE, "log");
my @wired;       # shuttle index => 1 once the data socketpair is sent
my @circ_on;     # circuit transfers holding locks

# The program a child runs: every storage worker runs storage,
# every shuttle runs shuttle.
sub role_of {
    my ($name) = @_;
    return "storage" if $name =~ /\Astorage[0-9]+\z/;
    return "shuttle" if $name =~ /\Ashuttle[0-9]+\z/;
    return $name;
}
sub is_storage { return role_of($_[0]) eq "storage" }
sub is_shuttle { return role_of($_[0]) eq "shuttle" }

# The hub is the process every other child talks to. Today that is this
# parent, so a hub failure is the parent's own exit (children then see EOF
# on their socket and exit). When storage becomes the hub, set this to
# "storage": the loop below already exits non-zero when the hub child dies.
my $HUB;

# name -> { pid, sock, ib, started, ready, reaped, status } for live children
my %children;
# name -> { attempts, due } restart schedule
my %sched;
my %SCRIPT;

# The forked child sets this so the parent's END block never runs in it
# (a failed exec must not kill the siblings).
my $IS_CHILD = 0;
my ($got_term, $got_hup, $want_exit, $EXIT_CODE) = (0, 0, 0, 0);
my ($starting, $shutting_down) = (1, 0);
# AUTH requests forwarded to acl that net has not seen an answer to, and
# replies still to come for a net that has since been restarted.
my ($auth_pending, $auth_discard) = (0, 0);
my $CTL_SOCK;
my $MASTER_FH;
my $STATE_DIR;
my %SYSCTL = (
    "objd.net.requests" => 0,
    "objd.net.denied" => 0,
    "objd.net.accepts" => 0,
    "objd.store.puts" => 0,
    "objd.store.gets" => 0,
    "objd.store.bytes_in" => 0,
    "objd.store.bytes_out" => 0,
    "objd.patrol.files" => 0,
    "objd.patrol.bytes" => 0,
);
my $ctl_client;
my $ctl_buf = "";
my $CTL_UID = 0;
my $ctl_op;
my $ctl_store = "";
my $ctl_bucket = "";
my $ctl_rel = "";
my $ctl_err = "";
my $ctl_sysctl_arg = "";
my $ctl_stats_left = 0;
my %ctl_stats;
my %SYSCTL_NAME = map { $_ => 1 } qw(
    objd.proc.parent.pid
    objd.proc.net.pid
    objd.proc.acl.pid
    objd.proc.storage.count
    objd.proc.shuttle.count
    objd.net.accepts
    objd.net.requests
    objd.net.denied
    objd.store.puts
    objd.store.gets
    objd.store.bytes_in
    objd.store.bytes_out
    objd.patrol.files
    objd.patrol.bytes
);

# Signal handlers only set flags; the main loop acts on them, so a signal
# never changes %children while the loop is reading it.
$SIG{TERM} = $SIG{INT} = sub { $got_term = 1 };
$SIG{HUP}  = sub { $got_hup = 1 };
$SIG{CHLD} = sub { };

# Safety net: if the parent dies on a die(), take the children with it.
END {
    if (!$IS_CHILD && %children) {
        my $st = $?;
        kill TERM => $_ for child_pids();
        $? = $st;
    }
}

# One duplex socketpair per child. stdin and stdout in the child are
# both this socket, so SCM_RIGHTS can ride with the imsg(3) message.
sub create_socketpair {
    socketpair(my $parent, my $child, AF_UNIX, SOCK_STREAM, 0)
        or die "socketpair: $!";
    $_->autoflush(1) for ($parent, $child);
    binmode($parent, ":unix");
    binmode($child, ":unix");
    return ($parent, $child);
}

# Where a child's program lives: OBJD_LIBEXEC, the source tree next to
# this script (parent/objd.pl or parent/obj/objd), the current directory
# (old behaviour), then the installed libexec directories.
sub find_script {
    my ($name) = @_;
    my @cand;
    push @cand, "$ENV{OBJD_LIBEXEC}/$name" if defined $ENV{OBJD_LIBEXEC};
    push @cand, "$Bin/../$name/$name.pl", "$Bin/../../$name/$name.pl",
        "$name/$name.pl", "$Bin/../libexec/objd/$name",
        "/usr/local/libexec/objd/$name",
        "/usr/libexec/objd/$name";
    for my $c (@cand) {
        next unless -f $c;
        my $abs = Cwd::abs_path($c);
        return $abs if defined $abs;
    }
    return;
}

sub launch_child {
    my ($name) = @_;
    my $script = $SCRIPT{$name};
    my ($parent_sock, $child_sock) = create_socketpair();

    my $pid = fork();
    die "fork: $!" unless defined $pid;

    if ($pid == 0) {
        $IS_CHILD = 1;
        open STDIN, "<&", $child_sock or POSIX::_exit(127);
        open STDOUT, ">&", $child_sock or POSIX::_exit(127);
        # dup() is specified to clear FD_CLOEXEC; say it again so exec
        # cannot drop the imsg socket.
        fcntl(STDIN, F_SETFD, 0) or POSIX::_exit(127);
        fcntl(STDOUT, F_SETFD, 0) or POSIX::_exit(127);
        close $child_sock;
        close $parent_sock;
        # acl gets the already-open credentials file as fd 3: a restarted
        # acl runs after the parent dropped root and could not open it.
        # $keep_conf must live until exec. A lexical handle that goes out
        # of scope closes fd 3, and the new acl then has no credentials.
        my $keep_conf;
        my $first_close = 3;
        if ($name eq "acl" && $CONF_FH) {
            my $cfd = fileno($CONF_FH);
            if ($cfd != 3) {
                POSIX::dup2($cfd, 3) or POSIX::_exit(127);
            }
            open($keep_conf, "<&=", 3) or POSIX::_exit(127);
            fcntl($keep_conf, F_SETFD, 0) or POSIX::_exit(127);
            $ENV{OBJD_CONF_FD} = 3;
            $first_close = 4;
            if ($MASTER_FH) {
                my $mfd = fileno($MASTER_FH);
                if ($mfd != 4) {
                    POSIX::dup2($mfd, 4) or POSIX::_exit(127);
                }
                fcntl($MASTER_FH, F_SETFD, 0);
                $ENV{OBJD_MASTER_FD} = 4;
                $first_close = 5;
            }
        } else {
            delete $ENV{OBJD_CONF_FD};
        }
        for my $fd ($first_close .. 255) {
            POSIX::close($fd);
        }
        exec($^X, $script) or POSIX::_exit(127);
        POSIX::_exit(127);
    }

    close $child_sock;
    # Non-blocking: a child that stops reading must not stall the parent.
    # What cannot be written now stays queued in the imsgbuf and goes out
    # when select says the socket is writable (service_children).
    my $fl = fcntl($parent_sock, F_GETFL, 0);
    fcntl($parent_sock, F_SETFL, ($fl // 0) | O_NONBLOCK)
        or die "fcntl O_NONBLOCK $name: $!";
    my $ib = Stash::Imsg->new(fileno($parent_sock))
        or die "imsgbuf_init $name: $!";
    $children{$name} = {
        pid => $pid, sock => $parent_sock, ib => $ib,
        started => Time::HiRes::time(), ready => 0, reaped => 0,
    };
    print "Launched $name (pid $pid)\n";
    return $pid;
}

# Queue one imsg to a child and try one non-blocking write. 1 when it is
# queued (sent now or later), -1 on error. Stash::Imsg dups fd, so the
# caller still owns (and closes) its copy.
sub imsg_send {
    my ($ch, $type, $data, $fd) = @_;
    return -1 if !$ch || !$ch->{ib};
    return -1 if $ch->{ib}->compose($type, $data // "", $fd // -1) != 1;
    return -1 if $ch->{ib}->write < 0;
    return 1;
}

# 1 when the child took the message, 0 otherwise. The caller's fd is
# always closed here.
sub forward {
    my ($ch, $type, $data, $fd, $label) = @_;
    my $ok = 0;
    if (!$ch) {
        print STDERR "objd: no $label process\n";
    } elsif (imsg_send($ch, $type, $data, $fd) != 1) {
        print STDERR "objd: forward to $label failed: $!\n";
    } else {
        $ok = 1;
    }
    POSIX::close($fd) if defined $fd && $fd >= 0;
    return $ok;
}

sub deny_to_net {
    my ($why) = @_;
    forward($children{net}, Stash::MSG_AUTH_REPLY,
        join("\0", "A", "0", $why), -1, "net");
}

# ---- storage dispatch ----
#
# Each request takes named locks so two workers never interleave on one
# object: a PUT writes the data file and the .meta with two renames, and a
# reader between them would pair new data with the old .meta.
#   object read (GET, HEAD)          k:bucket/key shared
#   object write (PUT, DELETE,
#     MPU_COMPLETE, MPU_ABORT)       k:bucket/key exclusive
#   UploadPart                       u:bucket/uploadId shared (parts of one
#                                    upload go in parallel)
#   Complete and Abort also take     u:bucket/uploadId exclusive
#   every bucket request             b:bucket shared
#   MKBUCKET, RMBUCKET               b:bucket exclusive
#   DeleteObjects                    b:bucket exclusive (keys are in the
#                                    body, so one lock covers the batch)
#   HeadBucket, GetBucketLocation    b:bucket shared
#   CopyObject                       dest key exclusive, source key shared
#   ListBuckets                      none
# A waiting request also blocks later requests that want its locks, so a
# writer is not starved by a stream of readers and one key keeps its order.
my @rq;          # waiting requests: { data, fd, cid, reqno, locks, t }

# Data socketpair for shuttle index $i: one end to net, one to the
# shuttle. Parent closes both after imsg dups them, so EOF tracks the
# peer and object bytes never sit in this process.
sub wire_one {
    my ($i) = @_;
    my $net = $children{net};
    my $sh = $children{ $SHUTTLE[$i] };
    return 0 if !$net || !$net->{ready} || !$sh || !$sh->{ready};
    return 1 if $wired[$i];
    my ($a, $b) = create_socketpair();
    my $ok1 = imsg_send($net, Stash::MSG_CIRCUIT, "LINK\0disk\0$i", fileno($a));
    my $ok2 = imsg_send($sh, Stash::MSG_CIRCUIT, "LINK\0net\0$i", fileno($b));
    close($a);
    close($b);
    if ($ok1 == 1 && $ok2 == 1) {
        $wired[$i] = 1;
        return 1;
    }
    $wired[$i] = 0;
    return 0;
}

sub wire_ready_links {
    for my $i (0 .. $#SHUTTLE) {
        wire_one($i);
    }
}

sub circuit_drop_all {
    locks_drop($_->{locks}) for @circ_on;
    @circ_on = ();
    @rq = grep { !$_->{circuit} } @rq;
}

sub circuit_off {
    my ($cid, $reqno) = @_;
    my @keep;
    for my $r (@circ_on) {
        if (($r->{cid} // "") eq $cid && ($r->{reqno} // 0) == $reqno) {
            locks_drop($r->{locks});
            next;
        }
        push @keep, $r;
    }
    @circ_on = @keep;
    @rq = grep {
        !( $_->{circuit} && ($_->{cid} // "") eq $cid
            && ($_->{reqno} // 0) == $reqno )
    } @rq;
    dispatch();
}

sub circuit_from_net {
    my ($data) = @_;
    if ($data =~ /\AOFF\0([0-9a-f]{16})\0(\d+)/) {
        circuit_off($1, $2 + 0);
        return;
    }
    my ($cid, undef, undef, $rest, $reqno) = Stash::req_unpack($data);
    if (!defined $cid) {
        print STDERR "objd: bad circuit request\n";
        return;
    }
    if (@rq + @circ_on >= $QUEUE_MAX) {
        imsg_send($children{net}, Stash::MSG_CIRCUIT,
            join("\0", "NO", $cid, $reqno, "queue"), -1);
        return;
    }
    push @rq, { circuit => 1, cid => $cid, reqno => $reqno // 0,
        locks => request_locks($rest), fd => -1 };
    dispatch();
}
my %lock_sh;     # lock name -> shared holders
my %lock_ex;     # lock name -> 1 while held exclusive

sub request_locks {
    my ($rest) = @_;
    my ($method, $bucket, $key, undef, @hdr) = split /\0/, $rest // "", -1;
    $method //= "";
    $bucket //= "";
    $key //= "";
    return [] if $method eq "LISTBUCKETS" || $bucket eq "";
    if ($method eq "MKBUCKET" || $method eq "RMBUCKET" ||
        $method eq "DELETEOBJECTS") {
        return [["b:$bucket", 1]];
    }
    if ($method eq "HEADBUCKET" || $method eq "GETLOCATION") {
        return [["b:$bucket", 0]];
    }
    my @l = (["b:$bucket", 0]);
    my ($upload) = map { /\Ax-stash-upload-id=(.*)\z/s ? $1 : () } @hdr;
    if ($method eq "MPU_PART") {
        push @l, ["u:$bucket/" . ($upload // ""), 0];
    } elsif ($method eq "MPU_COMPLETE" || $method eq "MPU_ABORT") {
        push @l, ["u:$bucket/" . ($upload // ""), 1], ["k:$bucket/$key", 1];
    } elsif ($method eq "GET" || $method eq "HEAD") {
        push @l, ["k:$bucket/$key", 0];
    } elsif ($method eq "PUT" || $method eq "DELETE") {
        push @l, ["k:$bucket/$key", 1];
    } elsif ($method eq "COPY") {
        my ($sb) = map { /\Ax-stash-copy-bucket=(.*)\z/s ? $1 : () } @hdr;
        my ($sk) = map { /\Ax-stash-copy-key=(.*)\z/s ? $1 : () } @hdr;
        $sb //= "";
        $sk //= "";
        push @l, ["k:$bucket/$key", 1];
        push @l, ["b:$sb", 0] if $sb ne "" && $sb ne $bucket;
        push @l, ["k:$sb/$sk", 0]
            if $sk ne "" && !($sb eq $bucket && $sk eq $key);
    }
    # LIST and MPU_INIT: the bucket lock only.
    return \@l;
}

sub locks_free {
    my ($locks, $res_sh, $res_ex) = @_;
    for my $l (@$locks) {
        my ($n, $ex) = @$l;
        return 0 if $lock_ex{$n} || $res_ex->{$n};
        return 0 if $ex && (($lock_sh{$n} // 0) > 0 || $res_sh->{$n});
    }
    return 1;
}

sub locks_take {
    my ($locks) = @_;
    for my $l (@$locks) {
        if ($l->[1]) { $lock_ex{$l->[0]} = 1 } else { $lock_sh{$l->[0]}++ }
    }
}

sub locks_drop {
    my ($locks) = @_;
    for my $l (@{ $locks // [] }) {
        my $n = $l->[0];
        if ($l->[1]) {
            delete $lock_ex{$n};
        } elsif (--$lock_sh{$n} <= 0) {
            delete $lock_sh{$n};
        }
    }
}

sub live_workers {
    return grep { $children{$_} && $children{$_}{ready} } @STORAGE;
}

sub done_to_net {
    my ($cid, $reqno, $keep) = @_;
    forward($children{net}, Stash::MSG_DONE,
        join("\0", $cid // "", $reqno // 0, $keep ? 1 : 0), -1, "net");
}

# Answer a request the parent cannot hand to storage, close the client fd
# and tell net to close the connection.
sub reply_503 {
    my ($r, $why) = @_;
    my $msg = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
        . "Retry-After: 1\r\nConnection: close\r\n\r\n";
    if (defined $r->{fd} && $r->{fd} >= 0) {
        if (open(my $h, "+<&=", $r->{fd})) {
            send($h, $msg, MSG_DONTWAIT);
            close $h;        # closes the fd
        } else {
            POSIX::close($r->{fd});
        }
        $r->{fd} = -1;
    }
    print STDERR "objd: " . Stash::req_label($r->{cid}, $r->{reqno})
        . " 503 $why\n";
    done_to_net($r->{cid}, $r->{reqno}, 0);
}

sub submit_request {
    my ($data, $fd) = @_;
    my ($cid, undef, undef, $rest, $reqno) = Stash::req_unpack($data);
    my $r = { data => $data, fd => $fd, cid => $cid, reqno => $reqno // 0,
        locks => request_locks($rest), t => Time::HiRes::time() };
    if (!live_workers()) {
        reply_503($r, "no storage process");
        return;
    }
    if (@rq >= $QUEUE_MAX) {
        reply_503($r, "storage queue full");
        return;
    }
    push @rq, $r;
    dispatch();
}

# Hand waiting requests to idle workers, oldest first, as their locks
# allow.
sub dispatch {
    return if !@rq;
    my @idle = grep { !$children{$_}{busy} } live_workers();
    my (%res_sh, %res_ex, @keep);
    for my $r (@rq) {
        if ($r->{circuit} && locks_free($r->{locks}, \%res_sh, \%res_ex)) {
            locks_take($r->{locks});
            push @circ_on, $r;
            imsg_send($children{net}, Stash::MSG_CIRCUIT,
                join("\0", "ON", $r->{cid}, $r->{reqno}), -1);
            next;
        }
        if (!$r->{circuit} && @idle && locks_free($r->{locks}, \%res_sh, \%res_ex)) {
            my $w = shift @idle;
            if (imsg_send($children{$w}, Stash::MSG_REQUEST, $r->{data},
                $r->{fd}) == 1) {
                POSIX::close($r->{fd});
                $r->{fd} = -1;
                delete $r->{data};
                locks_take($r->{locks});
                $children{$w}{busy} = $r;
                next;
            }
            print STDERR "objd: forward to $w failed: $!\n";
        }
        # Still waiting: later requests may not take what it wants.
        for my $l (@{ $r->{locks} }) {
            if ($l->[1]) { $res_ex{$l->[0]} = 1 } else { $res_sh{$l->[0]} = 1 }
        }
        push @keep, $r;
    }
    @rq = @keep;
}

sub worker_idle {
    my ($name) = @_;
    my $ch = $children{$name} or return;
    my $r = delete $ch->{busy} or return;
    locks_drop($r->{locks});
}

# A worker died. Its request cannot be finished: tell net to close that
# connection (the client sees EOF, or a short body). Waiting requests go
# to the other workers; with none left they get a 503.
sub worker_gone {
    my ($name, $ch) = @_;
    if (my $r = delete $ch->{busy}) {
        locks_drop($r->{locks});
        print STDERR "objd: " . Stash::req_label($r->{cid}, $r->{reqno})
            . " aborted: $name exited\n";
        done_to_net($r->{cid}, $r->{reqno}, 0);
    }
    if (!grep { $_ ne $name } live_workers()) {
        reply_503($_, "no storage process") for @rq;
        @rq = ();
        return;
    }
    dispatch();
}

# MSG_BODY is not a data path. A client fd is forwarded, not bytes.
# Today the parent is the hub: every child has one socketpair to the
# parent and the parent routes between them. Later storage becomes the
# hub, since it owns the mutable state (buckets, objects, multipart
# uploads); net/acl/log will then talk to storage and the parent will
# only supervise and restart (see $HUB).
sub route_message {
    my ($src_name, $type, $data, $fd) = @_;
    $fd = -1 if !defined $fd;

    if ($type == Stash::MSG_ACK) {
        # "R\0": the child finished startup (after its pledge).
        $children{$src_name}{ready} = 1 if $data =~ /\AR\0/ && $children{$src_name};
        POSIX::close($fd) if $fd >= 0;
        wire_ready_links() if $data =~ /\AR\0/;
        dispatch() if is_storage($src_name);
        flush_log_pending() if $src_name eq "log";
        return;
    }
    if ($type == Stash::MSG_BODY) {
        print STDERR "objd: BODY frame from $src_name rejected\n";
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($src_name eq "net" && $type == Stash::MSG_CIRCUIT) {
        circuit_from_net($data);
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($src_name eq "net" && $type == Stash::MSG_REQUEST) {
        my (undef, undef, undef, $rest) = Stash::req_unpack($data);
        my ($method) = split /\0/, $rest // "", 2;
        if (defined $method && ($method eq "PUT" || $method eq "GET" ||
            $method eq "HEAD" || $method eq "DELETE" || $method eq "LIST" ||
            $method eq "MKBUCKET" || $method eq "RMBUCKET" ||
            $method eq "LISTBUCKETS" ||
            $method eq "HEADBUCKET" || $method eq "GETLOCATION" ||
            $method eq "DELETEOBJECTS" || $method eq "COPY" ||
            $method eq "MPU_INIT" ||
            $method eq "MPU_PART" || $method eq "MPU_COMPLETE" ||
            $method eq "MPU_ABORT")) {
            submit_request($data, $fd);
        } else {
            my ($cid, undef, undef, undef, $reqno) = Stash::req_unpack($data);
            print STDERR "objd: bad request from net dropped\n";
            POSIX::close($fd) if $fd >= 0;
            # net holds the connection until DONE: let it close.
            done_to_net($cid, $reqno, 0) if defined $cid;
        }
        return;
    }
    if ($src_name eq "net" && $type == Stash::MSG_AUTH_REQ) {
        $SYSCTL{"objd.net.requests"}++;
        if (forward($children{acl}, Stash::MSG_AUTH_REQ, $data, -1, "acl")) {
            $auth_pending++;
        } else {
            # Fail closed, and answer so net does not wait for ever.
            deny_to_net("acl unavailable");
        }
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($type == Stash::MSG_CTL) {
        ctl_on_reply($src_name, $data);
        if (defined $data && $data ne "") {
            Stash::wipe($data);
        }
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($src_name eq "acl" && $type == Stash::MSG_AUTH_REPLY) {
        if (defined $data) {
            my @af = split /\0/, $data, 3;
            $SYSCTL{"objd.net.denied"}++
                if ($af[0] // "") eq "A" && ($af[1] // "") eq "0";
        }
        if ($auth_discard > 0) {
            # Answer to a request of a net that was since restarted.
            $auth_discard--;
        } else {
            $auth_pending-- if $auth_pending > 0;
            forward($children{net}, Stash::MSG_AUTH_REPLY, $data, -1, "net");
        }
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if (is_storage($src_name) && $type == Stash::MSG_DONE) {
        worker_idle($src_name);
        forward($children{net}, Stash::MSG_DONE, $data, -1, "net");
        POSIX::close($fd) if $fd >= 0;
        dispatch();
        return;
    }
    # storage writes HTTP on the client fd. It does not send the object back.
    if ($fd >= 0) {
        POSIX::close($fd);
    }
}

# Pids of children still in the table. Only defined, positive integers.
sub child_pids {
    my @pids;
    for my $name (sort keys %children) {
        next unless exists $children{$name};
        my $pid = $children{$name}{pid};
        push @pids, $pid if defined $pid && $pid =~ /\A[1-9][0-9]*\z/;
    }
    return @pids;
}

sub describe_status {
    my ($st) = @_;
    return "unknown status" if !defined $st || $st < 0;
    return "signal " . ($st & 127) if ($st & 127);
    return "exit " . ($st >> 8);
}

# Read what a child sent. 1 = ok, 0 = EOF or a bad message.
sub pump {
    my ($name) = @_;
    my $ch = $children{$name} or return 0;
    return 0 if $ch->{ib}->read <= 0;
    while (my ($type, $payload, $fd) = $ch->{ib}->get) {
        if ($type < 0) {
            print STDERR "objd: $name: bad imsg\n";
            return 0;
        }
        route_message($name, $type, $payload // "", $fd);
        last if !$children{$name};
    }
    return 1;
}

# Messages a child sent just before it died are still routed.
sub drain_child {
    my ($name) = @_;
    while (my $ch = $children{$name}) {
        my $r = "";
        vec($r, fileno($ch->{sock}), 1) = 1;
        my $n = select($r, undef, undef, 0);
        last if !defined $n || $n <= 0;
        last if !pump($name);
    }
}

sub schedule_restart {
    my ($name, $uptime) = @_;
    my $s = ($sched{$name} //= { attempts => 0, due => undef });
    $s->{attempts} = 0 if defined $uptime && $uptime >= $RESTART_STABLE;
    $s->{attempts}++;
    my $delay = $RESTART_BASE * (2 ** ($s->{attempts} - 1));
    $delay = $RESTART_MAX if $delay > $RESTART_MAX;
    $s->{due} = Time::HiRes::time() + $delay;
    print STDERR "objd: restarting $name in ${delay}s (failure $s->{attempts})\n";
}

sub child_gone {
    my ($name) = @_;
    my $ch = delete $children{$name} or return;
    my $pid = $ch->{pid};
    my $status = $ch->{status};
    if (!$ch->{reaped} && $pid =~ /\A[1-9][0-9]*\z/) {
        # Not reaped yet, so the pid cannot have been reused.
        kill KILL => $pid;
        waitpid($pid, 0);
        $status = $?;
    }
    print "Child $name (pid $pid) exited\n";
    my $uptime = Time::HiRes::time() - $ch->{started};
    worker_gone($name, $ch) if is_storage($name) && !$starting;
    undef $ch;

    die "$name exited during startup (" . describe_status($status) . ")\n"
        if $starting;
    return if $shutting_down;

    if (defined $HUB && $name eq $HUB) {
        print STDERR "objd: hub $name exited (" . describe_status($status)
            . "); exiting\n";
        $EXIT_CODE = 1;
        $want_exit = 1;
        return;
    }
    if ($name eq "acl") {
        # Its queue is gone. net has requests waiting: refuse them.
        while ($auth_pending > 0) {
            $auth_pending--;
            deny_to_net("acl restarted");
        }
        $auth_discard = 0;
    } elsif ($name eq "net") {
        # net's waiting requests died with it; acl will still answer them.
        $auth_discard += $auth_pending;
        $auth_pending = 0;
        circuit_drop_all();
        @wired = ();
    } elsif (is_shuttle($name)) {
        my ($i) = $name =~ /(\d+)\z/;
        $wired[$i] = 0 if defined $i;
    }
    schedule_restart($name, $uptime);
}

sub restart_child {
    my ($name) = @_;
    if (!eval { launch_child($name); 1 }) {
        my $e = $@;
        chomp $e;
        print STDERR "objd: restart of $name failed: $e\n";
        schedule_restart($name, undef);
        return;
    }
    if (imsg_send($children{$name}, Stash::MSG_CONFIG, build_config(), -1) != 1) {
        print STDERR "objd: config to restarted $name failed: $!\n";
    }
}

# One select pass: start due restarts, read ready children, notice dead ones.
# Lines from the stderr pipe, split on newlines; a partial last line
# waits for the rest (bounded).
sub collect_stderr {
    my $got = "";
    while (1) {
        my $n = sysread($ERR_R, my $b, 65536);
        last if !defined $n || $n == 0;
        $got .= $b;
        last if length($got) > 1 << 20;
    }
    return if $got eq "";
    $err_buf .= $got;
    while ((my $i = index($err_buf, "\n")) >= 0) {
        my $line = substr($err_buf, 0, $i, "");
        substr($err_buf, 0, 1, "");
        log_line($line);
    }
    if (length($err_buf) > 65536) {
        log_line($err_buf);
        $err_buf = "";
    }
}

sub log_line {
    my ($line) = @_;
    return if $line eq "";
    my $log = $children{log};
    if ($log && $log->{ready} && !@err_pending &&
        imsg_send($log, Stash::MSG_LOG, $line, -1) == 1) {
        return;
    }
    push @err_pending, $line;
    shift @err_pending while @err_pending > $ERR_PENDING_MAX;
}

sub flush_log_pending {
    return if !@err_pending;
    my $log = $children{log};
    return if !$log || !$log->{ready};
    while (@err_pending) {
        last if imsg_send($log, Stash::MSG_LOG, $err_pending[0], -1) != 1;
        shift @err_pending;
    }
}

sub service_children {
    my ($maxwait) = @_;
    my $now = Time::HiRes::time();
    for my $name (@CHILD_ORDER) {
        my $s = $sched{$name} or next;
        next if !defined $s->{due} || $s->{due} > $now || $children{$name};
        $s->{due} = undef;
        restart_child($name);
    }
    my $wait = $maxwait;
    for my $s (values %sched) {
        next if !defined $s->{due};
        my $d = $s->{due} - Time::HiRes::time();
        $d = 0.01 if $d < 0.01;
        $wait = $d if $d < $wait;
    }
    my @names = sort keys %children;
    my ($rin, $win) = ("", "");
    for my $name (@names) {
        vec($rin, fileno($children{$name}{sock}), 1) = 1;
        vec($win, fileno($children{$name}{sock}), 1) = 1
            if $children{$name}{ib}->queuelen > 0;
    }
    vec($rin, fileno($ERR_R), 1) = 1 if $ERR_R;
    vec($rin, fileno($CTL_SOCK), 1) = 1 if $CTL_SOCK && !$ctl_client;
    vec($rin, fileno($ctl_client), 1) = 1 if $ctl_client;
    my $n = select($rin, $win, undef, $wait);
    # select returns -1 (not undef) on error, e.g. EINTR from a signal.
    if (!defined $n || $n < 0) {
        return if $!{EINTR};
        die "select: $!";
    }
    collect_stderr() if $ERR_R && vec($rin, fileno($ERR_R), 1);
    if ($CTL_SOCK && !$ctl_client && vec($rin, fileno($CTL_SOCK), 1)) {
        my $cli;
        accept($cli, $CTL_SOCK);
        if ($cli) {
            if (!ctl_peer_ok($cli)) {
                print STDERR "objd: ctl peer refused\n";
                close $cli;
            } else {
                $ctl_client = $cli;
                $ctl_buf = "";
                $ctl_op = undef;
            }
        }
    }
    if ($ctl_client && vec($rin, fileno($ctl_client), 1)) {
        my $n = sysread($ctl_client, my $b, 4096);
        if (!defined $n || $n == 0) {
            close $ctl_client;
            $ctl_client = undef;
            $ctl_buf = "";
        } else {
            $ctl_buf .= $b;
            if ((my $i = index($ctl_buf, "\n")) >= 0) {
                my $line = substr($ctl_buf, 0, $i + 1, "");
                my $ans = ctl_handle_line($line);
                Stash::wipe($ctl_buf) if $ctl_buf eq "";
                if (defined $ans) {
                    ctl_finish($ans);
                }
            }
        }
    }
    flush_log_pending();
    for my $name (@names) {
        my $ch = $children{$name} or next;
        if (!$ch->{reaped}) {
            my $r = waitpid($ch->{pid}, POSIX::WNOHANG());
            if ($r == $ch->{pid}) {
                $ch->{reaped} = 1;
                $ch->{status} = $?;
            }
        }
        if ($ch->{reaped}) {
            drain_child($name);
            child_gone($name);
            next;
        }
        if (vec($win, fileno($ch->{sock}), 1) && $ch->{ib}->write < 0) {
            print STDERR "objd: write to $name failed: $!\n";
        }
        next unless vec($rin, fileno($ch->{sock}), 1);
        if (!pump($name)) {
            print STDERR "objd: $name closed\n";
            child_gone($name);
        }
    }
}

sub shutdown_all {
    if ($ERR_R) {
        # The children are about to be stopped; take what they logged
        # before the "Shutting down..." line of this process.
        collect_stderr();
    }
    print "Shutting down...\n";
    if ($ERR_R) {
        collect_stderr();
        log_line($err_buf) if $err_buf ne "";
        $err_buf = "";
        flush_log_pending();
    }
    $shutting_down = 1;
    for my $name (sort keys %children) {
        imsg_send($children{$name}, Stash::MSG_SHUTDOWN, "", -1);
    }
    # The log child is not sent SIGTERM: it stops on MSG_SHUTDOWN, after
    # the MSG_LOG lines queued before it (daemon mode syslog).
    kill TERM => $_ for grep { $_ != ($children{log}{pid} // -1) } child_pids();
    # Give them up to two seconds, then KILL what is left.
    for (1 .. 20) {
        for my $name (keys %children) {
            my $ch = $children{$name};
            if (waitpid($ch->{pid}, POSIX::WNOHANG()) == $ch->{pid}) {
                delete $children{$name};
            }
        }
        last if !%children;
        select(undef, undef, undef, 0.1);
    }
    for my $pid (child_pids()) {
        kill KILL => $pid;
        waitpid($pid, 0);
    }
    %children = ();
}

sub build_config {
    return join("\0",
        "data_dir=$DATA_DIR",
        "user=$USER",
        "buf_size=$BUF_SIZE",
        "pool_count=$POOL_COUNT",
        "fsync_data=$FSYNC_DATA",
        "io_timeout=$IO_TIMEOUT",
        "keepalive_idle=$KEEPALIVE_IDLE",
        "max_conns=$MAX_CONNS",
        "sock_buf=$SOCK_BUF",
        "shuttles=$SHUTTLES",
        "syslog=" . ($DAEMON ? 1 : 0),
        "state_dir=" . ($STATE_DIR // ""),
        ""
    );
}

sub reload_config {
    print "Reloading config...\n";
    my $config = build_config();
    for my $name (keys %children) {
        imsg_send($children{$name}, Stash::MSG_CONFIG, $config, -1);
    }
}

sub drop_privs {
    my ($user) = @_;
    ObjdPriv::drop_privileges($user, "objd");
}

# Front process: wait for the daemon's one-line verdict on $r. Exits 0 on
# "ok", non-zero on "fail: ..." or if the daemon vanished first. _exit so
# no END block runs here.
sub handshake_wait {
    my ($r, $pid) = @_;
    my $rin = "";
    vec($rin, fileno($r), 1) = 1;
    my $n = select($rin, undef, undef, $STARTUP_TIMEOUT + 10);
    my ($line, $code, $msg) = ("", 1, "");
    if (!$n) {
        $msg = "no answer from the daemon within " . ($STARTUP_TIMEOUT + 10) . "s";
    } else {
        $line = <$r>;
        if (!defined $line || $line eq "") {
            $msg = "the daemon exited before it finished starting "
                . "(run with OBJD_FOREGROUND=1 to see why)";
        } elsif ($line =~ /\Aok\b/) {
            $code = 0;
        } else {
            chomp $line;
            $line =~ s/\Afail:\s*//;
            $msg = "$line (run with OBJD_FOREGROUND=1 to see the children's messages)";
        }
    }
    waitpid($pid, 0);
    print STDERR "objd: startup failed: $msg\n" if $code;
    POSIX::_exit($code);
}

# Double fork with a handshake pipe. The caller (front) never returns.
# The daemon returns the write end. Order: absolute paths are already
# made, then chdir, setsid, umask, stdio on /dev/null.
sub daemonize {
    pipe(my $r, my $w) or die "pipe: $!\n";
    $w->autoflush(1);
    my $pid = fork();
    die "fork: $!\n" unless defined $pid;
    if ($pid) {
        close $w;
        handshake_wait($r, $pid);
    }
    close $r;
    $IS_CHILD = 1;     # no END block in the intermediate process
    chdir "/" or POSIX::_exit(1);
    setsid() or POSIX::_exit(1);
    my $pid2 = fork();
    POSIX::_exit(1) unless defined $pid2;
    POSIX::_exit(0) if $pid2;
    $IS_CHILD = 0;
    umask 077;
    open STDIN, "<", "/dev/null" or POSIX::_exit(1);
    # stdout and stderr: the capture pipe (syslog through the log child). The write
    # end is non-blocking, so a log child that stops reading can never
    # block a child that logs; lines are lost instead.
    pipe($ERR_R, $ERR_W) or POSIX::_exit(1);
    Stash::set_nonblock(fileno($ERR_W));
    Stash::set_nonblock(fileno($ERR_R));
    open STDERR, ">&", $ERR_W or POSIX::_exit(1);
    STDERR->autoflush(1);
    open STDOUT, ">&", $ERR_W or POSIX::_exit(1);
    STDOUT->autoflush(1);
    return $w;
}

sub handshake_send {
    my ($hs, $line) = @_;
    return if !$hs;
    syswrite($hs, $line);
    close $hs;
}

sub prepare_state {
    my ($first) = split /:/, $DATA_DIR;
    mkdir $first, 0755 unless -d $first;
    $STATE_DIR = $ENV{OBJD_STATE_DIR} // "$first/_objd";
    mkdir $STATE_DIR, 0700 unless -d $STATE_DIR;
    if ($> == 0) {
        my @pw = getpwnam($USER);
        chown $pw[2], $pw[3], $STATE_DIR if @pw;
    }
    my $kpath = $ENV{OBJD_MASTER_KEY} // "";
    if ($kpath eq "") {
        if ($> == 0) {
            mkdir "/etc/minow", 0755;
            mkdir "/etc/minow/private", 0700;
            $kpath = "/etc/minow/private/master.key";
        } else {
            $kpath = "$STATE_DIR/master.key";
        }
    }
    if (!-e $kpath) {
        sysopen(my $w, $kpath, O_CREAT | O_EXCL | O_WRONLY, 0400)
            or die "objd: master key $kpath: $!\n";
        open(my $u, "<", "/dev/urandom") or die "objd: urandom: $!\n";
        my $rnd = "";
        my $n = read($u, $rnd, 32);
        die "objd: urandom short\n" if !defined $n || $n != 32;
        print $w $rnd or die "objd: master key write: $!\n";
        close $w;
        Stash::wipe($rnd);
        close $u;
    }
    chmod 0400, $kpath;
    open($MASTER_FH, "<", $kpath) or die "objd: master key $kpath: $!\n";
}

sub listen_ctl {
    my $path = $ENV{OBJD_CTL_SOCK} // "";
    if ($path eq "") {
        if ($> == 0) {
            mkdir "/var/run/objd", 0755;
            $path = "/var/run/objd/ctl.sock";
        } else {
            $path = "$STATE_DIR/ctl.sock";
        }
    }
    unlink $path if -S $path;
    socket($CTL_SOCK, AF_UNIX, SOCK_STREAM, 0) or die "objd: ctl socket: $!\n";
    bind($CTL_SOCK, pack_sockaddr_un($path)) or die "objd: ctl bind $path: $!\n";
    listen($CTL_SOCK, 8) or die "objd: ctl listen: $!\n";
    $CTL_UID = $>;
    if ($> == 0) {
        my @pw = getpwnam($USER);
        if (@pw) {
            chown $pw[2], $pw[3], $path;
            $CTL_UID = $pw[2];
        }
    }
    chmod 0600, $path;
}

sub sysctl_text {
    my ($name, $extra) = @_;
    my %all = %SYSCTL;
    $all{"objd.proc.parent.pid"} = $$;
    $all{"objd.proc.net.pid"} //= 0;
    $all{"objd.proc.acl.pid"} //= 0;
    $all{"objd.proc.storage.count"} //= 0;
    $all{"objd.proc.shuttle.count"} //= 0;
    for my $child (sort keys %children) {
        my $pid = $children{$child}{pid} // 0;
        if ($child eq "net") {
            $all{"objd.proc.net.pid"} = $pid;
        } elsif ($child eq "acl") {
            $all{"objd.proc.acl.pid"} = $pid;
        } elsif ($child =~ /^storage/) {
            $all{"objd.proc.storage.count"} =
                ($all{"objd.proc.storage.count"} // 0) + 1;
        } elsif ($child =~ /^shuttle/) {
            $all{"objd.proc.shuttle.count"} =
                ($all{"objd.proc.shuttle.count"} // 0) + 1;
        }
    }
    if ($extra) {
        $all{$_} = $extra->{$_} for keys %$extra;
    }
    if (!defined $name || $name eq "") {
        return join("", map { "$_=$all{$_}\n" } sort keys %SYSCTL_NAME);
    }
    return undef if !$SYSCTL_NAME{$name};
    return "$name=" . ($all{$name} // 0) . "\n";
}

# SO_PEERCRED. uid 0 or the uid objd dropped to.
sub ctl_peer_ok {
    my ($fh) = @_;
    my $cred = getsockopt($fh, SOL_SOCKET, 0x1022);
    return 0 if !defined $cred || length($cred) < 12;
    my ($uid) = unpack("I", $cred);
    return $uid == 0 || $uid == $CTL_UID;
}

sub ctl_finish {
    my ($ans) = @_;
    $ans = "" if !defined $ans;
    $ans .= "\n" if $ans !~ /\n\z/;
    if ($ctl_client) {
        syswrite($ctl_client, $ans);
        close $ctl_client;
        $ctl_client = undef;
    }
    $ctl_op = undef;
    $ctl_err = "";
    $ctl_stats_left = 0;
    %ctl_stats = ();
}

sub storage_one {
    for my $n (@STORAGE) {
        return $children{$n} if $children{$n} && $children{$n}{ready};
    }
    return;
}

sub ctl_ask_stats {
    my ($name) = @_;
    my @who = ();
    push @who, "net" if $children{net} && $children{net}{ready};
    for my $n (@STORAGE) {
        push @who, $n if $children{$n} && $children{$n}{ready};
    }
    if (!@who) {
        my $text = sysctl_text($name);
        return defined $text ? $text : "err: unknown name\n";
    }
    $ctl_op = "stats";
    $ctl_sysctl_arg = $name // "";
    %ctl_stats = ();
    $ctl_stats_left = 0;
    for my $n (@who) {
        $ctl_stats_left++ if imsg_send($children{$n}, Stash::MSG_CTL,
            "counters", -1);
    }
    if ($ctl_stats_left <= 0) {
        $ctl_op = undef;
        my $text = sysctl_text($name);
        return defined $text ? $text : "err: unknown name\n";
    }
    return undef;
}

sub ctl_send_acl {
    my ($cmd) = @_;
    if (!$children{acl} || !imsg_send($children{acl}, Stash::MSG_CTL, $cmd, -1)) {
        Stash::wipe($cmd);
        return "err: acl\n";
    }
    Stash::wipe($cmd);
    $ctl_op = "acl";
    return undef;
}

sub ctl_on_reply {
    my ($src, $data) = @_;
    $data //= "";
    my $op = $ctl_op // "";
    if ($op eq "stats" && $data =~ /\Acounters(?:\0|\z)/) {
        my @f = split /\0/, $data;
        shift @f;
        for my $f (@f) {
            next unless $f =~ /\A([A-Za-z0-9._]+)=([0-9]+)\z/;
            $ctl_stats{$1} = ($ctl_stats{$1} // 0) + $2;
        }
        $ctl_stats_left--;
        if ($ctl_stats_left <= 0) {
            my $text = sysctl_text($ctl_sysctl_arg, \%ctl_stats);
            ctl_finish(defined $text ? $text : "err: unknown name\n");
        }
        return;
    }
    if ($op eq "bucket-add" && $src eq "acl") {
        if ($data !~ /\Aok\b/) {
            ctl_finish($data);
            return;
        }
        my $rel = "";
        $rel = $1 if $data =~ /\Aok ([1-9][0-9]*\/[1-9][0-9]*\/[1-9][0-9]*)\z/;
        $ctl_rel = $rel;
        my $st = storage_one();
        if (!$st || !imsg_send($st, Stash::MSG_CTL,
            "mkbucket\0$ctl_bucket\0$rel", -1)) {
            $ctl_op = "bucket-add-undo";
            $ctl_err = "err: storage";
            imsg_send($children{acl}, Stash::MSG_CTL,
                "bucket-rm\0$ctl_store\0$ctl_bucket", -1);
            return;
        }
        $ctl_op = "bucket-add-disk";
        return;
    }
    if ($op eq "bucket-add-disk" && $src =~ /\Astorage/) {
        if ($data =~ /\Aok\b/) {
            ctl_finish("ok");
            return;
        }
        $ctl_op = "bucket-add-undo";
        $ctl_err = $data;
        imsg_send($children{acl}, Stash::MSG_CTL,
            "bucket-rm\0$ctl_store\0$ctl_bucket", -1);
        return;
    }
    if ($op eq "bucket-add-undo" && $src eq "acl") {
        ctl_finish($ctl_err);
        return;
    }
    if ($op eq "bucket-rm-place" && $src eq "acl") {
        if ($data !~ /\Aok\b/) {
            ctl_finish($data);
            return;
        }
        my $rel = "";
        $rel = $1 if $data =~ /\Aok ([1-9][0-9]*\/[1-9][0-9]*\/[1-9][0-9]*)\z/;
        my $st = storage_one();
        if (!$st || !imsg_send($st, Stash::MSG_CTL,
            "rmbucket\0$ctl_bucket\0$rel", -1)) {
            ctl_finish("err: storage");
            return;
        }
        $ctl_op = "bucket-rm-disk";
        return;
    }
    if ($op eq "bucket-rm-disk" && $src =~ /\Astorage/) {
        if ($data =~ /\Aerr: not empty/) {
            ctl_finish($data);
            return;
        }
        if ($data =~ /\Aok\b/) {
            $ctl_op = "bucket-rm-row";
        } elsif ($data =~ /\Aerr: no such bucket/) {
            $ctl_op = "bucket-rm-missing";
        } else {
            ctl_finish($data);
            return;
        }
        imsg_send($children{acl}, Stash::MSG_CTL,
            "bucket-rm\0$ctl_store\0$ctl_bucket", -1);
        return;
    }
    if ($op eq "bucket-rm-row" && $src eq "acl") {
        if ($data =~ /\Aok\b/ || $data =~ /unknown bucket/) {
            ctl_finish("ok");
            return;
        }
        ctl_finish($data);
        return;
    }
    if ($op eq "bucket-rm-missing" && $src eq "acl") {
        if ($data =~ /\Aok\b/) {
            ctl_finish("ok");
            return;
        }
        ctl_finish("err: unknown bucket");
        return;
    }
    if ($src eq "acl" && ($op eq "acl" || $op eq "")) {
        ctl_finish($data);
    }
}

sub ctl_handle_line {
    my ($line) = @_;
    my $ans = eval { ctl_dispatch($line) };
    my $err = $@;
    Stash::wipe($line);
    die $err if $err;
    return $ans;
}

sub ctl_dispatch {
    my ($line) = @_;
    $line =~ s/\r?\n\z//;
    my @w = split / /, $line;
    if ($line eq "shutdown") {
        $got_term = 1;
        return "ok\n";
    }
    if (($w[0] // "") eq "sysctl") {
        my $name = $w[1] // "";
        if ($name ne "" && !$SYSCTL_NAME{$name}) {
            return "err: unknown name\n";
        }
        if ($name =~ /\Aobjd\.proc\./ ||
            $name eq "objd.net.requests" || $name eq "objd.net.denied") {
            my $text = sysctl_text($name);
            return "err: unknown name\n" if !defined $text;
            return $text;
        }
        return ctl_ask_stats($name);
    }
    if (($w[0] // "") eq "key" && ($w[1] // "") eq "add" && @w == 4) {
        return ctl_send_acl(join("\0", "add", $w[2], $w[3]));
    }
    if (($w[0] // "") eq "key" && ($w[1] // "") eq "rm" && @w == 3) {
        return ctl_send_acl(join("\0", "rm", $w[2]));
    }
    if (($w[0] // "") eq "key" && ($w[1] // "") eq "list" && @w == 2) {
        return ctl_send_acl("list");
    }
    if (($w[0] // "") eq "grant" && ($w[1] // "") eq "add") {
        my $perm = $w[-1] // "";
        if ($perm !~ /\A(?:read|write|readwrite|none)\z/) {
            return "err: bad perm\n";
        }
        my ($key, $store, $bucket) = ("", "", "");
        if (@w == 5) {
            ($key, $store, $perm) = @w[2, 3, 4];
        } elsif (@w == 6) {
            ($key, $store, $bucket, $perm) = @w[2, 3, 4, 5];
        } else {
            return "err: unknown command\n";
        }
        return ctl_send_acl(join("\0", "grant-add", $key, $store, $bucket, $perm));
    }
    if (($w[0] // "") eq "grant" && ($w[1] // "") eq "rm") {
        my ($key, $store, $bucket) = ("", "", "");
        if (@w == 4) {
            ($key, $store) = @w[2, 3];
        } elsif (@w == 5) {
            ($key, $store, $bucket) = @w[2, 3, 4];
        } else {
            return "err: unknown command\n";
        }
        return ctl_send_acl(join("\0", "grant-rm", $key, $store, $bucket));
    }
    if (($w[0] // "") eq "tenant" && ($w[1] // "") eq "add" && @w == 3) {
        return ctl_send_acl(join("\0", "tenant-add", $w[2]));
    }
    if (($w[0] // "") eq "tenant" && ($w[1] // "") eq "rm" && @w == 3) {
        return ctl_send_acl(join("\0", "tenant-rm", $w[2]));
    }
    if (($w[0] // "") eq "subscription" && ($w[1] // "") eq "add" && @w == 4) {
        return ctl_send_acl(join("\0", "sub-add", $w[2], $w[3]));
    }
    if (($w[0] // "") eq "subscription" && ($w[1] // "") eq "rm" && @w == 4) {
        return ctl_send_acl(join("\0", "sub-rm", $w[2], $w[3]));
    }
    if (($w[0] // "") eq "store" && ($w[1] // "") eq "add" && @w == 4) {
        return ctl_send_acl(join("\0", "store-add", $w[2], $w[3]));
    }
    if (($w[0] // "") eq "store" && ($w[1] // "") eq "rm" && @w == 4) {
        return ctl_send_acl(join("\0", "store-rm", $w[2], $w[3]));
    }
    if (($w[0] // "") eq "bucket" && ($w[1] // "") eq "add" && @w == 4) {
        $ctl_store = $w[2];
        $ctl_bucket = $w[3];
        my $ans = ctl_send_acl(join("\0", "bucket-add", $w[2], $w[3]));
        $ctl_op = "bucket-add" if !defined $ans;
        return $ans;
    }
    if (($w[0] // "") eq "bucket" && ($w[1] // "") eq "rm" && @w == 4) {
        $ctl_store = $w[2];
        $ctl_bucket = $w[3];
        my $ans = ctl_send_acl(join("\0", "bucket-place", $w[2], $w[3]));
        $ctl_op = "bucket-rm-place" if !defined $ans;
        return $ans;
    }
    return "err: unknown command\n";
}

sub startup {
    prepare_state();
    listen_ctl();
    for my $name (@CHILD_ORDER) {
        launch_child($name);
    }
    drop_privs($USER);

    my $config = build_config();
    for my $name (@CHILD_ORDER) {
        imsg_send($children{$name}, Stash::MSG_CONFIG, $config, -1) == 1
            or die "config to $name failed: $!\n";
    }
    my $deadline = Time::HiRes::time() + $STARTUP_TIMEOUT;
    while (1) {
        die "terminated during startup\n" if $got_term;
        my @wait = grep { !($children{$_} && $children{$_}{ready}) } @CHILD_ORDER;
        last if !@wait;
        die "timed out waiting for @wait\n"
            if Time::HiRes::time() > $deadline;
        service_children(0.2);
    }
}

# ---- main ----
print "objd $VERSION starting\n";
print "Listen: $LISTEN_ADDR\n";
print "User: $USER\n";
print "Data dir: $DATA_DIR\n";

# Refuse before any child starts when this process cannot run as $USER,
# so a non-root start for another user leaves no children behind.
ObjdPriv::check_can_run_as($USER, "objd");

for my $name (@CHILD_ORDER) {
    my $role = role_of($name);
    $SCRIPT{$name} = find_script($role)
        or die "objd: cannot find the $role program (set OBJD_LIBEXEC)\n";
}

my $HS = $DAEMON ? daemonize() : undef;

# Process title "objd: parent", after backgrounding. Children are exec'd
# and set their own role at the start of their run.
Stash::set_title("objd", "parent");

$ENV{OBJD_CHILD} = 1;
if (!eval { startup(); 1 }) {
    my $err = $@;
    chomp $err;
    print STDERR "objd: startup failed: $err\n";
    handshake_send($HS, "fail: $err\n");
    shutdown_all();
    exit 1;
}
$starting = 0;
print "objd running (pid $$)\n";
# stdio for the select loop; proc and exec to fork and exec a replacement
# child. unix is the control socket, already bound. The exec'd child
# starts without a pledge and makes its own, so the parent needs no
# unveil promise; the parent does not unveil itself.
if (Stash::pledge("stdio proc exec unix sendfd recvfd") != 0) {
    my $err = "pledge: $!";
    print STDERR "objd: $err\n";
    handshake_send($HS, "fail: $err\n");
    shutdown_all();
    exit 1;
}
handshake_send($HS, "ok\n");

while (1) {
    if ($got_term) {
        shutdown_all();
        exit 0;
    }
    if ($got_hup) {
        $got_hup = 0;
        reload_config();
    }
    if ($want_exit) {
        shutdown_all();
        exit $EXIT_CODE;
    }
    service_children(1);
}
