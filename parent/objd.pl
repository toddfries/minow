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
use Socket qw(AF_UNIX SOCK_STREAM);
use IO::Handle;
use Fcntl qw(F_SETFD);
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
my $CONF_PATH = abs_path_of($ENV{OBJD_CONF} // "/etc/minow.conf");
$ENV{OBJD_CONF} = $CONF_PATH;
my $LISTEN_ADDR = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
my $USER = $ENV{OBJD_USER} // "_stash";
my $DATA_DIR = join(":", map { abs_path_of($_) }
    grep { $_ ne "" } split(/:/, $ENV{OBJD_DATA_DIR} // "/var/minow"));
my $BUF_SIZE = $ENV{OBJD_BUF_SIZE} // 65536;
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

my @CHILD_ORDER = qw(net acl storage log);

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
my $CONF_FH;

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
        "$name/$name.pl", "/usr/local/libexec/objd/$name",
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
        my $first_close = 3;
        if ($name eq "acl" && $CONF_FH) {
            my $cfd = fileno($CONF_FH);
            if ($cfd != 3) {
                POSIX::dup2($cfd, 3) or POSIX::_exit(127);
            }
            open(my $keep, "<&=", 3) or POSIX::_exit(127);
            fcntl($keep, F_SETFD, 0) or POSIX::_exit(127);
            $ENV{OBJD_CONF_FD} = 3;
            $first_close = 4;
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
    my $ib = Stash::Imsg->new(fileno($parent_sock))
        or die "imsgbuf_init $name: $!";
    $children{$name} = {
        pid => $pid, sock => $parent_sock, ib => $ib,
        started => Time::HiRes::time(), ready => 0, reaped => 0,
    };
    print "Launched $name (pid $pid)\n";
    return $pid;
}

# Compose and flush one imsg to a child. 1 on success, -1 on error.
# Stash::Imsg dups fd, so the caller still owns (and closes) its copy.
sub imsg_send {
    my ($ch, $type, $data, $fd) = @_;
    return -1 if !$ch || !$ch->{ib};
    return $ch->{ib}->send($type, $data // "", $fd // -1);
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
        return;
    }
    if ($type == Stash::MSG_BODY) {
        print STDERR "objd: BODY frame from $src_name rejected\n";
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
            $method eq "MPU_INIT" ||
            $method eq "MPU_PART" || $method eq "MPU_COMPLETE" ||
            $method eq "MPU_ABORT")) {
            forward($children{storage}, Stash::MSG_REQUEST, $data, $fd,
                "storage");
        } else {
            print STDERR "objd: bad request from net dropped\n";
            POSIX::close($fd) if $fd >= 0;
        }
        return;
    }
    if ($src_name eq "net" && $type == Stash::MSG_AUTH_REQ) {
        if (forward($children{acl}, Stash::MSG_AUTH_REQ, $data, -1, "acl")) {
            $auth_pending++;
        } else {
            # Fail closed, and answer so net does not wait for ever.
            deny_to_net("acl unavailable");
        }
        POSIX::close($fd) if $fd >= 0;
        return;
    }
    if ($src_name eq "acl" && $type == Stash::MSG_AUTH_REPLY) {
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
    if ($src_name eq "storage" && $type == Stash::MSG_DONE) {
        forward($children{net}, Stash::MSG_DONE, $data, -1, "net");
        POSIX::close($fd) if $fd >= 0;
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
    my $rin = "";
    for my $name (@names) {
        vec($rin, fileno($children{$name}{sock}), 1) = 1;
    }
    my $n = select($rin, undef, undef, $wait);
    # select returns -1 (not undef) on error, e.g. EINTR from a signal.
    if (!defined $n || $n < 0) {
        return if $!{EINTR};
        die "select: $!";
    }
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
        next unless vec($rin, fileno($ch->{sock}), 1);
        if (!pump($name)) {
            print STDERR "objd: $name closed\n";
            child_gone($name);
        }
    }
}

sub shutdown_all {
    print "Shutting down...\n";
    $shutting_down = 1;
    for my $name (sort keys %children) {
        imsg_send($children{$name}, Stash::MSG_SHUTDOWN, "", -1);
    }
    kill TERM => $_ for child_pids();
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
    open STDOUT, ">", "/dev/null" or POSIX::_exit(1);
    open STDERR, ">&", \*STDOUT or POSIX::_exit(1);
    return $w;
}

sub handshake_send {
    my ($hs, $line) = @_;
    return if !$hs;
    syswrite($hs, $line);
    close $hs;
}

sub startup {
    # Read as root by acl at its first start; a restarted acl cannot open
    # it, so it inherits this descriptor.
    open($CONF_FH, "<", $CONF_PATH) or $CONF_FH = undef;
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
    $SCRIPT{$name} = find_script($name)
        or die "objd: cannot find the $name program (set OBJD_LIBEXEC)\n";
}

my $foreground = $ENV{OBJD_FOREGROUND} // 0;
my $HS = $foreground ? undef : daemonize();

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
# child. The exec'd child starts without a pledge and makes its own, so
# the parent needs no unveil promise; the parent does not unveil itself.
if (Stash::pledge("stdio proc exec sendfd recvfd") != 0) {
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
