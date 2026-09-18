#!/usr/bin/env perl
# objd - Minimal Object Works parent daemon
# ISC License

use strict;
use warnings;
use Socket;
use IO::Handle;
use POSIX qw(setsid setuid setgid getpwnam);

$| = 1;

my $VERSION = "0.1.0";

# Configuration
my $LISTEN_ADDR = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
my $USER = $ENV{OBJD_USER} // "_stash";
my $DATA_DIR = $ENV{OBJD_DATA_DIR} // "/var/minow";
my $BUF_SIZE = $ENV{OBJD_BUF_SIZE} // 65536;
my $POOL_COUNT = $ENV{OBJD_POOL_COUNT} // 128;

# Process tracking
my %children;
my @socket_pairs;

# Signal handling
$SIG{TERM} = $SIG{INT} = sub { shutdown_all(); exit 0; };
$SIG{CHLD} = sub { reap_children() };

# Create socket pairs for imsg
sub create_socketpair {
    my ($parent, $child) = (IO::Socket::UNIX->newpair(AF_UNIX, SOCK_SEQPACKET, 0))
        or die "socketpair: $!";
    return ($parent, $child);
}

# Launch a child process
sub launch_child {
    my ($name, $script, $child_sock) = @_;
    
    my $pid = fork();
    die "fork: $!" unless defined $pid;
    
    if ($pid == 0) {
        # Child process
        close $child_sock;  # We don't need the parent's end
        # Redirect stdin/stdout to socket for imsg
        open(STDIN, "<&=" . fileno($child_sock)) or die "dup2 stdin: $!";
        open(STDOUT, ">&=" . fileno($child_sock)) or die "dup2 stdout: $!";
        exec($^X, $script) or die "exec $script: $!";
    }
    
    # Parent process
    $children{$name} = { pid => $pid, sock => $child_sock };
    push @socket_pairs, $child_sock;
    print "Launched $name (pid $pid)\n";
    return $pid;
}

# Send imsg to child
sub send_imsg {
    my ($sock, $type, $data) = @_;
    my $msg = pack("N N/a*", $type, $data // "");
    print $sock $msg;
}

# Receive imsg from child
sub recv_imsg {
    my ($sock) = @_;
    my $hdr;
    return unless read($sock, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    return if $len > 16384;  # 16KiB cap
    my $data;
    return unless read($sock, $data, $len) == $len;
    return $data;
}

# Reap dead children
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

# Shutdown all children
sub shutdown_all {
    print "Shutting down...\n";
    for my $name (keys %children) {
        kill TERM => $children{$name}{pid};
    }
    sleep 1;
    for my $name (keys %children) {
        kill KILL => $children{$name}{pid};
    }
}

# Drop privileges
sub drop_privs {
    my ($user) = @_;
    my @pw = getpwnam($user) or die "User $user not found";
    setgid($pw[3]) or die "setgid: $!";
    setuid($pw[2]) or die "setuid: $!";
    $) = $pw[3]; $> = $pw[2];
    print "Dropped privileges to $user\n";
}

# Main
print "objd $VERSION starting\n";
print "Listen: $LISTEN_ADDR\n";
print "User: $USER\n";
print "Data dir: $DATA_DIR\n";

# Daemonize
if (!($ENV{OBJD_FOREGROUND} // 0)) {
    fork && exit;
    setsid();
    fork && exit;
    chdir "/";
    open STDIN, "<", "/dev/null";
    open STDOUT, ">", "/dev/null";
    open STDERR, ">", "/dev/null";
}

# Create socket pairs for each child
my ($net_parent, $net_child) = create_socketpair();
my ($acl_parent, $acl_child) = create_socketpair();
my ($storage_parent, $storage_child) = create_socketpair();
my ($log_parent, $log_child) = create_socketpair();

# Launch children
launch_child("net", "net/net.pl", $net_child);
launch_child("acl", "acl/acl.pl", $acl_child);
launch_child("storage", "storage/storage.pl", $storage_child);
launch_child("log", "log/log.pl", $log_child);

# Drop privileges
drop_privs($USER);

# Send config to children
my $config = join("\0",
    "data_dir=$DATA_DIR",
    "buf_size=$BUF_SIZE",
    "pool_count=$POOL_COUNT",
    ""
);
send_imsg($net_parent, 1, $config);      # CONFIG
send_imsg($acl_parent, 1, $config);
send_imsg($storage_parent, 1, $config);
send_imsg($log_parent, 1, $config);

# Main loop - handle admin commands (stashctl)
# For now just wait for signals
print "objd running (pid $$)\n";
while (1) {
    sleep 60;
    reap_children();
}