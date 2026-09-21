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

use strict;
use warnings;
use Socket;
use IO::Handle;
use POSIX qw(setsid setuid setgid getpwnam);

$| = 1;

my $VERSION = "0.1.0";

# Configuration
my $LISTEN_ADDR = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
my $USER = $ENV{OBJD_USER} // "todd";
my $DATA_DIR = $ENV{OBJD_DATA_DIR} // "/var/minow";
my $BUF_SIZE = $ENV{OBJD_BUF_SIZE} // 65536;
my $POOL_COUNT = $ENV{OBJD_POOL_COUNT} // 128;
my $FSYNC_DATA = $ENV{OBJD_FSYNC_DATA} // 1;

# Process tracking
my %children;  # name -> { pid, sock_rd, sock_wr }
my @socket_pairs;

# Signal handling
$SIG{TERM} = $SIG{INT} = sub { shutdown_all(); exit 0; };
$SIG{CHLD} = sub { reap_children() };
$SIG{HUP}  = sub { reload_config() };

# Create pipe pairs for imsg (2 pipes per child = 4 handles)
sub create_socketpair {
    my ($parent_rd, $child_wr, $child_rd, $parent_wr);
    pipe($parent_rd, $child_wr) or die "pipe: $!";
    pipe($child_rd, $parent_wr) or die "pipe: $!";
    return ($parent_rd, $child_wr, $child_rd, $parent_wr);
}

# Launch a child process
sub launch_child {
    my ($name, $script, $parent_rd, $child_wr, $child_rd, $parent_wr) = @_;
    
    my $pid = fork();
    die "fork: $!" unless defined $pid;
    
    if ($pid == 0) {
        # Child process: read from child_rd, write to child_wr
        close $parent_rd;
        close $parent_wr;
        open(STDIN, "<&=" . fileno($child_rd)) or die "dup2 stdin: $!";
        open(STDOUT, ">&=" . fileno($child_wr)) or die "dup2 stdout: $!";
        exec($^X, $script) or die "exec $script: $!";
    }
    
    # Parent process: read from parent_rd, write to parent_wr
    close $child_rd;
    close $child_wr;
    $children{$name} = { pid => $pid, sock_rd => $parent_rd, sock_wr => $parent_wr };
    push @socket_pairs, $parent_rd, $parent_wr;
    print "Launched $name (pid $pid)\n";
    return $pid;
}

# imsg protocol: 4-byte length (network order) + payload
# Types: 1=CONFIG, 2=REQUEST, 3=RESPONSE, 4=BODY, 5=SHUTDOWN
sub send_imsg {
    my ($sock_wr, $type, $data) = @_;
    my $msg = pack("N N/a*", $type, $data // "");
    print $sock_wr $msg;
}

sub recv_imsg {
    my ($sock_rd) = @_;
    my $hdr;
    return unless read($sock_rd, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    return if $len > 16384;
    my $data;
    return unless read($sock_rd, $data, $len) == $len;
    return $data;
}

# Message routing: parent routes messages between children
# Children send to parent, parent routes to destination
# Types: 1=CONFIG, 2=REQUEST, 3=RESPONSE, 4=BODY, 5=SHUTDOWN
sub route_message {
    my ($src_name, $type, $data) = @_;
    
    if ($src_name eq 'net') {
        if ($type == 2) {  # REQUEST
            # Parse the request to determine if it's auth or storage
            my ($method, $bucket, $key, $content_length, @rest) = split /\0/, $data;
            if ($method eq 'PUT' || $method eq 'GET' || $method eq 'HEAD' || 
                $method eq 'DELETE' || $method eq 'LIST') {
                # Storage request - route to storage
                send_imsg($children{storage}{sock_wr}, 2, $data);
            } else {
                # Auth request - route to acl
                send_imsg($children{acl}{sock_wr}, 2, $data);
            }
        } elsif ($type == 4) {  # BODY
            # Body data - route to storage
            send_imsg($children{storage}{sock_wr}, 4, $data);
        }
    } elsif ($src_name eq 'acl') {
        # acl responds to net
        send_imsg($children{net}{sock_wr}, 3, $data);
    } elsif ($src_name eq 'storage') {
        if ($type == 3) {  # RESPONSE
            # Storage response - route back to net
            send_imsg($children{net}{sock_wr}, 3, $data);
        } elsif ($type == 4) {
            # Body data from storage (if any)
            send_imsg($children{net}{sock_wr}, 4, $data);
        }
    }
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
        send_imsg($children{$name}{sock_wr}, 5, "");  # SHUTDOWN
        kill TERM => $children{$name}{pid};
    }
    sleep 1;
    for my $name (keys %children) {
        kill KILL => $children{$name}{pid};
    }
}

# Reload config (SIGHUP)
sub reload_config {
    print "Reloading config...\n";
    my $config = build_config();
    for my $name (keys %children) {
        send_imsg($children{$name}{sock_wr}, 1, $config);
    }
}

# Build config payload
sub build_config {
    return join("\0",
        "data_dir=$DATA_DIR",
        "buf_size=$BUF_SIZE",
        "pool_count=$POOL_COUNT",
        "fsync_data=$FSYNC_DATA",
        ""
    );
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

# Create socket pairs for each child (4 handles each)
my ($net_pr, $net_cw, $net_cr, $net_pw) = create_socketpair();
my ($acl_pr, $acl_cw, $acl_cr, $acl_pw) = create_socketpair();
my ($sto_pr, $sto_cw, $sto_cr, $sto_pw) = create_socketpair();
my ($log_pr, $log_cw, $log_cr, $log_pw) = create_socketpair();

# Launch children BEFORE daemonizing (so they inherit pipes)
launch_child("net", "net/net.pl", $net_pr, $net_cw, $net_cr, $net_pw);
launch_child("acl", "acl/acl.pl", $acl_pr, $acl_cw, $acl_cr, $acl_pw);
launch_child("storage", "storage/storage.pl", $sto_pr, $sto_cw, $sto_cr, $sto_pw);
launch_child("log", "log/log.pl", $log_pr, $log_cw, $log_cr, $log_pw);

# Daemonize AFTER launching children
if (!($ENV{OBJD_FOREGROUND} // 0)) {
    fork && exit;
    setsid();
    fork && exit;
    chdir "/";
    open STDIN, "<", "/dev/null";
    open STDOUT, ">", "/dev/null";
    open STDERR, ">", "/dev/null";
}

# Drop privileges
drop_privs($USER);

# Send config to children (write to parent_wr handles)
my $config = build_config();
send_imsg($net_pw, 1, $config);
send_imsg($acl_pw, 1, $config);
send_imsg($sto_pw, 1, $config);
send_imsg($log_pw, 1, $config);

# Main loop - handle admin commands and route messages between children
print "objd running (pid $$)\n";
while (1) {
    # Check for messages from children
    my $rin = "";
    vec($rin, fileno($_), 1) = 1 for map { $_->{sock_rd} } values %children;
    
    my $timeout = 1;
    my $nfound = select($rin, undef, undef, $timeout);
    
    if ($nfound > 0) {
        for my $name (keys %children) {
            my $sock = $children{$name}{sock_rd};
            if (vec($rin, fileno($sock), 1)) {
                my $msg = recv_imsg($sock);
                if (defined $msg) {
                    # The message is already a complete imsg (type + payload)
                    # We need to extract the type from the message
                    # The message format is: 4-byte type + payload
                    my $type = unpack("N", substr($msg, 0, 4));
                    my $payload = substr($msg, 4);
                    print STDERR "objd: got message type=$type from $name\n";
                    route_message($name, $type, $payload);
                }
            }
        }
    }
    
    reap_children();
    sleep 1 unless $nfound > 0;
}