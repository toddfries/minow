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
    # Pipes are block-buffered. A short CONFIG never reaches the child
    # unless every end is flushed.
    $_->autoflush(1) for ($parent_rd, $child_wr, $child_rd, $parent_wr);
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

# imsg protocol: 4-byte length (network order) + 1-byte type + payload
# Types: 1=CONFIG, 2=REQUEST, 3=RESPONSE, 4=BODY, 5=SHUTDOWN
# sysread, not read: select() only sees bytes still in the kernel.
# A buffered read() of the REQUEST also swallows the following BODY,
# and the parent then waits until some later write wakes it.
sub read_full {
    my ($fh, $n) = @_;
    my $buf = "";
    while (length($buf) < $n) {
        my $got = sysread($fh, my $chunk, $n - length($buf));
        return if !defined $got || $got == 0;
        $buf .= $chunk;
    }
    return $buf;
}

sub send_imsg {
    my ($sock_wr, $type, $data) = @_;
    # [len:4][type:1][payload]. Do not insert a second length; the
    # children treat the first byte after len as the type.
    my $payload = pack("C a*", $type, $data // "");
    my $msg = pack("N a*", length($payload), $payload);
    my $off = 0;
    while ($off < length($msg)) {
        my $n = syswrite($sock_wr, $msg, length($msg) - $off, $off);
        return if !defined $n || $n == 0;
        $off += $n;
    }
}

sub recv_imsg {
    my ($sock_rd) = @_;
    my $hdr = read_full($sock_rd, 4);
    return unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    return if !defined $len || $len < 1;
    if ($len > 16384) {
        # Drop the frame. Leaving it in the pipe desynchronizes every child.
        my $left = $len;
        while ($left > 0) {
            my $n = $left > 8192 ? 8192 : $left;
            my $got = sysread($sock_rd, my $junk, $n);
            return if !defined $got || $got == 0;
            $left -= $got;
        }
        return;
    }
    my $data = read_full($sock_rd, $len);
    return unless defined $data;
    # Format: len:4, type:1, payload...
    my $type = ord(substr($data, 0, 1));
    my $payload = substr($data, 1);
    return ($type, $payload);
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
        "user=$USER",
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
$ENV{OBJD_CHILD} = 1;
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
                my ($type, $payload) = recv_imsg($sock);
                if (defined $type) {
                    print STDERR "objd: got message type=$type from $name\n";
                    route_message($name, $type, $payload);
                }
            }
        }
    }
    
    reap_children();
    sleep 1 unless $nfound > 0;
}