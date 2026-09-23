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

# net.pl - HTTP/S3 handling for objd
# Signature yes/no is acl. This process only queues that decision.
# ISC License

use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(setuid setgid getpwnam);

$| = 1;

my $VERSION = "0.1.0";

# One disk path: storage.pl. This process only speaks HTTP and imsg.
die "net: must be started by objd\n" unless $ENV{OBJD_CHILD};

# Type byte plus body must fit in one imsg. Larger objects are refused
# until storage reads them itself. Do not raise this and keep the body in Perl.
use constant IMSG_BODY_MAX => 16383;

# Read config from parent via stdin.
# Frame: [len:4][type:1][payload]. A bare payload (no type byte) is
# accepted so a hand-fed config still parses.
my $config = "";
{
    my $hdr = read_full(\*STDIN, 4);
    die "no config header" unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    die "bad config length" if !defined $len || $len > 16384 || $len < 1;
    my $data = read_full(\*STDIN, $len);
    die "no config payload" unless defined $data;
    if (length($data) >= 1 && ord(substr($data, 0, 1)) == 1) {
        $config = substr($data, 1);
    } else {
        $config = $data;
    }
}
my %cfg = map { split /=/ } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "todd";
my @pw = getpwnam($user) or die "User $user not found";
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

# Setup listening socket
my $listen_addr = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
my ($host, $port) = split /:/, $listen_addr;

my $server = IO::Socket::INET->new(
    LocalHost => $host,
    LocalPort => $port,
    Proto => 'tcp',
    Listen => 128,
    ReuseAddr => 1,
    ReusePort => 1,
) or die "listen: $!";

$server->sockopt(TCP_NODELAY, 1);
print STDERR "net: listening on $listen_addr\n";



$SIG{TERM} = $SIG{INT} = sub {
    print STDERR "net: shutting down\n";
    $server->close() if $server;
    exit 0;
};

my $sel = IO::Select->new($server);
my %clients;
# Two FIFOs. Auth replies are tagged with a leading "A" and must not
# complete a storage wait. The HTTP read callback only queues; this
# loop matches the reply so it stays the only reader of the parent pipe.
my @pending_auth;
my @pending_clients;
my $under_parent = $ENV{OBJD_CHILD} ? 1 : 0;
$sel->add(\*STDIN) if $under_parent;

# Main loop
while (1) {
    my @ready = $sel->can_read(1);
    for my $fh (@ready) {
        if ($fh == $server) {
            my $client = $server->accept();
            $client->sockopt(TCP_NODELAY, 1);
            $sel->add($client);
            $clients{fileno($client)} = { buf => "", sock => $client };
        } else {
            if (fileno($fh) == fileno(STDIN)) {
                # RESPONSE from the parent. Auth payloads start with "A".
                # Storage payloads stay "status \0 msg \0 header-lines \0 body".
                my ($type, $payload) = recv_imsg(\*STDIN);
                if (defined $type && $type == 3 && defined $payload
                    && length($payload) >= 1 && substr($payload, 0, 1) eq "A") {
                    my $pend = shift @pending_auth;
                    my (undef, $ok) = split /\0/, $payload, 3;
                    if ($pend) {
                        if (($ok // "") eq "1") {
                            my $op = ($pend->{key} eq "") ? "LIST" : $pend->{method};
                            my $result = forward_to_storage(
                                $op, $pend->{bucket}, $pend->{key},
                                $pend->{headers}, $pend->{body},
                                $pend->{key} eq "" ? 0 : $pend->{content_length});
                            complete_or_queue($pend->{client}, $result);
                        } else {
                            send_response($pend->{client}, 403, "Forbidden", "");
                        }
                    }
                } elsif (defined $type && $type == 3) {
                    my $c = shift @pending_clients;
                    if ($c) {
                        my ($status, $msg, $htext, $body) = split /\0/, $payload, 4;
                        my %rh;
                        for my $line (split /\n/, $htext // "") {
                            if ($line =~ /^([^:]+):\s*(.*)$/) {
                                $rh{$1} = $2;
                            }
                        }
                        send_response($c, $status // 500, $msg // "Error",
                                      $body // "", \%rh);
                    }
                }
                next;
            }
            my $fn = fileno($fh);
            my $c = $clients{$fn};
            my $data;
            my $n = sysread($fh, $data, 8192);
            if (!defined $n || $n == 0) {
                $sel->remove($fh);
                delete $clients{$fn};
                next;
            }
            $c->{buf} .= $data;
            
            # Try to parse HTTP request
            while ($c->{buf} =~ s/^(.*?\r\n\r\n)//s) {
                my $req = $1;
                handle_request($c, $req);
            }
        }
    }
}

sub handle_request {
    my ($c, $req) = @_;
    
    # Parse request line
    my ($method, $path, $version) = $req =~ /^(\S+) (\S+) HTTP\/(\d\.\d)/;
    return bad_request($c) unless $method && $path && $version;
    
    # Parse headers. Values do not keep the trailing CR.
    my %headers;
    while ($req =~ /^([^:\r\n]+):\s*([^\r\n]*)/gm) {
        $headers{lc($1)} = $2;
    }
    
    my $content_length = 0;
    if (exists $headers{'content-length'}) {
        return fail_close($c, 400, "Bad Request")
            unless $headers{'content-length'} =~ /^\d+$/;
        $content_length = 0 + $headers{'content-length'};
    }
    if ($content_length > IMSG_BODY_MAX) {
        return fail_close($c, 413, "Payload Too Large");
    }
    
    # Read body if Content-Length or chunked
    my $is_chunked = ($headers{'transfer-encoding'} // '') =~ /chunked/i;
    my $body = "";
    
    if ($is_chunked) {
        # Simple chunked decoder
        while ($c->{buf} =~ s/^([0-9a-fA-F]+)\r\n//) {
            my $chunk_len = hex($1);
            last if $chunk_len == 0;
            while (length($c->{buf}) < $chunk_len) {
                my $n = sysread($c->{sock}, my $more, 8192);
                last unless defined $n && $n > 0;
                $c->{buf} .= $more;
            }
            last if length($c->{buf}) < $chunk_len;
            return fail_close($c, 413, "Payload Too Large")
                if length($body) + $chunk_len > IMSG_BODY_MAX;
            $body .= substr($c->{buf}, 0, $chunk_len, "");
            $c->{buf} =~ s/^\r\n//;
        }
    } elsif ($content_length > 0) {
        if (length($c->{buf}) >= $content_length) {
            $body = substr($c->{buf}, 0, $content_length, "");
        } else {
            while (length($c->{buf}) < $content_length) {
                my $n = sysread($c->{sock}, my $more, 8192);
                last unless defined $n && $n > 0;
                $c->{buf} .= $more;
            }
            if (length($c->{buf}) >= $content_length) {
                $body = substr($c->{buf}, 0, $content_length, "");
            } else {
                return bad_request($c);
            }
        }
    }
    
    # Route S3 requests. Query is not part of the object key.
    my ($sign_path, $query) = ($path, "");
    if ($path =~ /\?/) {
        ($sign_path, $query) = split /\?/, $path, 2;
    }
    print STDERR "Routing: method=$method path=$sign_path\n";
    if ($sign_path =~ m{^/([^/]+)/(.*)$}) {
        my ($bucket, $key) = ($1, $2);
        $key =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;  # URL decode
        
        print STDERR "Routing: bucket=$bucket key='$key'\n";

        # Do not wait for acl here. The select loop is the pipe reader.
        queue_auth($c, $method, $sign_path, $query, $bucket, $key,
                   \%headers, $body, $content_length);
        return;
    } elsif ($path eq "/") {
        # List buckets - not implemented yet
        send_response($c, 501, "Not Implemented", "");
    } else {
        bad_request($c);
    }
}

# Control imsg only. Object bytes stay out of this frame; they are
# forwarded later, unchanged, if acl says yes.
sub queue_auth {
    my ($c, $method, $sign_path, $query, $bucket, $key, $headers, $body,
        $content_length) = @_;
    my $body_len = defined $body ? length($body) : 0;
    if (($sign_path // "") =~ /\0/ || ($query // "") =~ /\0/ ||
        ($method // "") =~ /\0/) {
        return fail_close($c, 400, "Bad Request");
    }
    for my $hk (keys %$headers) {
        if ($hk =~ /\0/ || ($headers->{$hk} // "") =~ /\0/) {
            return fail_close($c, 400, "Bad Request");
        }
    }
    my $payload = join("\0",
        "AUTH", $method, $sign_path // "", $query // "",
        $bucket // "", $key // "", $body_len,
        map { $_ . "=" . ($headers->{$_} // "") } sort keys %$headers);
    if (length($payload) > 16382) {
        return fail_close($c, 400, "Bad Request");
    }
    send_imsg(\*STDOUT, 2, $payload);
    push @pending_auth, {
        client => $c,
        method => $method,
        bucket => $bucket,
        key => $key,
        headers => $headers,
        body => $body,
        content_length => $content_length,
    };
}

# Forward storage request to parent (which routes to storage child)
sub forward_to_storage {
    my ($method, $bucket, $key, $headers, $body, $content_length) = @_;

    my $payload = join("\0", $method, $bucket // "", $key // "",
                       $content_length // 0,
                       map { "$_=" . ($headers->{$_} // "") } keys %$headers,
                       "");
    print STDERR "forward_to_storage: sending REQUEST method=$method bucket=$bucket key=$key cl=$content_length\n";
    send_imsg(\*STDOUT, 2, $payload);

    if ($body && length($body) > 0) {
        print STDERR "forward_to_storage: sending BODY len=" . length($body) . "\n";
        send_imsg(\*STDOUT, 4, $body);
    }
    return { status => 0, msg => "pending", body => "", headers => {} };
}

sub send_response {
    my ($c, $status, $msg, $body, $headers) = @_;
    $body //= "";
    $headers //= {};
    # HEAD carries the object size in Content-Length and an empty body.
    my $clen = length($body);
    if (exists $headers->{"Content-Length"}) {
        $clen = delete $headers->{"Content-Length"};
    }
    
    my $resp = "HTTP/1.1 $status $msg\r\n";
    $resp .= "Content-Length: $clen\r\n";
    $resp .= "Connection: keep-alive\r\n";
    for my $h (keys %$headers) {
        $resp .= "$h: $headers->{$h}\r\n";
    }
    $resp .= "\r\n";
    $resp .= $body;
    
    print STDERR "send_response: status=$status, body_len=" . length($body) . ", resp_len=" . length($resp) . "\n";
    print STDERR "send_response: sock=" . fileno($c->{sock}) . "\n";
    print STDERR "send_response: sock defined=" . (defined $c->{sock} ? "yes" : "no") . "\n";
    my $written = syswrite($c->{sock}, $resp);
    print STDERR "send_response: syswrite returned " . ($written // "undef") . " bytes\n";
    unless (defined $written) {
        print STDERR "send_response: syswrite failed: $!\n";
    }
    if (defined $written && $written != length($resp)) {
        print STDERR "send_response: partial write ($written of " . length($resp) . ")\n";
    }
    if (!defined $written) {
        print STDERR "send_response: syswrite failed: $!\n";
    }
}

sub fail_close {
    my ($c, $status, $msg) = @_;
    my $fn = fileno($c->{sock});
    send_response($c, $status, $msg, "");
    $sel->remove($c->{sock});
    delete $clients{$fn} if defined $fn;
    $c->{sock}->close();
}

sub bad_request {
    my ($c) = @_;
    fail_close($c, 400, "Bad Request");
}

# Queue a client until storage replies, or answer immediately.
sub complete_or_queue {
    my ($c, $result) = @_;
    if ($under_parent && ($result->{status} // -1) == 0
        && ($result->{msg} // "") eq "pending") {
        push @pending_clients, $c;
        return;
    }
    send_response($c, $result->{status}, $result->{msg},
                  $result->{body} // "", $result->{headers});
}

# imsg helpers (length-prefixed with type byte)
# Format: [len:4][type:1][payload...]
# sysread/syswrite so select() is not blind to bytes sitting in a
# PerlIO buffer.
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
    my ($sock, $type, $data) = @_;
    my $payload = pack("C a*", $type, $data // "");
    my $msg = pack("N a*", length($payload), $payload);
    my $off = 0;
    while ($off < length($msg)) {
        my $n = syswrite($sock, $msg, length($msg) - $off, $off);
        return if !defined $n || $n == 0;
        $off += $n;
    }
}

# Returns (type, payload). Empty list on EOF or a short read.
sub recv_imsg {
    my ($sock) = @_;
    my $hdr = read_full($sock, 4);
    return unless defined $hdr;
    my ($len) = unpack("N", $hdr);
    return if !defined $len || $len > 16384 || $len < 1;
    my $data = read_full($sock, $len);
    return unless defined $data;
    return (ord(substr($data, 0, 1)), substr($data, 1));
}

# Simple md5 for ETag
