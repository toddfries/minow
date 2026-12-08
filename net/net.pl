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

# net.pl - HTTP/S3 header parse and routing for objd
# ISC License
# Headers only. acl says yes or no. storage then owns the client fd.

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
# Process title "objd: net" (before pledge).
Stash::set_title("objd", "net");
use ObjdPriv;
use IO::Socket::IP;
use IO::Select;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(setuid setgid getpwnam);
use Time::HiRes ();

$| = 1;
$SIG{PIPE} = "IGNORE";

my $VERSION = "0.1.0";

die "net: must be started by objd\n" unless $ENV{OBJD_CHILD};

binmode(STDIN, ":unix");
binmode(STDOUT, ":unix");

# One imsgbuf on the parent socket (stdin and stdout are both that socket).
my $IB = Stash::Imsg->new(fileno(STDIN)) or die "net: imsgbuf_init: $!\n";

my $config = "";
{
    my ($type, $payload, $fd) = $IB->recv;
    die "net: no config\n" if !defined $type || $type != Stash::MSG_CONFIG;
    POSIX::close($fd) if defined $fd && $fd >= 0;
    $config = $payload // "";
}
my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, $config;

my $io_idle = ($cfg{io_timeout} // "") =~ /\A[1-9][0-9]*\z/ ? $cfg{io_timeout} : 300;
my $keepalive_idle = ($cfg{keepalive_idle} // "") =~ /\A[1-9][0-9]*\z/
    ? $cfg{keepalive_idle} : $io_idle;
my $max_conns = ($cfg{max_conns} // "") =~ /\A[1-9][0-9]*\z/ ? $cfg{max_conns} : 1024;
my $sock_buf = ($cfg{sock_buf} // "") =~ /\A[1-9][0-9]*\z/
    ? $cfg{sock_buf} : (2 * 1024 * 1024);

my $user = $cfg{user} // "_stash";
ObjdPriv::drop_privileges($user, "net");

my $listen_addr = $ENV{OBJD_LISTEN} // "127.0.0.1:9000";
# Accept host:port, [v6]:port, or a bare v6 literal ending in :port.
my ($host, $port) =
    $listen_addr =~ /^\[([^\]]+)\]:(\d+)$/ ? ($1, $2) :
    $listen_addr =~ /^(.*):(\d+)$/          ? ($1, $2) :
    die "net: bad OBJD_LISTEN '$listen_addr'\n";

my $server = IO::Socket::IP->new(
    LocalHost => $host,
    LocalPort => $port,
    Proto => 'tcp',
    Listen => 128,
    ReuseAddr => 1,
    ReusePort => 1,
) or die "listen $listen_addr: $@\n";

# IO::Socket's sockopt() sets SOL_SOCKET level options, so TCP_NODELAY
# there became SO_DEBUG on OpenBSD. It needs the IPPROTO_TCP level.
setsockopt($server, IPPROTO_TCP, TCP_NODELAY, 1)
    or print STDERR "net: TCP_NODELAY on listener: $!\n";
# Accepted sockets inherit these sizes. Setting them after accept can
# discard a request that is already queued, and the client then waits
# out a retransmit (about a second on loopback).
if (Stash::sock_buffers(fileno($server), $sock_buf) != 0) {
    print STDERR "net: sock_buffers on listener: $!\n";
}
print STDERR "net: listening on $listen_addr\n";
Stash::pledge("stdio inet unix sendfd recvfd") == 0
    or die "net: pledge: $!";
# Startup is done: tell the parent (its handshake waits for this).
$IB->send(Stash::MSG_ACK, "R\0net") == 1 or die "net: ready: $!\n";

$SIG{TERM} = $SIG{INT} = sub {
    print STDERR "net: shutting down\n";
    $server->close() if $server;
    exit 0;
};

my $sel = IO::Select->new($server, \*STDIN);
# Auth replies are tagged "A". The client fd stays open, off select,
# until acl answers. Storage then owns the fd. Bytes never sit in a scalar.
my @pending_auth;
# Header bytes are read incrementally so one slow client cannot stall
# accept or other connections. Idle timer is seconds since the last byte.
use constant HDR_MAX => 8192;
my %pending_hdr;    # fileno => { sock, buf, last_io }
# Connection logging (pass 8D). fileno => {
#   id     random 64-bit connection id, 16 hex digits (Stash::conn_id)
#   addr, port  peer
#   n      requests seen on this connection
#   t0     accept time (HiRes) for the close line
#   sel    the IO::Select
#   held   1 while storage owns a dup of the client fd (waiting for DONE)
#   drop   1 if the peer went away while storage held it
#   closed 1 once the close line is logged
# }
my %conn_info;
# connection id => fileno, to find the connection when storage reports DONE
my %conn_by_id;

while (1) {
    expire_header_waits($sel);
    my @ready = $sel->can_read(1);
    for my $fh (@ready) {
        if (fileno($fh) == fileno($server)) {
            my $client = $server->accept();
            next unless $client;
            # TCP_NODELAY is not reliably inherited. Buffers are: they were
            # set on the listener so a request already queued is kept.
            setsockopt($client, IPPROTO_TCP, TCP_NODELAY, 1)
                or print STDERR "net: TCP_NODELAY on client: $!\n";
            if (scalar(keys %conn_info) >= $max_conns) {
                my $resp = "HTTP/1.1 503 Service Unavailable\r\n"
                    . "Content-Length: 0\r\nConnection: close\r\n\r\n";
                $client->blocking(1);
                syswrite($client, $resp);
                close $client;
                next;
            }
            # Non-blocking so a short header read returns to select.
            $client->blocking(0);
            my $cid = Stash::conn_id();
            my $now = Time::HiRes::time();
            $conn_info{fileno($client)} = {
                sock => $client,
                id => $cid,
                addr => $client->peerhost // "",
                port => $client->peerport // 0,
                n => 0,
                t0 => $now,
                last_io => $now,
                sel => $sel,
            };
            $conn_by_id{$cid} = fileno($client);
            print STDERR "net: $cid connect from "
                . peer_text($client->peerhost, $client->peerport) . "\n";
            $pending_hdr{fileno($client)} = {
                sock => $client,
                buf => "",
                last_io => $now,
            };
            $sel->add($client);
        } elsif (fileno($fh) == fileno(STDIN)) {
            drain_parent();
        } else {
            read_more_headers($sel, $fh);
        }
    }
}

sub peer_text {
    my ($addr, $port) = @_;
    $addr //= "";
    $port //= 0;
    $addr = "[$addr]" if $addr =~ /:/;
    return Stash::log_clean("$addr:$port", 80);
}

# "bucket/key" as in the approved log format; "/" for the service root.
sub obj_text {
    my ($bucket, $key) = @_;
    $bucket //= "";
    $key //= "";
    return "/" if $bucket eq "";
    return Stash::log_clean($key eq "" ? $bucket : "$bucket/$key");
}

# Log the close line once and forget the connection.
sub conn_closed {
    my ($ci) = @_;
    return if !$ci || $ci->{closed};
    $ci->{closed} = 1;
    delete $conn_by_id{$ci->{id}} if defined $ci->{id};
    my $ms = int((Time::HiRes::time() - ($ci->{t0} // Time::HiRes::time())) * 1000);
    print STDERR "net: $ci->{id} close requests=$ci->{n} ms=$ms\n";
}

# Does this request ask to close, or is it HTTP/1.0 without keep-alive?
sub wants_close {
    my ($hdr, $headers) = @_;
    my $conn = lc($headers->{connection} // "");
    return 1 if $conn =~ /\bclose\b/;
    return 1 if $hdr =~ /\A[A-Z]+ \S+ HTTP\/1\.0\r\n/ && $conn !~ /\bkeep-alive\b/;
    return 0;
}

# 408 if no byte has moved for io_idle (headers in progress) or
# keepalive_idle (waiting for the next request).
sub expire_header_waits {
    my ($sel) = @_;
    my $now = Time::HiRes::time();
    for my $fn (keys %pending_hdr) {
        my $st = $pending_hdr{$fn};
        my $idle = (defined $st->{buf} && length($st->{buf}))
            ? $io_idle : $keepalive_idle;
        next if $now - ($st->{last_io} // $now) < $idle;
        send_error($st->{sock}, 408, "Request Timeout");
        finish_client($sel, $st->{sock});
    }
}

# One byte at a time so a body that shared the packet stays in the kernel.
# Returns to the event loop on EAGAIN. 431 if the headers exceed HDR_MAX.
sub read_more_headers {
    my ($sel, $sock) = @_;
    my $fn = fileno($sock);
    my $st = $pending_hdr{$fn};
    if (!$st) {
        finish_client($sel, $sock);
        return;
    }
    while (1) {
        my $n = sysread($sock, my $byte, 1);
        if (!defined $n) {
            return if $!{EINTR} || $!{EAGAIN} || $!{EWOULDBLOCK};
            finish_client($sel, $sock);
            return;
        }
        if ($n == 0) {
            finish_client($sel, $sock);
            return;
        }
        my $now = Time::HiRes::time();
        $st->{last_io} = $now;
        if (my $ci = $conn_info{$fn}) {
            $ci->{last_io} = $now;
        }
        $st->{buf} .= $byte;
        if (length($st->{buf}) >= 4 && $st->{buf} =~ /\r\n\r\n\z/) {
            if (length($st->{buf}) > HDR_MAX) {
                send_error($sock, 431, "Request Header Fields Too Large");
                finish_client($sel, $sock);
                return;
            }
            my $hdr = $st->{buf};
            delete $pending_hdr{$fn};
            # Storage and the 100-continue write use blocking I/O.
            $sock->blocking(1);
            handle_request($sel, $sock, $hdr);
            return;
        }
        if (length($st->{buf}) >= HDR_MAX) {
            send_error($sock, 431, "Request Header Fields Too Large");
            finish_client($sel, $sock);
            return;
        }
    }
}

sub drain_parent {
    if ($IB->read <= 0) {
        print STDERR "net: parent closed\n";
        exit 0;
    }
    while (my ($type, $payload, $fd) = $IB->get) {
        parent_message($type, $payload, $fd);
    }
}

sub parent_message {
    my ($type, $payload, $fd) = @_;
    POSIX::close($fd) if defined $fd && $fd >= 0;
    if (!defined $type || $type < 0 || $type == Stash::MSG_SHUTDOWN) {
        print STDERR "net: parent closed\n";
        exit 0;
    }
    if ($type == Stash::MSG_BODY) {
        print STDERR "net: BODY frame rejected\n";
        return;
    }
    if ($type == Stash::MSG_DONE) {
        storage_done($payload // "");
        return;
    }
    if ($type == Stash::MSG_AUTH_REPLY && defined $payload && $payload =~ /^A\0/) {
        my $pend = shift @pending_auth;
        my (undef, $ok) = split /\0/, $payload, 3;
        if (!$pend) {
            return;
        }
        if (($ok // "") eq "1") {
            handoff($pend);
        } else {
            send_error($pend->{sock}, 403, "Forbidden");
            finish_client($pend->{sel}, $pend->{sock});
        }
    }
}

sub handle_request {
    my ($sel, $sock, $hdr) = @_;

    my ($method, $target, $headers) = parse_request($hdr);
    if (!$method) {
        send_error($sock, 400, "Bad Request");
        finish_client($sel, $sock);
        return;
    }
    my $ci = $conn_info{fileno($sock)};
    if ($ci) {
        $ci->{n}++;
        $ci->{close} = wants_close($hdr, $headers);
    }

    my ($path, $query) = split /\?/, $target, 2;
    $query //= "";

    my ($bucket, $key);
    if ($path eq "/") {
        # ListBuckets is GET /. Other methods on the service root stay 501.
        if ($method ne "GET") {
            send_error($sock, 501, "Not Implemented");
            finish_client($sel, $sock);
            return;
        }
        ($bucket, $key) = ("", "");
    } else {
        if ($path !~ m{^/([^/]+)(?:/(.*))?$}) {
            send_error($sock, 400, "Bad Request");
            finish_client($sel, $sock);
            return;
        }
        ($bucket, $key) = ($1, $2 // "");
    }
    $bucket = url_decode($bucket);
    $key = url_decode($key);
    # %00 decodes to NUL after queue_auth's raw-path check would see it.
    # NUL is the field separator in the acl and storage frames, so a key
    # such as "a%00b" shifts every later field (content-length, headers).
    if ($bucket =~ /\0/ || $key =~ /\0/) {
        send_error($sock, 400, "Bad Request");
        finish_client($sel, $sock);
        return;
    }

    # HTTP/1.1 chunked (aws-cli 2.23+ aws-chunked uploads). Storage
    # decodes the framing from the client socket. A message with both
    # Transfer-Encoding and Content-Length is ambiguous (smuggling).
    my $te = lc($headers->{"transfer-encoding"} // "");
    $te =~ s/\s+//g;
    my $chunked = 0;
    if ($te ne "") {
        if ($te ne "chunked" || exists $headers->{"content-length"}) {
            send_error($sock, 400, "Bad Request");
            finish_client($sel, $sock);
            return;
        }
        $chunked = 1;
    }
    my $ce = lc($headers->{"content-encoding"} // "");
    $ce =~ s/\s+//g;
    # Other Content-Encoding values are left as before (stored as sent).
    $chunked = 1 if $ce eq "aws-chunked";
    if (($headers->{"x-amz-content-sha256"} // "") =~ /^STREAMING-AWS4-/i) {
        $headers->{"x-stash-stream-signed"} = "1";
    }

    my $prefix = query_param($query, "prefix");
    my $delim = query_param($query, "delimiter");
    my $maxkeys = query_param($query, "max-keys");
    my $token = query_param($query, "continuation-token");
    my $upload_id = query_param($query, "uploadId");
    my $part_number = query_param($query, "partNumber");
    my $op = $method;
    my $clen = "0";
    if ($path eq "/") {
        # Only GET / gets here; it is authenticated like every other op.
        $op = "LISTBUCKETS";
    } elsif (query_has($query, "uploads") && $method eq "POST") {
        $op = "MPU_INIT";
    } elsif ($upload_id ne "" && $part_number ne "" && $method eq "PUT") {
        $op = "MPU_PART";
        $headers->{"x-stash-upload-id"} = $upload_id;
        $headers->{"x-stash-part-number"} = $part_number;
    } elsif ($upload_id ne "" && $method eq "POST") {
        $op = "MPU_COMPLETE";
        $headers->{"x-stash-upload-id"} = $upload_id;
    } elsif ($upload_id ne "" && $method eq "DELETE") {
        $op = "MPU_ABORT";
        $headers->{"x-stash-upload-id"} = $upload_id;
    } elsif ($key eq "") {
        if ($method eq "GET") {
            $op = "LIST";
            $headers->{"x-stash-prefix"} = $prefix;
            $headers->{"x-stash-delimiter"} = $delim;
            $headers->{"x-stash-max-keys"} = $maxkeys eq "" ? "1000" : $maxkeys;
            # One engine, two shapes: list-type=2 is ListObjectsV2
            # (continuation-token, start-after); anything else is V1
            # ListObjects (marker). Both resume after the given key.
            if (query_param($query, "list-type") eq "2") {
                $headers->{"x-stash-list-version"} = "2";
                $headers->{"x-stash-token"} = $token ne "" ? $token
                    : query_param($query, "start-after");
            } else {
                $headers->{"x-stash-list-version"} = "1";
                $headers->{"x-stash-token"} = query_param($query, "marker");
            }
            my $enc = query_param($query, "encoding-type");
            $headers->{"x-stash-encoding-type"} = $enc eq "url" ? "url" : "";
        } elsif ($method eq "PUT") {
            $op = "MKBUCKET";
        } elsif ($method eq "DELETE") {
            $op = "RMBUCKET";
        } else {
            send_error($sock, 404, "Not Found");
            finish_client($sel, $sock);
            return;
        }
    }
    if (defined $headers->{"content-length"}) {
        if ($headers->{"content-length"} !~ /^\d+$/) {
            send_error($sock, 400, "Bad Request");
            finish_client($sel, $sock);
            return;
        }
        $clen = $headers->{"content-length"};
    } elsif ($method eq "PUT" && !$chunked) {
        send_error($sock, 411, "Length Required");
        finish_client($sel, $sock);
        return;
    }

    # Body stays in the kernel socket. Take the fd off select so those
    # bytes are not parsed as another request while acl decides.
    $sel->remove($sock);
    if ($ci) {
        print STDERR "net: " . Stash::req_label($ci->{id}, $ci->{n})
            . " " . Stash::log_clean($method, 16) . " "
            . obj_text($bucket, $key)
            . " clen=" . Stash::log_clean($clen, 32) . "\n";
    }
    queue_auth($sel, $sock, $method, $path, $query, $bucket, $key,
               $headers, $op, $clen);
}

sub queue_auth {
    my ($sel, $sock, $method, $path, $query, $bucket, $key, $headers,
        $op, $clen) = @_;
    if (($path // "") =~ /\0/ || ($query // "") =~ /\0/ ||
        ($method // "") =~ /\0/) {
        send_error($sock, 400, "Bad Request");
        finish_client($sel, $sock);
        return;
    }
    for my $hk (keys %$headers) {
        if ($hk =~ /\0/ || ($headers->{$hk} // "") =~ /\0/) {
            send_error($sock, 400, "Bad Request");
            finish_client($sel, $sock);
            return;
        }
    }
    my $ci = $conn_info{fileno($sock)} // {};
    my $payload = Stash::req_pack($ci->{id}, $ci->{addr}, $ci->{port},
        join("\0",
        "AUTH", $method, $path // "", $query // "",
        $bucket // "", $key // "", $clen,
        map { $_ . "=" . ($headers->{$_} // "") } sort keys %$headers),
        $ci->{n} // 0, 0);
    if (length($payload) > 16000) {
        send_error($sock, 431, "Request Header Fields Too Large");
        finish_client($sel, $sock);
        return;
    }
    my $rc = $IB->send(Stash::MSG_AUTH_REQ, $payload, -1);
    if ($rc != 1) {
        print STDERR "net: auth send: $!\n";
        send_error($sock, 500, "Internal Server Error");
        finish_client($sel, $sock);
        return;
    }
    push @pending_auth, {
        sel => $sel,
        sock => $sock,
        headers => $headers,
        op => $op,
        bucket => $bucket,
        key => $key,
        clen => $clen,
    };
}

sub handoff {
    my ($pend) = @_;
    my $sock = $pend->{sock};
    my $headers = $pend->{headers};
    # Do not invite a body we will refuse (signed aws-chunked streaming).
    if (($pend->{op} // "") eq "PUT" &&
        !(($headers->{"x-stash-stream-signed"} // "") eq "1") &&
        ($headers->{expect} // "") =~ /100-continue/i) {
        write_all($sock, "HTTP/1.1 100 Continue\r\n\r\n");
    }
    my $payload = join("\0", $pend->{op}, $pend->{bucket}, $pend->{key},
        $pend->{clen},
        map { "$_=" . $headers->{$_} } sort keys %$headers);
    my $ci = $conn_info{fileno($sock)} // {};
    my $flags = $ci->{close} ? Stash::REQ_F_CLOSE : 0;
    my $rc = $IB->send(Stash::MSG_REQUEST,
        Stash::req_pack($ci->{id}, $ci->{addr}, $ci->{port}, $payload,
            $ci->{n} // 0, $flags),
        fileno($sock));
    if ($rc != 1) {
        print STDERR "net: imsg_send: $!\n";
        send_error($sock, 500, "Internal Server Error");
        finish_client($pend->{sel}, $sock);
        return;
    }
    # Keep our copy of the client fd: storage got a dup. We wait for
    # MSG_DONE before reading the next request (keep-alive) or closing.
    $ci->{held} = 1;
    $sel->remove($sock) if $sel && $sel->exists($sock);
}

sub parse_request {
    my ($hdr) = @_;
    return unless $hdr =~ /\A([A-Z]+) (\S+) HTTP\/(\d+\.\d)\r\n/s;
    my ($method, $target) = ($1, $2);
    my $rest = $hdr;
    $rest =~ s/\A[^\r\n]*\r\n//;
    $rest =~ s/\r\n\r\n\z//;
    my %headers;
    for my $line (split /\r\n/, $rest, -1) {
        next if $line eq "";
        if ($line =~ /^([^:\s]+):\s*(.*)$/) {
            my ($name, $val) = (lc($1), $2);
            # acl and storage frames are NUL-separated name=value; a name
            # holding '=' would split at the wrong place there.
            return if $name =~ /=/;
            $val =~ s/\s+\z//;
            # Repeated headers are one comma-joined value, which is also
            # what SigV4 signs (canonical headers combine duplicates with
            # ","). Last-wins let a client sign one value and have us act
            # on another, or send two Content-Lengths.
            $headers{$name} = exists $headers{$name}
                ? "$headers{$name},$val" : $val;
        }
    }
    return ($method, $target, \%headers);
}

sub query_has {
    my ($query, $want) = @_;
    return 0 if !defined $query || $query eq "";
    for my $pair (split /&/, $query) {
        my ($k) = split /=/, $pair, 2;
        next unless defined $k;
        $k = url_decode($k);
        return 1 if $k eq $want;
    }
    return 0;
}

sub query_param {
    my ($query, $want) = @_;
    return "" if !defined $query || $query eq "";
    for my $pair (split /&/, $query) {
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k;
        $v //= "";
        $k = url_decode($k);
        $v = url_decode($v);
        return $v if $k eq $want;
    }
    return "";
}

sub url_decode {
    my ($s) = @_;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return $s;
}

sub write_all {
    my ($sock, $buf) = @_;
    my $off = 0;
    while ($off < length($buf)) {
        my $n = syswrite($sock, $buf, length($buf) - $off, $off);
        if (!defined $n) {
            next if $!{EINTR};
            return 0;
        }
        return 0 if $n == 0;
        $off += $n;
    }
    return 1;
}

# storage finished the response for one request ("conn_hex\0reqno\0keep").
sub storage_done {
    my ($payload) = @_;
    my ($id, undef, $keep) = split /\0/, $payload, 3;
    my $fn = $conn_by_id{$id // ""};
    return if !defined $fn;
    my $ci = $conn_info{$fn} or return;
    $ci->{held} = 0;
    my $sock = $ci->{sock};
    if ($ci->{drop} || !$keep || !defined $sock) {
        delete $conn_info{$fn};
        conn_closed($ci);
        close $sock if defined $sock;
        return;
    }
    # keep-alive: read the next request on this connection
    $sock->blocking(0);
    # Next request is small headers. Body transfers turn Nagle back on.
    Stash::tcp_nodelay(fileno($sock), 1);
    my $now = Time::HiRes::time();
    $ci->{last_io} = $now;
    $pending_hdr{$fn} = { sock => $sock, buf => "", last_io => $now };
    $ci->{sel}->add($sock) if $ci->{sel} && !$ci->{sel}->exists($sock);
}

sub send_error {
    my ($sock, $status, $msg) = @_;
    # net answers errors itself and closes the connection afterwards.
    my $resp = "HTTP/1.1 $status $msg\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    write_all($sock, $resp);
}

sub finish_client {
    my ($sel, $sock) = @_;
    my $fn = eval { fileno($sock) };
    my $held = 0;
    if (defined $fn) {
        delete $pending_hdr{$fn};
        my $ci = $conn_info{$fn};
        if ($ci && $ci->{held}) {
            # storage still writes the response on its dup of this fd.
            # Keep our fd open so its number is not reused; storage_done
            # logs the close and closes it.
            $ci->{drop} = 1;
            $held = 1;
        } else {
            delete $conn_info{$fn};
            conn_closed($ci);
        }
    }
    $sel->remove($sock) if $sel && $sel->exists($sock);
    close $sock unless $held;
}
