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

# net.pl - HTTP/S3 handling for objd (standalone, handles auth+storage)
# ISC License

use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(setuid setgid getpwnam);
use File::Path qw(make_path);
use Digest::MD5 qw(md5_hex);
use Time::Local qw(timegm);
use Cwd qw(getcwd);

$| = 1;

my $VERSION = "0.1.0";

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

# Initialize storage
my $data_dir = $cfg{data_dir} // "/var/minow";
make_path($data_dir) unless -d $data_dir;

# Credentials
my %credentials = (
    'minow' => 'change-me',
);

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
# FIFO: storage handles one request at a time and replies in order.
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
                # RESPONSE from storage, via the parent.
                # payload: status \0 msg \0 header-lines \0 body
                my ($type, $payload) = recv_imsg(\*STDIN);
                if (defined $type && $type == 3) {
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
    
    # Parse headers
    my %headers;
    while ($req =~ /^([^:]+):\s*(.+)$/gm) {
        $headers{lc($1)} = $2;
    }
    
    # Read body if Content-Length or chunked
    my $content_length = $headers{'content-length'} // 0;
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
    
    # Route S3 requests
    print STDERR "Routing: method=$method path=$path\n";
    if ($path =~ m{^/([^/]+)/(.*)$}) {
        my ($bucket, $key) = ($1, $2);
        $key =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;  # URL decode
        
        print STDERR "Routing: bucket=$bucket key='$key'\n";
        
        if ($key eq '') {
            # List operation on bucket - forward to storage
            print STDERR "Routing to LIST handler\n";
            my $result = forward_to_storage('LIST', $bucket, '', \%headers, '', 0);
            print STDERR "LIST handler returned: status=" . $result->{status} . ", body_len=" . length($result->{body} // "") . "\n";
            complete_or_queue($c, $result);
            return;
        }
        
        # Check auth
        my $allowed = check_auth(\%headers, $method, $bucket, $key, $body);
        unless ($allowed) {
            return send_response($c, 403, "Forbidden", "");
        }
        
        # Forward to storage child via imsg
        my $result = forward_to_storage($method, $bucket, $key, \%headers, $body, $content_length);
        complete_or_queue($c, $result);
    } elsif ($path eq "/") {
        # List buckets - not implemented yet
        send_response($c, 501, "Not Implemented", "");
    } else {
        bad_request($c);
    }
}

sub handle_storage {
    my ($method, $bucket, $key, $headers, $body) = @_;
    
    # Create bucket directory
    my $bucket_path = "$data_dir/$bucket";
    make_path($bucket_path) unless -d $bucket_path;
    
    if ($method eq 'PUT') {
        my $tmp_path = "$data_dir/$bucket/$key.tmp.$$";
        open(my $fh, '>', $tmp_path) or return { status => 500, msg => "Cannot create temp file" };
        print $fh $body;
        close($fh);
        rename($tmp_path, "$data_dir/$bucket/$key");
        my $etag = '"' . md5_hex($body) . '"';
        return { status => 200, msg => "OK", body => "", headers => { "ETag" => $etag } };
    } elsif ($method eq 'GET') {
        my $path = "$data_dir/$bucket/$key";
        unless (-f $path) {
            return { status => 404, msg => "Not Found" };
        }
        my $range = $headers->{'range'};
        my ($offset, $length) = (0, -s $path);
        if ($range && $range =~ /bytes=(\d+)-(\d*)/) {
            $offset = $1;
            $length = ($2 ? $2 - $1 + 1 : $length - $offset);
        }
        open(my $fh, '<', $path) or return { status => 500, msg => "Cannot open file" };
        seek($fh, $offset, 0);
        read($fh, my $body, $length);
        close($fh);
        return { status => 200, msg => "OK", body => $body, headers => {} };
    } elsif ($method eq 'HEAD') {
        my $path = "$data_dir/$bucket/$key";
        unless (-f $path) {
            return { status => 404, msg => "Not Found" };
        }
        my $size = -s $path;
        return { status => 200, msg => "OK", body => "",
                 headers => { "Content-Length" => $size } };
    } elsif ($method eq 'DELETE') {
        my $path = "$data_dir/$bucket/$key";
        unless (-f $path) {
            return { status => 404, msg => "Not Found" };
        }
        unlink($path);
        return { status => 204, msg => "No Content", body => "", headers => {} };
    } elsif ($method eq 'LIST') {
        print STDERR "LIST: ENTERING handler\n";
        my $bucket_path = "$data_dir/$bucket";
        print STDERR "LIST: bucket_path=$bucket_path\n";
        unless (-d $bucket_path) {
            print STDERR "LIST: not a directory\n";
            return { status => 404, msg => "Not Found" };
        }
        print STDERR "LIST: opendir '$bucket_path' (exists: " . (-d $bucket_path ? 1 : 0) . ", readable: " . (-r $bucket_path ? 1 : 0) . ", writable: " . (-w $bucket_path ? 1 : 0) . ")\n";
        my $dh;
        my $cwd = getcwd() || "unknown";
        print STDERR "LIST: cwd='$cwd' euid=$> egid=$) uid=$< gid=$)\n";
        my $abs_path = $bucket_path;
        $abs_path = "/$abs_path" unless $abs_path =~ m{^/};
        print STDERR "LIST: abs_path='$abs_path'\n";
        print STDERR "LIST: real_uid=" . $< . " euid=$> egid=$)\n";

        unless (opendir($dh, $bucket_path)) {
            my $err = $! || "unknown error";
            my $errnum = $! + 0;
            print STDERR "LIST: opendir failed: err='$err' errnum=$errnum (errno: $!)\n";
            print STDERR "LIST: bucket_path='$bucket_path' exists=" . (-d $bucket_path ? 1 : 0) . " readable=" . (-r $bucket_path ? 1 : 0) . " writable=" . (-w $bucket_path ? 1 : 0) . " euid=$> egid=$) uid=$< gid=$)\n";
            print STDERR "LIST: real_uid=" . $< . " euid=$> egid=$)\n";
            return { status => 500, msg => "Cannot read bucket: $err (errno=$!)" };
        }
        print STDERR "LIST: opendir success\n";
        my @keys;
        while (my $entry = readdir($dh)) {
            next if $entry =~ /^\./;
            next if $entry =~ /\.tmp\.\d+$/;
            push @keys, $entry;
        }
        closedir($dh);
        print STDERR "LIST: keys=" . join(",", @keys) . "\n";
        
        my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult>\n";
        for my $k (@keys) {
            my $path = "$data_dir/$bucket/$k";
            my $size = -s $path;
            my $mtime = (stat($path))[9];
            # Format mtime as ISO8601 UTC
            my @gmt = gmtime($mtime);
            my $mtime_str = sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ",
                $gmt[5] + 1900, $gmt[4] + 1, $gmt[3],
                $gmt[2], $gmt[1], $gmt[0]);
            $xml .= "  <Contents>\n";
            $xml .= "    <Key>$k</Key>\n";
            $xml .= "    <Size>$size</Size>\n";
            $xml .= "    <LastModified>$mtime_str</LastModified>\n";
            $xml .= "  </Contents>\n";
        }
        $xml .= "</ListBucketResult>\n";
        print STDERR "LIST XML len: " . length($xml) . "\n";
        print STDERR "LIST returning, calling send_response\n";
        print STDERR "LIST: body length = " . length($xml) . "\n";
        print STDERR "LIST: about to call send_response\n";
        my $result = { status => 200, msg => "OK", body => $xml, headers => { 'Content-Type' => 'application/xml' } };
        print STDERR "LIST: result created, returning\n";
        return $result;
    } else {
        return { status => 501, msg => "Not Implemented" };
    }
}

sub check_auth {
    my ($headers) = @_;
    
    if (my $auth = $headers->{'authorization'}) {
        if ($auth =~ /^AWS4-HMAC-SHA256\s+Credential=([^\/]+)\//) {
            my $access_key = $1;
            return exists $credentials{$access_key} ? 1 : 0;
        }
    }
    return 0;
}

# Forward storage request to parent (which routes to storage child)
sub forward_to_storage {
    my ($method, $bucket, $key, $headers, $body, $content_length) = @_;
    
    # Check if we're running under parent via environment variable
    my $is_standalone = !$ENV{OBJD_CHILD};
    
    if (!$is_standalone) {
        # Running under parent - use imsg (async)
        # Send REQUEST message to parent
        my $payload = join("\0", $method, $bucket // "", $key // "",
                           $content_length // 0,
                           map { "$_=" . ($headers->{$_} // "") } keys %$headers,
                           "");
        print STDERR "forward_to_storage: sending REQUEST method=$method bucket=$bucket key=$key cl=$content_length\n";
        send_imsg(\*STDOUT, 2, $payload);  # REQUEST type
        
        # If there's a body, send BODY message
        if ($body && length($body) > 0) {
            print STDERR "forward_to_storage: sending BODY len=" . length($body) . "\n";
            send_imsg(\*STDOUT, 4, $body);  # BODY type
        }
        
        # Return a placeholder - response will be handled asynchronously via main loop
        # The caller should NOT wait for response here
        return { status => 0, msg => "pending", body => "", headers => {} };
    } else {
        # Standalone mode - call handle_storage directly
        print STDERR "forward_to_storage: standalone mode, calling handle_storage directly\n";
        return handle_storage($method, $bucket, $key, $headers, $body);
    }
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

sub bad_request {
    my ($c) = @_;
    send_response($c, 400, "Bad Request", "");
    $c->{sock}->close();
    $sel->remove($c->{sock});
    delete $clients{fileno($c->{sock})};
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
sub compute_etag {
    my ($data) = @_;
    return md5_hex($data);
}