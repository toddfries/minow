#!/usr/bin/env perl
# net.pl - HTTP/S3 handling for objd
# ISC License

use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use Socket qw(IPPROTO_TCP TCP_NODELAY);
use POSIX qw(setuid setgid getpwnam);

$| = 1;

my $VERSION = "0.1.0";

# Read config from parent via stdin (imsg)
my $config = "";
{
    local $/ = "\0";
    $config = <STDIN>;
}
my %cfg = map { split /=/ } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "_stash";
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
) or die "listen: $!";

$server->sockopt(TCP_NODELAY, 1);
print "net: listening on $listen_addr\n";

my $sel = IO::Select->new($server);
my %clients;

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
    
    # Read body if Content-Length
    my $content_length = $headers{'content-length'} // 0;
    my $body = "";
    if ($content_length > 0) {
        # Body should already be in buffer or we need to read more
        # For simplicity, assume it's all there
        if (length($c->{buf}) >= $content_length) {
            $body = substr($c->{buf}, 0, $content_length, "");
        } else {
            return bad_request($c);
        }
    }
    
    # Route S3 requests
    if ($path =~ m{^/([^/]+)/(.+)$}) {
        my ($bucket, $key) = ($1, $2);
        $key =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;  # URL decode
        
        # Forward to ACL for auth, then Storage
        my $auth_result = request_acl($method, $bucket, $key, \%headers, $body);
        unless ($auth_result->{allowed}) {
            return send_response($c, 403, "Forbidden", "");
        }
        
        # Forward to storage
        my $result = request_storage($method, $bucket, $key, \%headers, $body, $content_length);
        send_response($c, $result->{status}, $result->{msg}, $result->{body}, $result->{headers});
    } elsif ($path eq "/") {
        # List buckets (not implemented)
        send_response($c, 501, "Not Implemented", "");
    } else {
        bad_request($c);
    }
}

sub request_acl {
    my ($method, $bucket, $key, $headers, $body) = @_;
    
    # Send request to ACL process via imsg
    my $payload = join("\0", $method, $bucket, $key, 
                       map { "$_=$headers->{$_}" } keys %$headers,
                       "");
    send_imsg(\*STDOUT, 2, $payload);
    
    # Read response
    my $resp = recv_imsg(\*STDIN);
    return { allowed => 1 } unless $resp;
    my ($allowed) = split /\0/, $resp;
    return { allowed => $allowed eq '1' };
}

sub request_storage {
    my ($method, $bucket, $key, $headers, $body, $content_length) = @_;
    
    my $payload = join("\0", $method, $bucket, $key, $content_length,
                       map { "$_=$headers->{$_}" } keys %$headers,
                       "");
    send_imsg(\*STDOUT, 2, $payload);
    
    # If there's a body, send it
    if ($body) {
        send_imsg(\*STDOUT, 3, $body);  # Body type
    }
    
    my $resp = recv_imsg(\*STDIN);
    return { status => 500, msg => "Storage error" } unless $resp;
    
    my ($status, $msg, @rest) = split /\0/, $resp;
    return { status => $status, msg => $msg, body => $rest[0] // "", headers => {} };
}

sub send_response {
    my ($c, $status, $msg, $body, $headers) = @_;
    $headers //= {};
    
    my $resp = "HTTP/1.1 $status $msg\r\n";
    $resp .= "Content-Length: " . length($body) . "\r\n";
    $resp .= "Connection: keep-alive\r\n";
    for my $h (keys %$headers) {
        $resp .= "$h: $headers->{$h}\r\n";
    }
    $resp .= "\r\n";
    $resp .= $body;
    
    syswrite($c->{sock}, $resp);
}

sub bad_request {
    my ($c) = @_;
    send_response($c, 400, "Bad Request", "");
    $c->{sock}->close();
    $sel->remove($c->{sock});
    delete $clients{fileno($c->{sock})};
}

# imsg helpers
sub send_imsg {
    my ($sock, $type, $data) = @_;
    my $msg = pack("N N/a*", $type, $data // "");
    print $sock $msg;
}

sub recv_imsg {
    my ($sock) = @_;
    my $hdr;
    return unless read($sock, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    return if $len > 16384;
    my $data;
    return unless read($sock, $data, $len) == $len;
    return $data;
}