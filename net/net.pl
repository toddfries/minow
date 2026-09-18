#!/usr/bin/env perl
# objd net process - HTTP/S3 handling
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
    # TODO: Parse HTTP, verify SigV4, forward to ACL/storage via imsg
    # For now, return 501
    my $resp = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    syswrite($c->{sock}, $resp);
    $c->{sock}->close();
    $sel->remove($c->{sock});
    delete $clients{fileno($c->{sock})};
}