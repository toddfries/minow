#!/usr/bin/env perl
# acl.pl - Authorization for objd
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);

$| = 1;

# Read config from parent via stdin (imsg)
my $config = "";
{
    local $/ = "\0";
    $config = <STDIN>;
}
my %cfg = map { split /=/ } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "todd";
my @pw = getpwnam($user) or die "User $user not found";
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

print "acl: started\n";

# Simple credential store (in practice, load from config)
my %credentials = (
    'minow' => 'change-me',
);

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr;
    last unless read(STDIN, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    last if $len > 16384;
    my $data;
    last unless read(STDIN, $data, $len) == $len;
    
    # Parse request
    my @parts = split /\0/, $data;
    my $method = shift @parts;
    my $bucket = shift @parts;
    my $key = shift @parts;
    
    my %headers;
    foreach my $part (@parts) {
        if ($part =~ /=/) {
            my ($k, $v) = split /=/, $part, 2;
            $headers{lc($k)} = $v;
        }
    }
    
    my $allowed = 0;
    my $msg = "";
    
    # Check Authorization header
    if (my $auth = $headers{'authorization'}) {
        if ($auth =~ /^AWS4-HMAC-SHA256\s+Credential=([^\/]+)\//) {
            my $access_key = $1;
            if (exists $credentials{$access_key}) {
                $allowed = 1;
            } else {
                $msg = "Invalid access key";
            }
        }
    } else {
        $msg = "Missing Authorization header";
    }
    
    # Send response
    my $resp = $allowed ? "1" : "0";
    $resp .= "\0$msg" if $msg;
    
    my $out = pack("N N/a*", 3, $resp);
    print STDOUT $out;
}