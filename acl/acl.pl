#!/usr/bin/env perl
# objd acl process - authorization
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
my $user = $cfg{user} // "_stash";
my @pw = getpwnam($user) or die "User $user not found";
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

print "acl: started\n";

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr;
    last unless read(STDIN, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    last if $len > 16384;
    my $data;
    last unless read(STDIN, $data, $len) == $len;
    
    # TODO: Parse auth request, check credentials
    # For now, always allow
    my $resp = pack("N N/a*", 2, "OK");  # AUTH_OK
    print STDOUT $resp;
}