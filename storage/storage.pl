#!/usr/bin/env perl
# objd storage process - disk I/O via libstash
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);
use File::Path qw(make_path);
use Fcntl qw(O_RDWR O_CREAT O_EXCL);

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

# Initialize libstash
my $data_dir = $cfg{data_dir} // "/var/minow";
make_path($data_dir) unless -d $data_dir;

print "storage: started, data_dir=$data_dir\n";

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr;
    last unless read(STDIN, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    last if $len > 16384;
    my $data;
    last unless read(STDIN, $data, $len) == $len;
    
    # TODO: Parse storage request, call libstash via XS/FFI
    # For now, return OK
    my $resp = pack("N N/a*", 2, "OK");
    print STDOUT $resp;
}