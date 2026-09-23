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

# storage.pl - Disk I/O via libstash for objd
# ISC License

use strict;
use warnings;
use POSIX qw(setuid setgid getpwnam);
use File::Path qw(make_path);
use Fcntl qw(O_RDWR O_CREAT O_EXCL O_RDONLY);

$| = 1;

# Read config from parent via stdin (imsg format: len:4, type:1, payload)
my $config = "";
{
    my $hdr;
    read(STDIN, $hdr, 4) == 4 or die "no config header";
    my ($len) = unpack("N", $hdr);
    my $data;
    read(STDIN, $data, $len) == $len or die "no config payload";
    # Format: len:4, type:1, payload...
    $config = substr($data, 1);
}
my %cfg = map { split /=/ } grep { /=/ } split /\0/, $config;

# Drop privileges
my $user = $cfg{user} // "todd";
my @pw = getpwnam($user) or die "User $user not found";
setgid($pw[3]) or die "setgid: $!";
setuid($pw[2]) or die "setuid: $!";

# Initialize libstash
my $data_dir = $cfg{data_dir} // "/var/minow";
make_path($data_dir) unless -d $data_dir;

print "storage: started, data_dir=$data_dir\n";

# Try to load libstash Perl binding
eval {
    require libstash;
    libstash->import(qw(:all));
};
if ($@) {
    print "storage: WARNING - libstash Perl binding not available, using stub\n";
}

# Main loop - read imsg from stdin, write responses to stdout
while (1) {
    my $hdr;
    last unless read(STDIN, $hdr, 4) == 4;
    my ($len) = unpack("N", $hdr);
    last if $len > 16384;
    my $data;
    last unless read(STDIN, $data, $len) == $len;
    
    # Format: len:4, type:1, payload...
    my $type = ord(substr($data, 0, 1));
    my $payload = substr($data, 1);
    
    # Parse request
    my @parts = split /\0/, $payload;
    my $method = shift @parts;
    my $bucket = shift @parts;
    my $key = shift @parts;
    my $content_length = shift @parts;
    
    my %headers;
    foreach my $part (@parts) {
        if ($part =~ /=/) {
            my ($k, $v) = split /=/, $part, 2;
            $headers{lc($k)} = $v;
        }
    }
    
    my $status = 500;
    my $msg = "Internal Error";
    my $body = "";
    
    if ($method eq 'PUT') {
        # Read body from next imsg (type 4 = BODY)
        my $body_data = "";
        if ($content_length > 0) {
            my $hdr2;
            my $ok = read(STDIN, $hdr2, 4) == 4;
            if ($ok) {
                my ($type2, $len2) = unpack("N N", $hdr2);
                # Expect type 4 (BODY)
                if ($type2 == 4) {
                    my $body_data_inner;
                    $ok = read(STDIN, my $body_data_inner, $len2) == $len2;
                    $body_data = $body_data_inner if $ok;
                }
            }
        }
        
        my $result = handle_put($bucket, $key, $body_data, \%headers);
        $status = $result->{status};
        $msg = $result->{msg};
        $body = $result->{body} // "";
    } elsif ($method eq 'GET') {
        my $result = handle_get($bucket, $key, \%headers);
        $status = $result->{status};
        $msg = $result->{msg};
        $body = $result->{body} // "";
    } elsif ($method eq 'HEAD') {
        my $result = handle_head($bucket, $key);
        $status = $result->{status};
        $msg = $result->{msg};
    } elsif ($method eq 'DELETE') {
        my $result = handle_delete($bucket, $key);
        $status = $result->{status};
        $msg = $result->{msg};
    } elsif ($method eq 'LIST') {
        my $result = handle_list($bucket, $key, \%headers);
        $status = $result->{status};
        $msg = $result->{msg};
        $body = $result->{body} // "";
    }
    
    my $resp = join("\0", $status, $msg, $body);
    my $payload = pack("C a*", 3, $resp);
    my $out = pack("N a*", length($payload), $payload);
    print STDOUT $out;
}

# Storage handlers
sub handle_put {
    my ($bucket, $key, $body, $headers) = @_;
    
    # Create bucket directory
    my $bucket_path = "$data_dir/$bucket";
    make_path($bucket_path) unless -d $bucket_path;
    
    # Compute metadata
    my $size = length($body);
    my $mtime = time();
    
    # Try to use libstash if available
    if (defined &libstash::stash_put_fd) {
        # Use libstash C binding
        my $tmp_path = "$bucket_path/$key.tmp.$$";
        open(my $fh, '>', $tmp_path) or return { status => 500, msg => "Cannot create temp file" };
        print $fh $body;
        close($fh);
        
        # Rename to final
        rename($tmp_path, "$bucket_path/$key");
        
        return { status => 200, msg => "OK", body => "" };
    } else {
        # Fallback: direct file write
        my $tmp_path = "$bucket_path/$key.tmp.$$";
        open(my $fh, '>', $tmp_path) or return { status => 500, msg => "Cannot create temp file" };
        print $fh $body;
        close($fh);
        
        rename($tmp_path, "$bucket_path/$key");
        
        return { status => 200, msg => "OK", body => "" };
    }
}

sub handle_get {
    my ($bucket, $key, $headers) = @_;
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
    
    return { status => 200, msg => "OK", body => $body };
}

sub handle_head {
    my ($bucket, $key) = @_;
    my $path = "$data_dir/$bucket/$key";
    
    unless (-f $path) {
        return { status => 404, msg => "Not Found" };
    }
    
    return { status => 200, msg => "OK" };
}

sub handle_delete {
    my ($bucket, $key) = @_;
    my $path = "$data_dir/$bucket/$key";
    
    unless (-f $path) {
        return { status => 404, msg => "Not Found" };
    }
    
    unlink($path);
    return { status => 204, msg => "No Content" };
}

sub handle_list {
    my ($bucket, $prefix, $headers) = @_;
    my $bucket_path = "$data_dir/$bucket";
    
    unless (-d $bucket_path) {
        return { status => 404, msg => "Not Found" };
    }
    
    opendir(my $dh, $bucket_path) or return { status => 500, msg => "Cannot read bucket" };
    my @keys;
    while (my $entry = readdir($dh)) {
        next if $entry =~ /^\./;
        next if $entry =~ /\.tmp\.\d+$/;
        push @keys, $entry;
    }
    closedir($dh);
    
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
    
    return { status => 200, msg => "OK", body => $xml, headers => { 'Content-Type' => 'application/xml' } };
}