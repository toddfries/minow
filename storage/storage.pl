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
use Digest::MD5 qw(md5_hex);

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

print STDERR "storage: started, data_dir=$data_dir\n";

# Try to load libstash Perl binding
eval {
    require libstash;
    libstash->import(qw(:all));
};
if ($@) {
    print STDERR "storage: WARNING - libstash Perl binding not available, using stub\n";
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
    
    my $result;
    if ($method eq 'PUT') {
        # Next frame is BODY: [len:4][type:1][bytes]
        my $body_data = "";
        if (($content_length // 0) > 0) {
            my $hdr2;
            last unless read(STDIN, $hdr2, 4) == 4;
            my ($len2) = unpack("N", $hdr2);
            last if !defined $len2 || $len2 > 16384 || $len2 < 1;
            my $frame;
            last unless read(STDIN, $frame, $len2) == $len2;
            my $type2 = ord(substr($frame, 0, 1));
            if ($type2 == 4) {
                $body_data = substr($frame, 1);
            }
        }
        $result = handle_put($bucket, $key, $body_data, \%headers);
    } elsif ($method eq 'GET') {
        $result = handle_get($bucket, $key, \%headers);
    } elsif ($method eq 'HEAD') {
        $result = handle_head($bucket, $key);
    } elsif ($method eq 'DELETE') {
        $result = handle_delete($bucket, $key);
    } elsif ($method eq 'LIST') {
        $result = handle_list($bucket, $key, \%headers);
    } else {
        $result = { status => 400, msg => "Bad Request" };
    }

    my $rh = $result->{headers} // {};
    my $htext = join("\n", map { "$_: $rh->{$_}" } sort keys %$rh);
    my $resp = join("\0", $result->{status}, $result->{msg},
                    $htext, $result->{body} // "");
    my $out_payload = pack("C a*", 3, $resp);
    print STDOUT pack("N a*", length($out_payload), $out_payload);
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
        my $etag = '"' . md5_hex($body) . '"';
        return { status => 200, msg => "OK", body => "", headers => { ETag => $etag } };
    } else {
        # Fallback: direct file write
        my $tmp_path = "$bucket_path/$key.tmp.$$";
        open(my $fh, '>', $tmp_path) or return { status => 500, msg => "Cannot create temp file" };
        print $fh $body;
        close($fh);
        
        rename($tmp_path, "$bucket_path/$key");
        my $etag = '"' . md5_hex($body) . '"';
        return { status => 200, msg => "OK", body => "", headers => { ETag => $etag } };
    }
}

sub handle_get {
    my ($bucket, $key, $headers) = @_;
    my $path = "$data_dir/$bucket/$key";
    
    unless (-f $path) {
        return { status => 404, msg => "Not Found" };
    }
    
    my $total = -s $path;
    my $range = $headers->{'range'};
    my ($offset, $length) = (0, $total);
    my $status = 200;
    my $msg = "OK";
    my %rh;
    
    if ($range && $range =~ /bytes=(\d+)-(\d*)/) {
        $offset = $1;
        $length = (length($2) ? $2 - $1 + 1 : $total - $offset);
        if ($offset < 0 || $length < 0 || $offset + $length > $total) {
            return { status => 416, msg => "Range Not Satisfiable" };
        }
        $status = 206;
        $msg = "Partial Content";
        $rh{"Content-Range"} = "bytes $offset-" . ($offset + $length - 1) . "/$total";
    }
    
    open(my $fh, '<', $path) or return { status => 500, msg => "Cannot open file" };
    seek($fh, $offset, 0);
    read($fh, my $body, $length);
    close($fh);
    
    return { status => $status, msg => $msg, body => $body, headers => \%rh };
}

sub handle_head {
    my ($bucket, $key) = @_;
    my $path = "$data_dir/$bucket/$key";
    
    unless (-f $path) {
        return { status => 404, msg => "Not Found" };
    }
    my $size = -s $path;
    return { status => 200, msg => "OK", body => "",
             headers => { "Content-Length" => $size } };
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