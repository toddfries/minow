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

# storage.pl - disk I/O for objd
# ISC License
# The client fd arrives with the control imsg. libstash reads and writes
# object bytes. This process writes the HTTP response on that same fd.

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
# Process title "objd: storage" (before pledge).
Stash::set_title("objd", "storage");
use ObjdPriv;
use POSIX qw(setuid setgid getpwnam strftime);
use Time::HiRes ();
use Digest::MD5 qw(md5);
use MIME::Base64 qw(decode_base64);

$| = 1;
$SIG{PIPE} = "IGNORE";
$SIG{TERM} = $SIG{INT} = sub { exit 0; };

binmode(STDIN, ":unix");
binmode(STDOUT, ":unix");

# stash_err values from stash.h
use constant {
    STASH_OK => 0,
    STASH_ERR_INVAL => -1,
    STASH_ERR_IO => -2,
    STASH_ERR_SIGV4 => -4,
    STASH_ERR_NOTFOUND => -6,
    STASH_ERR_EXISTS => -7,
    STASH_ERR_BADCHUNK => -9,
    STASH_ERR_BADDIGEST => -10,
    STASH_ERR_NOTIMPL => -11,
};

# One imsgbuf on the parent socket (stdin and stdout are both that socket).
# storage owns the mutable state, so it becomes the hub in a later part;
# for now it only receives from the parent.
my $IB = Stash::Imsg->new(fileno(STDIN)) or die "storage: imsgbuf_init: $!\n";
my ($type, $payload, $fd) = $IB->recv;
die "storage: no config\n" if !defined $type || $type != Stash::MSG_CONFIG;
POSIX::close($fd) if defined $fd && $fd >= 0;

my %cfg = map { split /=/, $_, 2 } grep { /=/ } split /\0/, ($payload // "");

my $user = $cfg{user} // "_stash";
ObjdPriv::drop_privileges($user, "storage");

my $data_dir = $cfg{data_dir} // "/var/minow";
my $buf_size = $cfg{buf_size} // 65536;
my $pool_count = $cfg{pool_count} // 128;
my $fsync_data = $cfg{fsync_data} // 1;
my $io_timeout = ($cfg{io_timeout} // "") =~ /\A[1-9][0-9]*\z/
    ? $cfg{io_timeout} : 300;
my $rc = Stash::init($data_dir, $buf_size, $pool_count, $fsync_data);
die "storage: stash_init failed: $rc\n" if $rc != STASH_OK;
print STDERR "storage: started, data_dir=$data_dir\n";
for my $d (split /:/, $data_dir) {
    next if $d eq "";
    Stash::unveil($d, "rwc") == 0 or die "storage: unveil $d: $!";
}
Stash::unveil() == 0 or die "storage: unveil lock: $!";
# flock: SQLite takes its database lock with fcntl. Without this
# promise that call aborts the process.
Stash::pledge("stdio rpath wpath cpath flock inet recvfd") == 0
    or die "storage: pledge: $!";
$IB->send(Stash::MSG_ACK, "R\0storage") == 1 or die "storage: ready: $!\n";

my ($nputs, $ngets, $bytes_in, $bytes_out) = (0, 0, 0, 0);

sub storage_ctl {
    my ($body) = @_;
    my ($op, $arg, $rel) = split /\0/, $body, 3;
    $op //= "";
    $arg //= "";
    $rel = "" if !defined $rel ||
        $rel !~ /\A[1-9][0-9]*\/[1-9][0-9]*\/[1-9][0-9]*\z/;
    Stash::place($rel);
    my $reply = "err: unknown command";
    if ($op eq "counters") {
        my ($pf, $pb) = Stash::patrol_totals();
        $pf = 0 if !defined $pf;
        $pb = 0 if !defined $pb;
        $reply = join("\0", "counters",
            "objd.store.puts=$nputs",
            "objd.store.gets=$ngets",
            "objd.store.bytes_in=$bytes_in",
            "objd.store.bytes_out=$bytes_out",
            "objd.patrol.files=$pf",
            "objd.patrol.bytes=$pb");
    } elsif ($op eq "mkbucket") {
        my $rc = Stash::mkbucket($arg);
        if (defined $rc && $rc == STASH_OK) {
            $reply = "ok";
        } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
            $reply = "err: invalid bucket";
        } else {
            $reply = "err: mkbucket";
        }
    } elsif ($op eq "rmbucket") {
        my $rc = Stash::rmbucket($arg);
        if (defined $rc && $rc == STASH_OK) {
            $reply = "ok";
        } elsif (defined $rc && $rc == STASH_ERR_EXISTS) {
            $reply = "err: not empty";
        } elsif (defined $rc && $rc == STASH_ERR_NOTFOUND) {
            $reply = "err: no such bucket";
        } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
            $reply = "err: invalid bucket";
        } else {
            $reply = "err: rmbucket";
        }
    }
    Stash::place("");
    $IB->send(Stash::MSG_CTL, $reply, -1);
}

while (1) {
    my ($mtype, $body, $cfd) = $IB->recv;
    last if !defined $mtype || $mtype < 0;
    if ($mtype == Stash::MSG_SHUTDOWN) {
        POSIX::close($cfd) if defined $cfd && $cfd >= 0;
        exit 0;
    }
    if ($mtype == Stash::MSG_CTL) {
        POSIX::close($cfd) if defined $cfd && $cfd >= 0;
        storage_ctl($body // "");
        next;
    }
    if ($mtype == Stash::MSG_BODY) {
        print STDERR "storage: BODY frame rejected\n";
        POSIX::close($cfd) if defined $cfd && $cfd >= 0;
        next;
    }
    if ($mtype != Stash::MSG_REQUEST) {
        POSIX::close($cfd) if defined $cfd && $cfd >= 0;
        next;
    }
    if (!defined $cfd || $cfd < 0) {
        print STDERR "storage: request without client fd\n";
        next;
    }
    my ($cid, undef, undef, $req, $reqno, $flags) = Stash::req_unpack($body);
    if (!defined $req) {
        print STDERR "storage: malformed request header\n";
        POSIX::close($cfd);
        next;
    }
    # A client that stops sending or reading fails its request after
    # io_timeout seconds instead of holding this worker.
    Stash::sock_timeouts($cfd, $io_timeout);
    my $close_after = (($flags // 0) & Stash::REQ_F_CLOSE) ? 1 : 0;
    my $t0 = Time::HiRes::time();
    Stash::resp_reset();
    Stash::conn_set_close($close_after);
    my ($method, $bucket, $key, $clen) = split /\0/, $req, 5;
    # Log the HTTP method, not the internal op name (LISTBUCKETS is GET /).
    my %verb = (LISTBUCKETS => "GET", LIST => "GET", MKBUCKET => "PUT",
        RMBUCKET => "DELETE", MPU_INIT => "POST", MPU_PART => "PUT",
        MPU_COMPLETE => "POST", MPU_ABORT => "DELETE",
        HEADBUCKET => "HEAD", GETLOCATION => "GET",
        DELETEOBJECTS => "POST", COPY => "PUT");
    my $log_method = $verb{$method // ""} // $method;
    serve($req, $cfd);
    Stash::place("");
    POSIX::close($cfd);
    my ($status, $bytes, $broken) = Stash::resp_info();
    # Keep the connection only after a whole response with nothing left
    # unread: not after a failed client read or write, not when no
    # response was written, and not after an error on a request with a
    # body (the rest of the body may still be on the wire).
    my $has_body = ($method // "") =~
        /\A(?:PUT|MPU_PART|MPU_COMPLETE|DELETEOBJECTS|COPY)\z/;
    my $keep = !$close_after && !$broken && $status
        && !($has_body && $status >= 400)
        && !Stash::conn_is_close();
    my $ms = int((Time::HiRes::time() - $t0) * 1000);
    if (($status // 0) >= 200 && $status < 300) {
        if (($method // "") eq "PUT") {
            $nputs++;
            $bytes_in += ($clen =~ /\A[0-9]+\z/ ? $clen : 0);
        } elsif (($method // "") eq "GET") {
            $ngets++;
            $bytes_out += ($bytes // 0);
        }
    }
    print STDERR "storage: " . Stash::req_label($cid, $reqno) . " "
        . Stash::log_clean($log_method, 16) . " " . obj_text($bucket, $key)
        . " " . ($status || "-") . " bytes=$bytes ms=$ms\n";
    $IB->send(Stash::MSG_DONE,
        join("\0", $cid, $reqno // 0, $keep ? 1 : 0), -1);
}

# "bucket/key" as in the approved log format; "/" for the service root.
sub obj_text {
    my ($bucket, $key) = @_;
    $bucket //= "";
    $key //= "";
    return "/" if $bucket eq "";
    return Stash::log_clean($key eq "" ? $bucket : "$bucket/$key");
}

sub serve {
    my ($payload, $cfd) = @_;
    my ($method, $bucket, $key, $clen, @rest) = split /\0/, $payload, -1;
    $method //= "";
    $bucket //= "";
    $key //= "";
    $clen //= "0";

    my %headers;
    for my $part (@rest) {
        next if !defined $part || $part eq "";
        my ($k, $v) = split /=/, $part, 2;
        next unless defined $k && defined $v;
        $headers{lc($k)} = $v;
    }
    my $place = $headers{"x-stash-place"} // "";
    $place = "" if $place !~ /\A[1-9][0-9]*\/[1-9][0-9]*\/[1-9][0-9]*\z/;
    Stash::place($place);

    if ($method eq "PUT") {
        do_put($cfd, $bucket, $key, $clen, \%headers);
    } elsif ($method eq "MKBUCKET") {
        my $rc = Stash::mkbucket($bucket);
        if ($rc == STASH_OK) {
            Stash::http_simple($cfd, 200, "OK", "", "");
        } else {
            Stash::http_simple($cfd, 400, "Bad Request", "", "");
        }
    } elsif ($method eq "MPU_INIT") {
        do_mpu_init($cfd, $bucket, $key);
    } elsif ($method eq "MPU_PART") {
        do_mpu_part($cfd, $bucket, $key, $clen, \%headers);
    } elsif ($method eq "MPU_COMPLETE") {
        do_mpu_complete($cfd, $bucket, $key, $clen, \%headers);
    } elsif ($method eq "MPU_ABORT") {
        do_mpu_abort($cfd, $bucket, $key, \%headers);
    } elsif ($method eq "GET") {
        do_get($cfd, $bucket, $key, \%headers);
    } elsif ($method eq "HEAD") {
        do_head($cfd, $bucket, $key);
    } elsif ($method eq "DELETE") {
        do_delete($cfd, $bucket, $key);
    } elsif ($method eq "RMBUCKET") {
        do_rmbucket($cfd, $bucket);
    } elsif ($method eq "LISTBUCKETS") {
        do_list_buckets($cfd);
    } elsif ($method eq "HEADBUCKET") {
        do_head_bucket($cfd, $bucket);
    } elsif ($method eq "GETLOCATION") {
        do_get_location($cfd, $bucket);
    } elsif ($method eq "DELETEOBJECTS") {
        do_delete_objects($cfd, $bucket, $clen, \%headers);
    } elsif ($method eq "COPY") {
        do_copy($cfd, $bucket, $key, $clen, \%headers);
    } elsif ($method eq "LIST") {
        my $max = $headers{"x-stash-max-keys"};
        $max = 1000 if !defined $max || $max !~ /^\d+$/;
        # The XS layer takes an int: 4294967296 would wrap to 0, which now
        # means "empty page". Anything over the S3 cap is the cap.
        $max = 1000 if $max > 1000;
        my $lrc = Stash::http_list($cfd, $bucket,
            $headers{"x-stash-prefix"} // "",
            $headers{"x-stash-delimiter"} // "",
            $max + 0,
            $headers{"x-stash-token"} // "",
            ($headers{"x-stash-list-version"} // "2") eq "1" ? 1 : 2,
            $headers{"x-stash-encoding-type"} // "");
        print STDERR "storage: list rc=$lrc\n" if $lrc != 0;
    } else {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    }
}

# How the request body is framed.
#   plain: Content-Length bytes.
#   chunked: Transfer-Encoding: chunked and/or Content-Encoding: aws-chunked;
#     the decoded size is x-amz-decoded-content-length when present.
# Signed streaming (STREAMING-AWS4-HMAC-SHA256-PAYLOAD[-TRAILER]) is not
# implemented: reject with 400 before reading the body.
sub body_spec {
    my ($clen, $headers) = @_;
    my $te = lc($headers->{"transfer-encoding"} // "");
    my $ce = lc($headers->{"content-encoding"} // "");
    my $sha = $headers->{"x-amz-content-sha256"} // "";
    my $dcl = $headers->{"x-amz-decoded-content-length"};
    my %bs = (chunked => 0, len_known => 1, size => $clen,
        trailer => $headers->{"x-amz-trailer"} // "", reject => "");
    $te =~ s/\s+//g;
    $ce =~ s/\s+//g;
    $bs{chunked} = 1 if $te eq "chunked" || $ce eq "aws-chunked";
    if ($sha =~ /^STREAMING-AWS4-/i) {
        $bs{reject} = "signed";
    } elsif ($bs{chunked}) {
        if (defined $dcl && $dcl ne "") {
            if ($dcl =~ /^\d+$/ && length($dcl) <= 19) {
                $bs{size} = $dcl;
            } else {
                $bs{reject} = "decoded-length";
            }
        } elsif ($te eq "chunked") {
            $bs{len_known} = 0;
            $bs{size} = 0;
        }
        # aws-chunked without Transfer-Encoding: Content-Length is the
        # encoded length, not the object size; leave len_known 0 unless
        # decoded length was given.
        if ($te ne "chunked" && !(defined $dcl && $dcl ne "")) {
            $bs{len_known} = 0;
            $bs{size} = 0;
        }
    }
    return \%bs;
}

sub upload_reject {
    my ($cfd, $bs, $bucket) = @_;
    if ($bs->{reject} eq "signed") {
        send_s3_error($cfd, 400, "Bad Request", "NotImplemented",
            "Signed aws-chunked streaming (STREAMING-AWS4-HMAC-SHA256-PAYLOAD) is not implemented",
            $bucket);
    } else {
        send_s3_error($cfd, 400, "Bad Request", "InvalidRequest",
            "Invalid x-amz-decoded-content-length", $bucket);
    }
}

sub upload_error {
    my ($cfd, $rc, $bucket, $detail) = @_;
    $detail //= "";
    $detail =~ s/[^A-Za-z0-9_.:-]//g;
    if (defined $rc && $rc == STASH_ERR_BADDIGEST) {
        send_s3_error($cfd, 400, "Bad Request", "BadDigest",
            "The checksum trailer you specified did not match what we received",
            $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_BADCHUNK) {
        send_s3_error($cfd, 400, "Bad Request", "InvalidRequest",
            "Malformed chunked body, missing checksum trailer, or decoded length mismatch",
            $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_NOTIMPL) {
        send_s3_error($cfd, 400, "Bad Request", "NotImplemented",
            $detail ne ""
                ? "Not implemented: $detail"
                : "Signed aws-chunked streaming or this checksum algorithm is not implemented",
            $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } elsif (defined $rc && $rc == STASH_ERR_SIGV4) {
        Stash::http_simple($cfd, 403, "Forbidden", "", "");
    } else {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    }
}

sub do_put {
    my ($cfd, $bucket, $key, $clen, $headers) = @_;
    my $ph = $headers->{"x-amz-content-sha256"} // "";
    my $bs = body_spec($clen, $headers);
    return upload_reject($cfd, $bs, $bucket) if $bs->{reject};
    my ($prc, $etag, $crc, $detail) = Stash::put_body($bucket, $key, $cfd, $bs->{size},
        $ph, $bs->{chunked}, $bs->{len_known}, $bs->{trailer});
    if (!defined $prc || $prc != STASH_OK) {
        print STDERR "storage: put failed rc=" . ($prc // "undef") . "\n";
        return upload_error($cfd, $prc, $bucket, $detail);
    }
    Stash::http_simple($cfd, 200, "OK",
        "ETag: \"$etag\"\r\nx-amz-checksum-crc64nvme: $crc\r\n", "");
}

sub do_get {
    my ($cfd, $bucket, $key, $headers) = @_;
    my ($size, $mtime, $etag, $uhdr) = Stash::head($bucket, $key);
    if (!defined $size) {
        Stash::http_simple($cfd, 404, "Not Found", "", "");
        return;
    }
    my $off = 0;
    my $len = $size;
    my $status = 200;
    my $msg = "OK";
    my $extra = "Accept-Ranges: bytes\r\n";
    $extra .= "ETag: \"$etag\"\r\n" if defined $etag && length $etag;
    $extra .= "Last-Modified: " . http_date($mtime) . "\r\n" if $mtime;
    $extra .= $uhdr if defined $uhdr && $uhdr ne "";

    if (defined $headers->{range} && $headers->{range} ne "") {
        my $range = $headers->{range};
        if ($range =~ /^bytes=(\d+)-(\d*)$/) {
            my $start = $1 + 0;
            my $end = (length $2) ? ($2 + 0) : (($size == 0) ? 0 : $size - 1);
            if ($size == 0 || $start >= $size || $end < $start || $end >= $size) {
                Stash::http_simple($cfd, 416, "Range Not Satisfiable",
                    "Content-Range: bytes */$size\r\n", "");
                return;
            }
            $off = $start;
            $len = $end - $start + 1;
            $status = 206;
            $msg = "Partial Content";
            $extra = "Content-Range: bytes $start-$end/$size\r\n" . $extra;
        } else {
            Stash::http_simple($cfd, 416, "Range Not Satisfiable", "", "");
            return;
        }
    }

    if (Stash::http_header($cfd, $status, $msg, $len, $extra) != 0) {
        print STDERR "storage: http_header failed\n";
        return;
    }
    if ($len > 0) {
        my $grc = Stash::get_sendfile($cfd, $bucket, $key, $off, $len);
        print STDERR "storage: get_sendfile rc=$grc\n" if $grc != 0;
    }
}

sub do_head {
    my ($cfd, $bucket, $key) = @_;
    my ($size, $mtime, $etag, $uhdr) = Stash::head($bucket, $key);
    if (!defined $size) {
        Stash::http_simple($cfd, 404, "Not Found", "", "");
        return;
    }
    my $extra = "Accept-Ranges: bytes\r\n";
    $extra .= "ETag: \"$etag\"\r\n" if defined $etag && length $etag;
    $extra .= "Last-Modified: " . http_date($mtime) . "\r\n" if $mtime;
    $extra .= $uhdr if defined $uhdr && $uhdr ne "";
    Stash::http_header($cfd, 200, "OK", $size, $extra);
}

# Same cap as a circuit PUT. aws-chunked is a transfer coding.
sub stored_user_headers {
    my ($h) = @_;
    my $ct = $h->{"content-type"} // "";
    my $cd = $h->{"content-disposition"} // "";
    my $cc = $h->{"cache-control"} // "";
    my $ce = $h->{"content-encoding"} // "";
    $ce = "" if lc($ce) eq "aws-chunked";
    for my $s ($ct, $cd, $cc, $ce) {
        return (0) if length($s) > 127 || $s =~ /[\r\n]/;
    }
    my @pairs;
    for my $k (sort keys %$h) {
        next unless $k =~ /\Ax-amz-meta-(.+)\z/;
        my $name = $1;
        my $val = $h->{$k} // "";
        return (0) if $name eq "" || length($name) > 256 || $name =~ /[\r\n:]/;
        return (0) if $val =~ /[\r\n]/;
        push @pairs, $name, $val;
    }
    my ($rc, $blob) = Stash::pack_user_meta(@pairs);
    return (0) if !defined $rc || $rc != 0;
    return (1, $ct, $cd, $cc, $ce, defined $blob ? $blob : "");
}

sub http_date {
    my ($t) = @_;
    return strftime("%a, %d %b %Y %H:%M:%S GMT", gmtime($t));
}

# Bucket and key come from the request and may hold & or < (a key such as
# "a&b" is legal in S3); unescaped they made the result XML invalid.
sub xml_escape {
    my ($s) = @_;
    $s =~ s/&/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    return $s;
}

# Primary disk of OBJD_DATA_DIR ("a:b" is two disks), split the way
# stash_init does: only a colon with text on both sides separates disks.
sub primary_disk {
    my ($dd) = @_;
    if ($dd =~ /^([^:]+):.+$/) {
        return $1;
    }
    return $dd;
}

# Same rule as bucket_ok() in libstash/ops.c: one path component, not
# "." or "..", no control bytes, slash or backslash, at most 255 bytes.
sub bucket_name_ok {
    my ($s) = @_;
    return 0 if !defined $s || $s eq "" || $s eq "." || $s eq "..";
    return 0 if length($s) > 255;
    return 0 if $s =~ /[\x00-\x1f\x7f\/\\]/;
    return 1;
}

# GET / : ListBuckets. Only the primary disk is read; objects are
# mirrored, so a bucket that exists only on the second disk is not a
# bucket we serve from the primary. Names come from <disk>/buckets.
# Dot entries and anything that is not a directory are skipped.
sub do_list_buckets {
    my ($cfd) = @_;
    my $root = primary_disk($data_dir) . "/buckets";
    my @buckets;
    my $dh;
    if (!opendir($dh, $root)) {
        print STDERR "storage: list buckets: opendir $root: $!\n";
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
        return;
    }
    while (defined(my $name = readdir($dh))) {
        next if $name =~ /^\./;
        next unless bucket_name_ok($name);
        my @st = lstat("$root/$name");
        next unless @st && -d _;
        push @buckets, [ $name, $st[9] ];
    }
    closedir($dh);
    my $disk = primary_disk($data_dir);
    if (opendir(my $td, $disk)) {
        while (defined(my $tid = readdir($td))) {
            next unless $tid =~ /\A[1-9][0-9]*\z/;
            next unless opendir(my $sd, "$disk/$tid");
            while (defined(my $sid = readdir($sd))) {
                next unless $sid =~ /\A[1-9][0-9]*\z/;
                next unless opendir(my $od, "$disk/$tid/$sid");
                while (defined(my $store = readdir($od))) {
                    next unless $store =~ /\A[1-9][0-9]*\z/;
                    my $broot = "$disk/$tid/$sid/$store";
                    next unless opendir(my $bd, $broot);
                    while (defined(my $name = readdir($bd))) {
                        next if $name =~ /^\./;
                        next unless bucket_name_ok($name);
                        my @st = lstat("$broot/$name");
                        next unless @st && -d _;
                        push @buckets, [ $name, $st[9] ];
                    }
                    closedir($bd);
                }
                closedir($od);
            }
            closedir($sd);
        }
        closedir($td);
    }
    @buckets = sort { $a->[0] cmp $b->[0] } @buckets;

    my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        . "<ListAllMyBucketsResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n"
        . "  <Owner>\n    <ID>minow</ID>\n    <DisplayName>minow</DisplayName>\n  </Owner>\n"
        . "  <Buckets>\n";
    for my $b (@buckets) {
        my $ts = strftime("%Y-%m-%dT%H:%M:%S.000Z", gmtime($b->[1]));
        $xml .= "    <Bucket>\n      <Name>" . xml_escape($b->[0]) . "</Name>\n"
            . "      <CreationDate>$ts</CreationDate>\n    </Bucket>\n";
    }
    $xml .= "  </Buckets>\n</ListAllMyBucketsResult>\n";
    Stash::http_simple($cfd, 200, "OK", "Content-Type: application/xml\r\n", $xml);
}

# S3 error document. Codes are the S3 names clients match on.
sub send_s3_error {
    my ($cfd, $status, $reason, $code, $message, $bucket) = @_;
    my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        . "<Error><Code>$code</Code><Message>$message</Message>"
        . "<BucketName>" . xml_escape($bucket // "") . "</BucketName></Error>\n";
    Stash::http_simple($cfd, $status, $reason,
        "Content-Type: application/xml\r\n", $xml);
}

# DELETE /bucket. 204 when the empty bucket is gone from every disk,
# 409 BucketNotEmpty if objects or multipart uploads remain,
# 404 NoSuchBucket if it is on no disk.
sub do_rmbucket {
    my ($cfd, $bucket) = @_;
    my $rc = Stash::rmbucket($bucket);
    if (defined $rc && $rc == STASH_OK) {
        Stash::http_simple($cfd, 204, "No Content", "", "");
    } elsif (defined $rc && $rc == STASH_ERR_NOTFOUND) {
        send_s3_error($cfd, 404, "Not Found", "NoSuchBucket",
            "The specified bucket does not exist", $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_EXISTS) {
        send_s3_error($cfd, 409, "Conflict", "BucketNotEmpty",
            "The bucket you tried to delete is not empty", $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } else {
        print STDERR "storage: rmbucket failed rc=" . ($rc // "undef") . "\n";
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    }
}

sub do_mpu_init {
    my ($cfd, $bucket, $key) = @_;
    my ($rc, $id) = Stash::mpu_init($bucket, $key);
    if (!defined $rc || $rc != STASH_OK || !defined $id || $id eq "") {
        mpu_fail($cfd, $rc // STASH_ERR_INVAL);
        return;
    }
    my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        . "<InitiateMultipartUploadResult>"
        . "<Bucket>" . xml_escape($bucket) . "</Bucket><Key>"
        . xml_escape($key) . "</Key>"
        . "<UploadId>$id</UploadId>"
        . "</InitiateMultipartUploadResult>\n";
    Stash::http_simple($cfd, 200, "OK", "Content-Type: application/xml\r\n", $xml);
}

# Same mapping do_put uses: bad input 400, digest mismatch 403, else 500.
sub mpu_fail {
    my ($cfd, $rc) = @_;
    if (defined $rc && $rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } elsif (defined $rc && $rc == STASH_ERR_SIGV4) {
        Stash::http_simple($cfd, 403, "Forbidden", "", "");
    } else {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    }
}

sub do_mpu_part {
    my ($cfd, $bucket, $key, $clen, $headers) = @_;
    my $id = $headers->{"x-stash-upload-id"} // "";
    my $part = $headers->{"x-stash-part-number"} // "";
    if ($id eq "" || $part !~ /^\d+$/) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
        return;
    }
    my $bs = body_spec($clen, $headers);
    return upload_reject($cfd, $bs, $bucket) if $bs->{reject};
    my ($rc, $etag, $crc, $detail) = Stash::mpu_part_body($bucket, $key, $id, $part + 0,
        $cfd, $bs->{size}, $headers->{"x-amz-content-sha256"} // "",
        $bs->{chunked}, $bs->{len_known}, $bs->{trailer});
    if (!defined $rc || $rc != STASH_OK) {
        return upload_error($cfd, $rc, $bucket, $detail);
    }
    Stash::http_simple($cfd, 200, "OK",
        "ETag: \"$etag\"\r\nx-amz-checksum-crc64nvme: $crc\r\n", "");
}

sub do_mpu_complete {
    my ($cfd, $bucket, $key, $clen, $headers) = @_;
    my $id = $headers->{"x-stash-upload-id"} // "";
    # On success the C side already wrote 200 and the XML (and spaces
    # while concatenating). Errors before that still go through mpu_fail.
    my $rc = Stash::mpu_complete($bucket, $key, $id, $cfd, $clen,
        $headers->{"x-amz-content-sha256"} // "");
    if (!defined $rc || $rc != STASH_OK) {
        mpu_fail($cfd, $rc);
        return;
    }
}

sub do_mpu_abort {
    my ($cfd, $bucket, $key, $headers) = @_;
    my $id = $headers->{"x-stash-upload-id"} // "";
    Stash::mpu_abort($bucket, $key, $id);
    Stash::http_simple($cfd, 204, "No Content", "", "");
}

# HeadBucket. 200 with x-amz-bucket-region, 404 with no body.
# The region header is the S3 default. A configured location is later.
sub do_head_bucket {
    my ($cfd, $bucket) = @_;
    my $rc = Stash::bucket_exists($bucket);
    if (defined $rc && $rc == STASH_OK) {
        Stash::http_simple($cfd, 200, "OK",
            "x-amz-bucket-region: us-east-1\r\n", "");
    } elsif (defined $rc && $rc == STASH_ERR_NOTFOUND) {
        Stash::http_simple($cfd, 404, "Not Found",
            "x-amz-error-code: NoSuchBucket\r\n"
            . "x-amz-bucket-region: us-east-1\r\n", "");
    } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } else {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    }
}

# GetBucketLocation. An empty LocationConstraint is how S3 spells
# us-east-1. A configured location string can replace this later.
sub do_get_location {
    my ($cfd, $bucket) = @_;
    my $rc = Stash::bucket_exists($bucket);
    if (defined $rc && $rc == STASH_OK) {
        my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            . "<LocationConstraint xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
            . "</LocationConstraint>\n";
        Stash::http_simple($cfd, 200, "OK",
            "Content-Type: application/xml\r\n", $xml);
    } elsif (defined $rc && $rc == STASH_ERR_NOTFOUND) {
        send_s3_error($cfd, 404, "Not Found", "NoSuchBucket",
            "The specified bucket does not exist", $bucket);
    } elsif (defined $rc && $rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } else {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    }
}

sub read_exact {
    my ($cfd, $n) = @_;
    return "" if $n == 0;
    open(my $fh, "<&", $cfd) or return undef;
    binmode $fh;
    my $body = "";
    while (length($body) < $n) {
        my $got = sysread($fh, my $buf, $n - length($body));
        if (!defined $got) {
            next if $!{EINTR};
            close $fh;
            return undef;
        }
        if ($got == 0) {
            close $fh;
            return undef;
        }
        $body .= $buf;
    }
    close $fh;
    return $body;
}

sub xml_unescape {
    my ($s) = @_;
    $s =~ s/&#x([0-9A-Fa-f]+);/chr(hex($1))/ge;
    $s =~ s/&#([0-9]+);/chr($1)/ge;
    $s =~ s/&lt;/</g;
    $s =~ s/&gt;/>/g;
    $s =~ s/&quot;/"/g;
    $s =~ s/&apos;/'/g;
    $s =~ s/&amp;/&/g;
    return $s;
}

# One path of components, no "." or "..". Matches the C key check closely
# enough to refuse a name DeleteObjects must not report as deleted.
sub key_name_ok {
    my ($k) = @_;
    return 0 if !defined $k || $k eq "" || length($k) >= 1024;
    return 0 if $k =~ m{\A/} || $k =~ m{/\z} || $k =~ /\0/;
    for my $c (split /\//, $k, -1) {
        return 0 if $c eq "" || $c eq "." || $c eq "..";
        return 0 if $c =~ /[\x00-\x1f\x7f\\]/;
    }
    return 1;
}

# POST /bucket?delete. Missing keys are Deleted, not errors. Quiet omits
# the Deleted entries. Content-MD5 is required, as S3 requires it.
sub do_delete_objects {
    my ($cfd, $bucket, $clen, $headers) = @_;
    my $rc = Stash::bucket_exists($bucket);
    if (!defined $rc || $rc == STASH_ERR_IO) {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
        return;
    }
    if ($rc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
        return;
    }
    if ($rc == STASH_ERR_NOTFOUND) {
        send_s3_error($cfd, 404, "Not Found", "NoSuchBucket",
            "The specified bucket does not exist", $bucket);
        return;
    }
    if (!defined $clen || $clen !~ /^\d+$/ || $clen > 1048576) {
        send_s3_error($cfd, 400, "Bad Request", "MalformedXML",
            "The XML you provided was not well-formed or did not validate against our published schema",
            $bucket);
        return;
    }
    my $md5h = $headers->{"content-md5"} // "";
    $md5h =~ s/\s+//g;
    if ($md5h eq "") {
        send_s3_error($cfd, 400, "Bad Request", "InvalidRequest",
            "Missing required header for this request: Content-MD5", $bucket);
        return;
    }
    my $body = read_exact($cfd, $clen + 0);
    if (!defined $body) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
        return;
    }
    my $raw;
    if ($md5h =~ m{\A[A-Za-z0-9+/]{22}==\z}) {
        $raw = decode_base64($md5h);
    }
    if (!defined $raw || length($raw) != 16 || $raw ne md5($body)) {
        send_s3_error($cfd, 400, "Bad Request", "BadDigest",
            "The Content-MD5 you specified was invalid", $bucket);
        return;
    }
    if ($body !~ /<Delete\b/i) {
        send_s3_error($cfd, 400, "Bad Request", "MalformedXML",
            "The XML you provided was not well-formed or did not validate against our published schema",
            $bucket);
        return;
    }
    my $quiet = $body =~ /<Quiet>\s*true\s*<\/Quiet>/i ? 1 : 0;
    my @keys;
    while ($body =~ /<Object\b[^>]*>(.*?)<\/Object>/sg) {
        my $obj = $1;
        if ($obj !~ /<Key>(.*?)<\/Key>/s) {
            send_s3_error($cfd, 400, "Bad Request", "MalformedXML",
                "The XML you provided was not well-formed or did not validate against our published schema",
                $bucket);
            return;
        }
        push @keys, xml_unescape($1);
    }
    if (@keys > 1000) {
        send_s3_error($cfd, 400, "Bad Request", "MalformedXML",
            "The maximum number of keys per request is 1000", $bucket);
        return;
    }
    my @deleted;
    my @errors;
    for my $key (@keys) {
        if (!key_name_ok($key)) {
            push @errors, [ $key, "InvalidArgument", "Invalid key" ];
            next;
        }
        my $drc = Stash::delete_obj($bucket, $key);
        if (!defined $drc || ($drc != STASH_OK && $drc != STASH_ERR_NOTFOUND)) {
            push @errors, [ $key, "InternalError", "We encountered an internal error. Please try again." ];
            next;
        }
        push @deleted, $key;
    }
    my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        . "<DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n";
    if (!$quiet) {
        for my $key (@deleted) {
            $xml .= "  <Deleted><Key>" . xml_escape($key) . "</Key></Deleted>\n";
        }
    }
    for my $e (@errors) {
        $xml .= "  <Error><Key>" . xml_escape($e->[0]) . "</Key>"
            . "<Code>$e->[1]</Code><Message>" . xml_escape($e->[2])
            . "</Message></Error>\n";
    }
    $xml .= "</DeleteResult>\n";
    Stash::http_simple($cfd, 200, "OK", "Content-Type: application/xml\r\n", $xml);
}

# PUT with x-amz-copy-source. Bytes are copied in libstash. COPY keeps
# the stored headers. REPLACE stores the headers on this request, and
# may name the same key.
sub do_copy {
    my ($cfd, $bucket, $key, $clen, $headers) = @_;
    my $sb = $headers->{"x-stash-copy-bucket"} // "";
    my $sk = $headers->{"x-stash-copy-key"} // "";
    my $dir = lc($headers->{"x-amz-metadata-directive"} // "COPY");
    if ($sb eq "" || $sk eq "") {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
        return;
    }
    if (($clen // "0") ne "0") {
        send_s3_error($cfd, 400, "Bad Request", "InvalidRequest",
            "A copy request must not include a body", $bucket);
        return;
    }
    if ($dir ne "copy" && $dir ne "replace") {
        send_s3_error($cfd, 400, "Bad Request", "InvalidArgument",
            "Invalid x-amz-metadata-directive", $bucket);
        return;
    }
    my $replace = $dir eq "replace" ? 1 : 0;
    if ($sb eq $bucket && $sk eq $key && !$replace) {
        send_s3_error($cfd, 400, "Bad Request", "InvalidRequest",
            "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata",
            $bucket);
        return;
    }
    my @uh = (1, "", "", "", "", "");
    if ($replace) {
        @uh = stored_user_headers($headers);
        if (!$uh[0]) {
            send_s3_error($cfd, 400, "Bad Request", "InvalidArgument",
                "User metadata is larger than the catalog allows", $bucket);
            return;
        }
    }
    my $brc = Stash::bucket_exists($bucket);
    if (!defined $brc || $brc == STASH_ERR_IO) {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
        return;
    }
    if ($brc == STASH_ERR_NOTFOUND) {
        send_s3_error($cfd, 404, "Not Found", "NoSuchBucket",
            "The specified bucket does not exist", $bucket);
        return;
    }
    if ($sb ne $bucket) {
        my $srcb = Stash::bucket_exists($sb);
        if (defined $srcb && $srcb == STASH_ERR_NOTFOUND) {
            send_s3_error($cfd, 404, "Not Found", "NoSuchBucket",
                "The specified bucket does not exist", $sb);
            return;
        }
        if (!defined $srcb || $srcb != STASH_OK) {
            Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
            return;
        }
    }
    my ($rc, $etag, $mtime) = $replace
        ? Stash::copy_object($bucket, $key, $sb, $sk, 1,
            $uh[1], $uh[2], $uh[3], $uh[4], $uh[5])
        : Stash::copy_object($bucket, $key, $sb, $sk);
    if (!defined $rc || $rc == STASH_ERR_IO) {
        print STDERR "storage: copy failed rc=" . ($rc // "undef") . "\n";
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
        return;
    }
    if ($rc == STASH_ERR_NOTFOUND) {
        send_s3_error($cfd, 404, "Not Found", "NoSuchKey",
            "The specified key does not exist", $sb);
        return;
    }
    if ($rc != STASH_OK) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
        return;
    }
    my $ts = strftime("%Y-%m-%dT%H:%M:%S.000Z", gmtime($mtime || time()));
    my $xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        . "<CopyObjectResult>"
        . "<LastModified>$ts</LastModified>"
        . "<ETag>&quot;" . xml_escape($etag) . "&quot;</ETag>"
        . "</CopyObjectResult>\n";
    Stash::http_simple($cfd, 200, "OK",
        "Content-Type: application/xml\r\n", $xml);
}

sub do_delete {
    my ($cfd, $bucket, $key) = @_;
    my $drc = Stash::delete_obj($bucket, $key);
    if ($drc == STASH_ERR_NOTFOUND) {
        Stash::http_simple($cfd, 404, "Not Found", "", "");
    } elsif ($drc == STASH_ERR_INVAL) {
        Stash::http_simple($cfd, 400, "Bad Request", "", "");
    } elsif ($drc != STASH_OK) {
        Stash::http_simple($cfd, 500, "Internal Server Error", "", "");
    } else {
        Stash::http_simple($cfd, 204, "No Content", "", "");
    }
}
