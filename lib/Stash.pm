package Stash;
our $VERSION = '0.1.0';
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

# Load libstash's boot_Stash. FFI::Platypus is not installed here.
use strict;
use warnings;
use Cwd qw(abs_path);

require DynaLoader;

my $loaded;

sub load {
    return if $loaded;
    my $so = $ENV{OBJD_STASH_GLUE} // "";
    if ($so eq "" || !-f $so) {
        my $base = __FILE__;
        $base =~ s{/[^/]+$}{};
        for my $c (
            "libstash/obj/stashglue.so",
            "$base/../libstash/obj/stashglue.so",
            "$base/auto/Stash/stashglue.so",
            "$base/../lib/minow/stashglue.so",
            "/usr/local/lib/minow/stashglue.so",
        ) {
            if (-f $c) {
                $so = $c;
                last;
            }
        }
    }
    die "Stash: stashglue.so not found (build libstash)\n"
        if $so eq "" || !-f $so;
    my $abs = abs_path($so);
    die "Stash: abs_path $so failed\n" if !$abs;
    $ENV{OBJD_STASH_GLUE} = $abs;
    my $lib = DynaLoader::dl_load_file($abs, 0);
    die "Stash: dlopen $abs: " . (DynaLoader::dl_error() // "") . "\n" if !$lib;
    my $boot = DynaLoader::dl_find_symbol($lib, "boot_Stash");
    die "Stash: boot_Stash missing in $abs\n" if !$boot;
    my $xs = DynaLoader::dl_install_xsub("Stash::bootstrap", $boot, $abs);
    $xs->();
    $loaded = 1;
}

sub import { load() }

# imsg message types between objd processes. Stable integers starting at
# 1: never renumber, give a new type the next free number. Payloads stay
# NUL-separated fields ("name=value" for headers) as before.
use constant {
    MSG_CONFIG     => 1,  # parent -> child: key=value fields
    MSG_AUTH_REQ   => 2,  # net -> parent -> acl: "AUTH\0method\0path..."
    MSG_AUTH_REPLY => 3,  # acl -> parent -> net: "A\0ok\0msg"
    MSG_BODY       => 4,  # reserved and always rejected: object bytes
                          # never ride an imsg
    MSG_SHUTDOWN   => 5,  # parent -> child: exit cleanly
    MSG_ACK        => 6,  # generic ack ("1\0OK"), e.g. log -> parent
    MSG_REQUEST    => 7,  # net -> parent -> storage, carries the client
                          # fd; payload = req_pack header + op fields
    MSG_DONE       => 8,  # storage -> parent -> net: response finished,
                          # "conn_hex\0reqno\0keep" (keep 1: keep-alive)
    MSG_LOG        => 9,  # parent -> log (daemon mode): one stderr line
                          # from the parent or another child
    MSG_CIRCUIT    => 10, # control for the shuttle circuit only.
                          # "GO"/"ON"/"OFF"/"LINK"/"NO". Object bytes
                          # ride the net<->shuttle socketpair, not this.
    MSG_CTL        => 11, # objctl via the parent. Small fields, no
                          # object bytes. acl answers; the parent
                          # overwrites a payload that held a secret.
};

# Fixed 64-byte header at the front of every MSG_REQUEST (and, since the
# connection logging, of every MSG_AUTH_REQ).
#   C  version (1)        C  flags              n  peer port
#   a8 connection id (8 random bytes)           a46 peer address (NUL pad)
#   N  request number (1, 2, ... per connection; shown in base 62)
#   x2 reserved
# flags bit 0: the connection is closing after this response, so the
# receiver of the client fd may close it.
# The connection id is passed around as 16 lowercase hex digits.
use constant REQ_HDR_LEN => 64;
use constant REQ_F_CLOSE => 1;

sub conn_hex_ok {
    my ($h) = @_;
    return defined $h && $h =~ /\A[0-9a-f]{16}\z/;
}

sub req_pack {
    my ($conn_hex, $peer_addr, $peer_port, $rest, $reqno, $flags) = @_;
    if (!conn_hex_ok($conn_hex)) {
        # a plain decimal number (regress 17) is written as its 64-bit value
        if (defined $conn_hex && $conn_hex =~ /\A[0-9]{1,20}\z/) {
            my $v = $conn_hex;
            my $hi = int($v / 4294967296);
            my $lo = $v - $hi * 4294967296;
            $conn_hex = sprintf("%08x%08x", $hi, $lo);
        } else {
            $conn_hex = "0" x 16;
        }
    }
    my $addr = substr($peer_addr // "", 0, 45);
    return pack("C C n H16 a46 N x2", 1, ($flags // 0) & 0xff,
        ($peer_port // 0) & 0xffff, $conn_hex, $addr, $reqno // 0)
        . ($rest // "");
}

# Returns (conn_hex, peer_addr, peer_port, rest, reqno, flags) or () if
# malformed.
sub req_unpack {
    my ($data) = @_;
    return () if !defined $data || length($data) < REQ_HDR_LEN;
    my ($ver, $flags, $port, $conn, $addr, $reqno) =
        unpack("C C n H16 a46 N", $data);
    return () if $ver != 1;
    $addr =~ s/\0.*\z//s;
    return ($conn, $addr, $port, substr($data, REQ_HDR_LEN), $reqno, $flags);
}

# Base-62 request number, digits in the order 0-9a-zA-Z: 1..9, a..z, A..Z,
# 10, ... .9 -> .a, .z -> .A, .Z -> .10, .ZZ -> .100.
use constant B62 => "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

sub base62 {
    my ($n) = @_;
    return "0" if !defined $n || $n !~ /\A[0-9]+\z/ || $n == 0;
    my $s = "";
    while ($n > 0) {
        $s = substr(B62, $n % 62, 1) . $s;
        $n = int($n / 62);
    }
    return $s;
}

# "id.N" label used in the per-request log lines.
sub req_label {
    my ($conn_hex, $n) = @_;
    return ($conn_hex // ("0" x 16)) . "." . base62($n);
}

# Make a client-controlled string safe for one log line: printable ASCII
# only, others shown as \xNN; cap the length.
sub log_clean {
    my ($s, $max) = @_;
    $s = "" if !defined $s;
    $max //= 1024;
    $s = substr($s, 0, $max) . "..." if length($s) > $max;
    $s =~ s/([^\x20-\x7e])/sprintf("\\x%02x", ord($1))/ge;
    return $s;
}

package Stash::Imsg;

# new, compose, flush, read, get, fd and DESTROY are XS (perlglue.c).

# Compose one message and flush it. 1 on success, -1 on error.
sub send {
    my ($self, $type, $data, $fd) = @_;
    return -1 if $self->compose($type, $data // "", $fd // -1) != 1;
    return $self->flush == 0 ? 1 : -1;
}

# Block for the next message: (type, data, fd), () at EOF,
# (-1, "", -1) on error.
sub recv {
    my ($self) = @_;
    while (1) {
        my @m = $self->get;
        return @m if @m;
        my $r = $self->read;
        return (-1, "", -1) if $r < 0;
        return () if $r == 0;
    }
}

package Stash;

1;
