package Stash;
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
};

# Fixed 64-byte header at the front of every MSG_REQUEST. The fields are
# reserved for connection tracking: a 64-bit connection id and the peer
# address/port. Nothing logs them yet (the log format is not approved).
#   C  version (1)        C  reserved (0)       n  peer port
#   N  conn id high 32    N  conn id low 32     a46 peer address (NUL pad)
#   x6 reserved
use constant REQ_HDR_LEN => 64;

sub req_pack {
    my ($conn_id, $peer_addr, $peer_port, $rest) = @_;
    $conn_id //= 0;
    my $hi = int($conn_id / 4294967296);
    my $lo = $conn_id - $hi * 4294967296;
    my $addr = substr($peer_addr // "", 0, 45);
    return pack("C C n N N a46 x6", 1, 0, ($peer_port // 0) & 0xffff,
        $hi, $lo, $addr) . ($rest // "");
}

# Returns (conn_id, peer_addr, peer_port, rest) or () if malformed.
sub req_unpack {
    my ($data) = @_;
    return () if !defined $data || length($data) < REQ_HDR_LEN;
    my ($ver, undef, $port, $hi, $lo, $addr) =
        unpack("C C n N N a46", $data);
    return () if $ver != 1;
    $addr =~ s/\0.*\z//s;
    return ($hi * 4294967296 + $lo, $addr, $port,
        substr($data, REQ_HDR_LEN));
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
