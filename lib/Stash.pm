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

1;
