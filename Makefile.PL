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

# Install MinOW. The BSD Makefiles still build each piece. This file
# writes Makefile.perl so it does not replace ./Makefile.
#
#   perl Makefile.PL PREFIX=/usr/local
#   make -f Makefile.perl
#   make -f Makefile.perl install

use strict;
use warnings;
use ExtUtils::MakeMaker;

WriteMakefile(
    NAME          => 'Stash',
    VERSION_FROM  => 'lib/Stash.pm',
    ABSTRACT      => 'MinOW object daemon (objd) and the Stash library',
    AUTHOR        => 'Todd T. Fries <todd@fries.net>',
    LICENSE       => 'open_source',
    FIRST_MAKEFILE => 'Makefile.perl',
    PM            => {
        'lib/Stash.pm'    => '$(INST_LIB)/Stash.pm',
        'lib/ObjdPriv.pm' => '$(INST_LIB)/ObjdPriv.pm',
    },
    PREREQ_PM     => {},
    clean         => { FILES => 'Makefile.perl' },
);

sub MY::postamble {
    return <<'END';
BSDMAKE = env MAKEFLAGS= /usr/bin/make

pure_all :: minow_build

minow_build:
	cd libstash && $(BSDMAKE) obj && $(BSDMAKE) all
	cd parent && $(BSDMAKE) obj && $(BSDMAKE) all
	cd net && $(BSDMAKE) obj && $(BSDMAKE) all
	cd acl && $(BSDMAKE) obj && $(BSDMAKE) all
	cd storage && $(BSDMAKE) obj && $(BSDMAKE) all
	cd shuttle && $(BSDMAKE) obj && $(BSDMAKE) all
	cd log && $(BSDMAKE) obj && $(BSDMAKE) all
	cd stashctl-dir && $(BSDMAKE) obj && $(BSDMAKE) all
	cd minowctl-dir && $(BSDMAKE) obj && $(BSDMAKE) all

install :: minow_install

minow_install: minow_build
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/sbin
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/bin
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/libexec/objd
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/lib/minow
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/include/minow
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/man/man5
	install -d -m 755 $(DESTDIR)$(SITEPREFIX)/man/man8
	install -d -m 755 $(DESTDIR)$(INSTALLSITELIB)/auto/Stash
	install -d -m 755 $(DESTDIR)/etc/rc.d
	install -m 555 parent/obj/objd $(DESTDIR)$(SITEPREFIX)/sbin/objd
	install -m 555 stashctl-dir/obj/stashctl $(DESTDIR)$(SITEPREFIX)/bin/stashctl
	install -m 555 minowctl-dir/obj/minowctl $(DESTDIR)$(SITEPREFIX)/bin/minowctl
	install -m 555 net/obj/net $(DESTDIR)$(SITEPREFIX)/libexec/objd/net
	install -m 555 storage/obj/storage $(DESTDIR)$(SITEPREFIX)/libexec/objd/storage
	install -m 555 shuttle/obj/shuttle $(DESTDIR)$(SITEPREFIX)/libexec/objd/shuttle
	install -m 555 log/obj/log $(DESTDIR)$(SITEPREFIX)/libexec/objd/log
	install -m 555 acl/obj/acl $(DESTDIR)$(SITEPREFIX)/libexec/objd/acl
	install -m 555 acl/obj/StashSig.so $(DESTDIR)$(SITEPREFIX)/libexec/objd/StashSig.so.new
	mv -f $(DESTDIR)$(SITEPREFIX)/libexec/objd/StashSig.so.new $(DESTDIR)$(SITEPREFIX)/libexec/objd/StashSig.so
	install -m 555 libstash/obj/stashglue.so $(DESTDIR)$(SITEPREFIX)/lib/minow/stashglue.so.new
	mv -f $(DESTDIR)$(SITEPREFIX)/lib/minow/stashglue.so.new $(DESTDIR)$(SITEPREFIX)/lib/minow/stashglue.so
	install -m 555 libstash/obj/stashglue.so $(DESTDIR)$(INSTALLSITELIB)/auto/Stash/stashglue.so.new
	mv -f $(DESTDIR)$(INSTALLSITELIB)/auto/Stash/stashglue.so.new $(DESTDIR)$(INSTALLSITELIB)/auto/Stash/stashglue.so
	install -m 444 libstash/obj/libstash.a $(DESTDIR)$(SITEPREFIX)/lib/libstash.a
	install -m 444 libstash/stash.h $(DESTDIR)$(SITEPREFIX)/include/minow/stash.h
	install -m 444 libstash/crc64_nvme.h $(DESTDIR)$(SITEPREFIX)/include/minow/crc64_nvme.h
	install -m 444 libstash/xxhash.h $(DESTDIR)$(SITEPREFIX)/include/minow/xxhash.h
	install -m 444 libstash/objv2.h $(DESTDIR)$(SITEPREFIX)/include/minow/objv2.h
	install -m 444 libstash/catalog.h $(DESTDIR)$(SITEPREFIX)/include/minow/catalog.h
	install -m 444 parent/objd.8 $(DESTDIR)$(SITEPREFIX)/man/man8/objd.8
	install -m 444 stashctl-dir/stashctl.8 $(DESTDIR)$(SITEPREFIX)/man/man8/stashctl.8
	install -m 444 parent/minow.conf.5 $(DESTDIR)$(SITEPREFIX)/man/man5/minow.conf.5
	sed 's|@PREFIX@|$(SITEPREFIX)|g' etc/rc.d/objd > $(DESTDIR)/etc/rc.d/objd
	chmod 555 $(DESTDIR)/etc/rc.d/objd
END
}
