# objd - Minimal Object Works
# ISC License

PREFIX?=/usr/local
BINDIR=$(PREFIX)/bin
SBINDIR=$(PREFIX)/sbin
MANDIR=$(PREFIX)/man/man

CC=cc
CFLAGS=-Wall -Wextra -Werror -O2 -pipe -I./libstash
LDFLAGS=-lcrypto

# Programs - Perl scripts installed directly
OBJD=objd
STASHCTL_BIN=stashctl
LIBSTASH=libstash/libstash.a

# Sources
LIBSTASH_SRCS=libstash/sigv4.c libstash/checksum.c libstash/io.c libstash/meta.c \
              libstash/crc64_nvme.c libstash/xxhash.c libstash/bufpool.c libstash/ops.c
LIBSTASH_OBJS=$(LIBSTASH_SRCS:.c=.o)

# Perl sources (installed directly)
OBJD_SRC=parent/objd.pl
STASHCTL_SRC=stashctl-dir/stashctl.pl

# Child scripts (not installed, used at runtime)
NET_SRC=net/net.pl
ACL_SRC=acl/acl.pl
STORAGE_SRC=storage/storage.pl

REGRESS_SCRIPTS=$(wildcard regress/*.sh)

all: $(LIBSTASH) $(OBJD) $(STASHCTL_BIN)

$(LIBSTASH): $(LIBSTASH_OBJS)
	ar rcs $@ $(LIBSTASH_OBJS)

# Install Perl scripts directly as executables
$(OBJD): $(OBJD_SRC)
	cp $(OBJD_SRC) $@
	chmod +x $@

$(STASHCTL_BIN): $(STASHCTL_SRC)
	cp $(STASHCTL_SRC) $@
	chmod +x $@

regress: all
	@for script in $(REGRESS_SCRIPTS); do \
		echo "=== Running $$script ==="; \
		cd /home/todd/git/sw/minow && sh $$script || exit 1; \
	done

# Explicit object file rules
libstash/sigv4.o: libstash/sigv4.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/checksum.o: libstash/checksum.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/io.o: libstash/io.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/meta.o: libstash/meta.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/crc64_nvme.o: libstash/crc64_nvme.c libstash/crc64_nvme.h libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/xxhash.o: libstash/xxhash.c libstash/xxhash.h libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/bufpool.o: libstash/bufpool.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@
libstash/ops.o: libstash/ops.c libstash/stash.h
	$(CC) $(CFLAGS) -c $< -o $@

# Man pages
MAN8=objd.8 stashctl.8
MAN5=minow.conf.5

man: $(MAN8) $(MAN5)

install: all man
	install -d $(DESTDIR)$(SBINDIR) $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)/man8 $(DESTDIR)$(MANDIR)/man5
	install -m 755 $(OBJD) $(DESTDIR)$(SBINDIR)/
	install -m 755 $(STASHCTL_BIN) $(DESTDIR)$(BINDIR)/
	install -m 644 objd.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 644 stashctl.8 $(DESTDIR)$(MANDIR)/man8/
	install -m 644 minow.conf.5 $(DESTDIR)$(MANDIR)/man5/

clean:
	rm -f $(OBJD) $(STASHCTL_BIN) $(LIBSTASH) $(LIBSTASH_OBJS) $(MAN8) $(MAN5)

.PHONY: all clean install regress man