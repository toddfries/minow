# libstash - C core library for objd
# ISC License

.include <bsd.own.mk>

LIB=stash
SRCS=sigv4.c checksum.c io.c meta.c crc64_nvme.c xxhash.c bufpool.c ops.c reply.c chunked.c circuit.c objv2.c catalog_sqlite.c publish.c secretwrap.c globaldb.c
INCS=stash.h crc64_nvme.h xxhash.h
INCSDIR=${PREFIX}/include/minow

CFLAGS+=-I/usr/local/include
LDADD=-lcrypto -L/usr/local/lib -lsqlite3 -lpthread -lutil

# FFI::Platypus is not installed, and this Perl is built without syscall.
# stashglue.so exports boot_Stash; DynaLoader turns that into Perl subs.
CLEANFILES+=stashglue.so .ccopts .ldopts

.include <bsd.lib.mk>

stashglue.so: ${.CURDIR}/perlglue.c ${SOBJS}
	perl -MExtUtils::Embed -e ccopts > ${.OBJDIR}/.ccopts
	perl -MExtUtils::Embed -e ldopts > ${.OBJDIR}/.ldopts
	${CC} -shared ${PICFLAG} -DPIC -I${.CURDIR} `cat ${.OBJDIR}/.ccopts` \
	    -o ${.TARGET} ${.CURDIR}/perlglue.c ${.ALLSRC:M*.so} \
	    -lcrypto -L/usr/local/lib -lsqlite3 -lutil -lpthread `cat ${.OBJDIR}/.ldopts`

all: stashglue.so

# stashglue.so is a Perl XS module that running objd processes have mapped.
# Install it as stashglue.so.new and rename it into place, so a running
# process keeps the old inode and never sees a half-written file.
GLUEDIR?=	/usr/local/lib/minow

afterinstall:
	${INSTALL} -d -o root -g wheel -m 755 ${DESTDIR}${GLUEDIR}
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
	    ${.OBJDIR}/stashglue.so ${DESTDIR}${GLUEDIR}/stashglue.so.new
	mv -f ${DESTDIR}${GLUEDIR}/stashglue.so.new ${DESTDIR}${GLUEDIR}/stashglue.so