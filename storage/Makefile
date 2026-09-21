# storage - Disk I/O handler for objd
# ISC License

.include <bsd.own.mk>

PROG=storage
MAN=

# storage.pl is a Perl script - no compilation needed
all: storage

storage: ${.CURDIR}/storage.pl
	cp ${.CURDIR}/storage.pl ${.OBJDIR}/storage
	chmod +x ${.OBJDIR}/storage

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/storage ${DESTDIR}${LIBEXECDIR}/objd/storage

SRCS=

.include <bsd.prog.mk>