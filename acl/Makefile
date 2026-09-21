# acl - Authorization handler for objd
# ISC License

.include <bsd.own.mk>

PROG=acl
MAN=

# acl.pl is a Perl script - no compilation needed
all: acl

acl: ${.CURDIR}/acl.pl
	cp ${.CURDIR}/acl.pl ${.OBJDIR}/acl
	chmod +x ${.OBJDIR}/acl

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/acl ${DESTDIR}${LIBEXECDIR}/objd/acl

SRCS=

.include <bsd.prog.mk>