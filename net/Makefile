# net - HTTP/S3 handler for objd
# ISC License

.include <bsd.own.mk>

PROG=net
MAN=

# net.pl is a Perl script - no compilation needed
all: net

net: ${.CURDIR}/net.pl
	cp ${.CURDIR}/net.pl ${.OBJDIR}/net
	chmod +x ${.OBJDIR}/net

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/net ${DESTDIR}${LIBEXECDIR}/objd/net

SRCS=

.include <bsd.prog.mk>