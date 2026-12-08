# parent - objd parent daemon
# ISC License

.include <bsd.own.mk>

PROG=objd
MAN=objd.8
BINDIR=	/usr/local/sbin

# objd.pl is a Perl script - no compilation needed
all: objd

objd: ${.CURDIR}/objd.pl
	cp ${.CURDIR}/objd.pl ${.OBJDIR}/objd
	chmod +x ${.OBJDIR}/objd

# Override install to handle Perl script
install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/objd ${DESTDIR}${BINDIR}/objd

# No compilation needed - clear SRCS
SRCS=

.include <bsd.prog.mk>