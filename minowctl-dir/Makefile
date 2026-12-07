# minowctl - Admin CLI for objd
# ISC License

.include <bsd.own.mk>

PROG=minowctl
MAN=

# minowctl.pl is a Perl script - no compilation needed
all: minowctl

minowctl: ${.CURDIR}/minowctl.pl
	cp ${.CURDIR}/minowctl.pl ${.OBJDIR}/minowctl
	chmod +x ${.OBJDIR}/minowctl

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/minowctl ${DESTDIR}${BINDIR}/minowctl

SRCS=

.include <bsd.prog.mk>