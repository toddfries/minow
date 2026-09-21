# stashctl - Admin CLI for objd
# ISC License

.include <bsd.own.mk>

PROG=stashctl
MAN=

# stashctl.pl is a Perl script - no compilation needed
all: stashctl

stashctl: ${.CURDIR}/stashctl.pl
	cp ${.CURDIR}/stashctl.pl ${.OBJDIR}/stashctl
	chmod +x ${.OBJDIR}/stashctl

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/stashctl ${DESTDIR}${BINDIR}/stashctl

SRCS=

.include <bsd.prog.mk>