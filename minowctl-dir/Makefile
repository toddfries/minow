# minowctl - Admin CLI for objd
# ISC License

.include <bsd.own.mk>

PROG=minowctl
MAN=

# minowctl.pl is a Perl script - no compilation needed
#
# Build into obj/ like the other subdirs, even when bsd.prog.mk leaves
# .OBJDIR as the source directory (no obj link and no /usr/obj tree).
MINOWCTL_OBJDIR=${.OBJDIR}
.if ${.OBJDIR} == ${.CURDIR}
MINOWCTL_OBJDIR=${.CURDIR}/obj
.endif

all: minowctl

minowctl: ${.CURDIR}/minowctl.pl
	mkdir -p ${MINOWCTL_OBJDIR}
	cp ${.CURDIR}/minowctl.pl ${MINOWCTL_OBJDIR}/minowctl
	chmod +x ${MINOWCTL_OBJDIR}/minowctl

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${MINOWCTL_OBJDIR}/minowctl ${DESTDIR}${BINDIR}/minowctl

SRCS=

.include <bsd.prog.mk>