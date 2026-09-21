# log - Centralized logging for objd
# ISC License

.include <bsd.own.mk>

PROG=log
MAN=

# log.pl is a Perl script - no compilation needed
all: log

log: ${.CURDIR}/log.pl
	cp ${.CURDIR}/log.pl ${.OBJDIR}/log
	chmod +x ${.OBJDIR}/log

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/log ${DESTDIR}${LIBEXECDIR}/objd/log

SRCS=

.include <bsd.prog.mk>