# shuttle - disk leg of the objd circuit
# ISC License

.include <bsd.own.mk>

PROG=shuttle
MAN=

all: shuttle

shuttle: ${.CURDIR}/shuttle.pl
	cp ${.CURDIR}/shuttle.pl ${.OBJDIR}/shuttle
	chmod +x ${.OBJDIR}/shuttle

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/shuttle ${DESTDIR}${LIBEXECDIR}/objd/shuttle

SRCS=

.include <bsd.prog.mk>
