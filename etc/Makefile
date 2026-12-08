# etc - rc.d script for objd
# ISC License

.include <bsd.own.mk>

all:

install:
	${INSTALL} -d -o root -g wheel -m 755 ${DESTDIR}/etc/rc.d
	${INSTALL} -o root -g wheel -m 555 ${.CURDIR}/rc.d/objd \
		${DESTDIR}/etc/rc.d/objd

.include <bsd.prog.mk>
