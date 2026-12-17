# etc - rc.d script for objd
# ISC License

.include <bsd.own.mk>

all:

install:
	mkdir -p ${.CURDIR}/obj
	sed 's|@PREFIX@|/usr/local|g' ${.CURDIR}/rc.d/objd > ${.CURDIR}/obj/objd.rc
	${INSTALL} -d -o root -g wheel -m 755 ${DESTDIR}/etc/rc.d
	${INSTALL} -o root -g wheel -m 555 ${.CURDIR}/obj/objd.rc \
		${DESTDIR}/etc/rc.d/objd

.include <bsd.prog.mk>
