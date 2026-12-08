# acl - Authorization handler for objd
# ISC License

.include <bsd.own.mk>

PROG=acl
MAN=

# acl.pl is a Perl script. SigV4 is a few-line XS into libstash
# (FFI::Platypus is not installed). Do not shell out to openssl.
PERL_CORE != perl -MConfig -e 'print $$Config{archlibexp}, "/CORE"'
CLEANFILES += StashSig.c StashSig.so

all: acl

acl: ${.CURDIR}/acl.pl ${.OBJDIR}/StashSig.so
	cp ${.CURDIR}/acl.pl ${.OBJDIR}/acl
	chmod +x ${.OBJDIR}/acl

${.OBJDIR}/StashSig.c: ${.CURDIR}/StashSig.xs
	perl /usr/libdata/perl5/ExtUtils/xsubpp \
		-typemap /usr/libdata/perl5/ExtUtils/typemap \
		${.CURDIR}/StashSig.xs > ${.TARGET}

${.OBJDIR}/StashSig.so: ${.OBJDIR}/StashSig.c ${.CURDIR}/../libstash/sigv4.c \
		${.CURDIR}/../libstash/stash.h
	${CC} ${CFLAGS} -shared -fPIC -DPIC \
		-DNO_LOCALE_NUMERIC -DNO_LOCALE_COLLATE \
		-DNO_LOCALE_MONETARY -DNO_LOCALE_TIME -DNO_LOCALE_MESSAGES \
		-DLIBC_HANDLES_MISMATCHED_CTYPE \
		-I${PERL_CORE} -I${.CURDIR}/../libstash \
		-o ${.TARGET} ${.OBJDIR}/StashSig.c ${.CURDIR}/../libstash/sigv4.c \
		-lcrypto -lperl

install: all
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/acl ${DESTDIR}${LIBEXECDIR}/objd/acl
	# StashSig.so: write .new, then rename (a running acl keeps the old inode).
	${INSTALL} ${INSTALL_COPY} -o ${BINOWN} -g ${BINGRP} -m ${BINMODE} \
		${.OBJDIR}/StashSig.so ${DESTDIR}${LIBEXECDIR}/objd/StashSig.so.new
	mv -f ${DESTDIR}${LIBEXECDIR}/objd/StashSig.so.new \
		${DESTDIR}${LIBEXECDIR}/objd/StashSig.so

SRCS=

.include <bsd.prog.mk>