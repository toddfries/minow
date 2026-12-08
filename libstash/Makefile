# libstash - C core library for objd
# ISC License

.include <bsd.own.mk>

LIB=stash
SRCS=sigv4.c checksum.c io.c meta.c crc64_nvme.c xxhash.c bufpool.c ops.c imsg.c reply.c chunked.c
INCS=stash.h crc64_nvme.h xxhash.h
INCSDIR=${PREFIX}/include/minow

LDADD=-lcrypto

# FFI::Platypus is not installed, and this Perl is built without syscall.
# stashglue.so exports boot_Stash; DynaLoader turns that into Perl subs.
CLEANFILES+=stashglue.so .ccopts .ldopts

.include <bsd.lib.mk>

stashglue.so: ${.CURDIR}/perlglue.c ${SOBJS}
	perl -MExtUtils::Embed -e ccopts > ${.OBJDIR}/.ccopts
	perl -MExtUtils::Embed -e ldopts > ${.OBJDIR}/.ldopts
	${CC} -shared ${PICFLAG} -DPIC -I${.CURDIR} `cat ${.OBJDIR}/.ccopts` \
	    -o ${.TARGET} ${.CURDIR}/perlglue.c ${.ALLSRC:M*.so} \
	    -lcrypto -lpthread `cat ${.OBJDIR}/.ldopts`

all: stashglue.so