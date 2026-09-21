# libstash - C core library for objd
# ISC License

.include <bsd.own.mk>

LIB=stash
SRCS=sigv4.c checksum.c io.c meta.c crc64_nvme.c xxhash.c bufpool.c ops.c
INCS=stash.h crc64_nvme.h xxhash.h
INCSDIR=${PREFIX}/include/minow

LDADD=-lcrypto

.include <bsd.lib.mk>