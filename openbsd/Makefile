# SPDX-License-Identifier: GPL-2.0-or-later
# Use the system make on OpenBSD.
LIBDIR = ${.CURDIR}/../lib
.PATH: ${LIBDIR} ${LIBDIR}/crypto_backend ${LIBDIR}/luks1 ${.CURDIR}/../tests

CPPFLAGS += -I${LIBDIR} -I/usr/local/include -include openbsd_config.h
CFLAGS += -Wall -Wextra -Wno-unused-parameter -fPIC -MMD -MP
LDFLAGS += -L/usr/local/lib
LDLIBS += -lgcrypt -lpthread

CRYPTO = crypto_gcrypt.o crypto_storage.o crypto_cipher_kernel.o \
	cipher_generic.o cipher_check.o pbkdf_check.o argon2_generic.o \
	memutils.o base64.o crc32.o utf8.o
OBJS = ${CRYPTO} crypto-vectors.o

all: crypto-vectors

crypto-vectors: crypto-vectors.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS}

check: crypto-vectors
	./crypto-vectors

clean:
	rm -f ${OBJS} ${OBJS:.o=.d} crypto-vectors

.c.o:
	${CC} ${CPPFLAGS} ${CFLAGS} -c $< -o $@

.for dep in ${OBJS:.o=.d}
-include ${dep}
.endfor

.PHONY: all check clean
