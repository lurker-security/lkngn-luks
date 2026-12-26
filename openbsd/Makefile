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
LUKS1 = af.o keymanage.o keyencryption.o volumekey.o utils.o utils_crypt.o \
	utils_safe_memory.o utils_io.o utils_wipe.o utils_pbkdf.o \
	utils_benchmark.o utils_keyring.o
OBJS = device.o test-device.o ${CRYPTO} ${LUKS1} crypto-vectors.o

all: device.o ${LUKS1} crypto-vectors

crypto-vectors: crypto-vectors.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS}

test-device: test-device.o device.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC}

check: all test-device
	./test-device
	./crypto-vectors

clean:
	rm -f ${OBJS} ${OBJS:.o=.d} crypto-vectors test-device

.c.o:
	${CC} ${CPPFLAGS} ${CFLAGS} -c $< -o $@

.for dep in ${OBJS:.o=.d}
-include ${dep}
.endfor

.PHONY: all check clean
