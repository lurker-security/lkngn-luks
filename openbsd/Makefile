# SPDX-License-Identifier: GPL-2.0-or-later
# Use the system make on OpenBSD.
PREFIX ?= /usr/local
LIBEXECDIR ?= ${PREFIX}/libexec
LIBDIR = ${.CURDIR}/../lib
.PATH: ${.CURDIR}/../src ${LIBDIR} ${LIBDIR}/crypto_backend ${LIBDIR}/luks1 ${.CURDIR}/../tests

VERSION != sed -n 's/^AC_INIT(.*\[\([^]]*\)\].*/\1/p' ../configure.ac
CPPFLAGS += -I.. -I../src -DPACKAGE_NAME=\"cryptsetup\" -DPACKAGE_VERSION=\"${VERSION}\"
CPPFLAGS += -I${LIBDIR} -I/usr/local/include -I/usr/include/fuse -include openbsd_config.h
CPPFLAGS += -DCRYPTSETUP_VND=\"${LIBEXECDIR}/cryptsetup-vnd\"
CFLAGS += -Wall -Wextra -Wno-unused-parameter -fPIC -MMD -MP
LDFLAGS += -L/usr/local/lib
LDLIBS += -lgcrypt -lpthread

CRYPTO = crypto_gcrypt.o crypto_storage.o crypto_cipher_kernel.o \
	cipher_generic.o cipher_check.o pbkdf_check.o argon2_generic.o \
	memutils.o base64.o crc32.o utf8.o
LUKS1 = af.o keymanage.o keyencryption.o volumekey.o utils.o utils_crypt.o \
	utils_safe_memory.o utils_io.o utils_wipe.o utils_pbkdf.o \
	utils_benchmark.o utils_keyring.o
LIBOBJS = deactivate.o active.o activate.o launch.o mapping.o vnd.o context.o header.o backup.o keyslot.o device.o ${CRYPTO} ${LUKS1}
TOOLS = cli.o terminal.o utils_tools.o utils_password.o utils_args.o
OBJS = test-tty.o test-active.o test-sync.o attach.o bridge.o payload.o test-payload.o ${TOOLS} test-api.o ${LIBOBJS} test-device.o crypto-vectors.o
LIBS = libcryptsetup.a libcryptsetup.so.1.0

all: cryptsetup-vnd ${LIBS} cryptsetup

cryptsetup-vnd: attach.o bridge.o mapping.o vnd.o payload.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS} -lfuse

install-helper: cryptsetup-vnd
	test -d ${DESTDIR}${LIBEXECDIR} || install -d -o root -g bin -m 0755 ${DESTDIR}${LIBEXECDIR}
	install -o root -g bin -m 0555 cryptsetup-vnd ${DESTDIR}${LIBEXECDIR}/cryptsetup-vnd

cryptsetup: ${TOOLS} libcryptsetup.a
	${CC} ${LDFLAGS} -o $@ ${TOOLS} libcryptsetup.a ${LDLIBS} -luuid -lpopt

libcryptsetup.a: ${LIBOBJS}
	rm -f $@
	${AR} rcs $@ ${LIBOBJS}

# Flatten the upstream symbol versions into one public API list. OpenBSD
# exports the implemented subset, with no legacy Linux ABI aliases.
libcryptsetup.map: ${LIBDIR}/libcryptsetup.sym
	awk 'BEGIN { print "{ global:" } \
	    $$1 ~ /^crypt_[a-z0-9_]+;$$/ && !seen[$$1]++ { print $$1 } \
	    END { print "local: *; };" }' ${.ALLSRC} > $@

libcryptsetup.so.1.0: ${LIBOBJS} libcryptsetup.map
	${CC} -shared -Wl,-z,defs,--undefined-version,--version-script=libcryptsetup.map \
	    ${LDFLAGS} -o $@ ${LIBOBJS} ${LDLIBS} -luuid -lc

crypto-vectors: crypto-vectors.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS}

test-device: test-device.o device.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC}

test-payload: test-payload.o payload.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS}

test-tty: test-tty.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} -lutil

test-sync: test-sync.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC}

test-active: test-active.o libcryptsetup.so.1.0
	${CC} ${LDFLAGS} -o $@ test-active.o -L. -lcryptsetup

test-api: test-api.o libcryptsetup.so.1.0
	${CC} ${LDFLAGS} -o $@ test-api.o -L. -lcryptsetup

check: all test-tty test-payload test-device test-api crypto-vectors
	sh test-images.sh
	sh test-malformed.sh
	sh test-cli.sh
	sh test-backup.sh
	sh test-interrupt.sh
	./test-tty
	./test-payload
	./test-device
	./crypto-vectors

check-root: all test-sync test-active
	cmp -s cryptsetup-vnd ${LIBEXECDIR}/cryptsetup-vnd || \
		{ echo "Install the matching helper with make install-helper first." >&2; exit 1; }
	sh test-compat.sh
	sh test-active.sh
	sh test-ffs.sh
	sh test-concurrent.sh
	sh test-transition.sh
	sh test-full.sh
	sh test-exfat.sh
	sh test-disconnect.sh

clean:
	rm -f ${OBJS} cryptsetup cryptsetup-vnd libcryptsetup.map ${LIBS} ${OBJS:.o=.d} crypto-vectors test-device test-api test-payload test-sync test-active test-tty

.c.o:
	${CC} ${CPPFLAGS} ${CFLAGS} -c $< -o $@

.for dep in ${OBJS:.o=.d}
-include ${dep}
.endfor

.PHONY: install-helper all check check-root clean
