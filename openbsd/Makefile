# SPDX-License-Identifier: GPL-2.0-or-later
# Use the system make on OpenBSD.
PREFIX ?= /usr/local
LIBEXECDIR ?= ${PREFIX}/libexec
SBINDIR ?= ${PREFIX}/sbin
LIBDIR ?= ${PREFIX}/lib
INCLUDEDIR ?= ${PREFIX}/include
LIBSRC = ${.CURDIR}/../lib
.PATH: ${.CURDIR}/../src ${LIBSRC} ${LIBSRC}/crypto_backend ${LIBSRC}/luks1 ${.CURDIR}/../tests

VERSION != sed -n 's/^AC_INIT(.*\[\([^]]*\)\].*/\1/p' ../configure.ac
CPPFLAGS += -I.. -I../src -DPACKAGE_NAME=\"cryptsetup\" -DPACKAGE_VERSION=\"${VERSION}\"
CPPFLAGS += -I${LIBSRC} -I/usr/local/include -I/usr/include/fuse -include openbsd_config.h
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
LIBOBJS = deactivate.o active.o activate.o launch.o mapping.o vnd.o \
	context.o header.o backup.o keyslot.o device.o ${CRYPTO} ${LUKS1}
TOOLS = cli.o terminal.o utils_tools.o utils_password.o utils_args.o
TESTOBJS = test-active.o test-sync.o test-tty.o test-payload.o test-api.o \
	test-device.o crypto-vectors.o
OBJS = attach.o bridge.o payload.o ${TOOLS} ${TESTOBJS} ${LIBOBJS}
LIBS = libcryptsetup.a libcryptsetup.so.1.0

all: cryptsetup-vnd ${LIBS} cryptsetup libcryptsetup.pc

cryptsetup-vnd: attach.o bridge.o mapping.o vnd.o payload.o ${CRYPTO}
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS} -lfuse

libcryptsetup.pc: ${LIBSRC}/libcryptsetup.pc.in Makefile ../configure.ac
	sed -e 's|@prefix@|${PREFIX}|g' -e 's|@exec_prefix@|$${prefix}|g' \
	    -e 's|@libdir@|${LIBDIR}|g' -e 's|@includedir@|${INCLUDEDIR}|g' \
	    -e 's|@LIBCRYPTSETUP_VERSION@|${VERSION:C/-.*//}|g' \
	    -e 's|@PKGMODULES@|libgcrypt uuid|g' \
	    -e 's|cryptsetup library|OpenBSD LUKS1 subset of libcryptsetup|' \
	    ${LIBSRC}/libcryptsetup.pc.in > $@
	echo 'Libs.private: -lpthread' >> $@

install: all install-helper
.for dir in ${SBINDIR} ${LIBDIR} ${LIBDIR}/pkgconfig ${INCLUDEDIR}
	test -d ${DESTDIR}${dir} || install -d -o root -g bin -m 0755 ${DESTDIR}${dir}
.endfor
	install -o root -g bin -m 0555 cryptsetup ${DESTDIR}${SBINDIR}/cryptsetup
	install -o root -g bin -m 0444 ${LIBS} ${DESTDIR}${LIBDIR}/
	install -o root -g bin -m 0444 ${LIBSRC}/libcryptsetup.h ${DESTDIR}${INCLUDEDIR}/
	install -o root -g bin -m 0444 libcryptsetup.pc ${DESTDIR}${LIBDIR}/pkgconfig/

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
libcryptsetup.map: ${LIBSRC}/libcryptsetup.sym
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
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} ${LDLIBS} -lcrypto

test-tty: test-tty.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC} -lutil

test-sync: test-sync.o
	${CC} ${LDFLAGS} -o $@ ${.ALLSRC}

.for test in test-api test-active
${test}: ${test}.o libcryptsetup.so.1.0
	${CC} -L. ${LDFLAGS} -o $@ ${test}.o -lcryptsetup
.endfor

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
	sh test-geometry.sh
	sh test-concurrent.sh
	sh test-transition.sh
	sh test-full.sh
	sh test-exfat.sh
	sh test-disconnect.sh

check-installed: all
	cmp cryptsetup ${SBINDIR}/cryptsetup
	cmp cryptsetup-vnd ${LIBEXECDIR}/cryptsetup-vnd
	sh test-defaults.sh ${SBINDIR}/cryptsetup

# Run serially on a dedicated host. Reserve the all-vnd test for an
# explicit invocation, as it temporarily occupies every free disk.
check-extended: check-installed
	sh test-ffs.sh full
	sh test-exfat.sh full
	sh test-tree.sh

clean:
	rm -f ${OBJS} ${OBJS:.o=.d} ${TESTOBJS:.o=} cryptsetup cryptsetup-vnd \
	    libcryptsetup.map libcryptsetup.pc ${LIBS}

.c.o:
	${CC} ${CPPFLAGS} ${CFLAGS} -c $< -o $@

.for dep in ${OBJS:.o=.d}
-include ${dep}
.endfor

.PHONY: install install-helper all check check-root check-installed check-extended clean
