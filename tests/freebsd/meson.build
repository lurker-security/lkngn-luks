# The main API test harness links directly to Linux libdevmapper.
vectors_test = executable('vectors-test', '../crypto-vectors.c',
    link_with: libcrypto_backend,
    c_args: ['-DNO_CRYPTSETUP_PATH'],
    include_directories: includes_lib)
test('crypto-vectors', vectors_test)

crypt_test = executable('unit-utils-crypt-test',
    files('../unit-utils-crypt.c') + lib_utils_crypt_files,
    link_with: libcryptsetup,
    c_args: ['-DNO_CRYPTSETUP_PATH'],
    include_directories: includes_lib)
test('unit-utils-crypt', crypt_test)

# Both this test and the FreeBSD ASan runtime define mlock and munlock.
if not get_option('b_sanitize').contains('address')
    memory_test = executable('unit-safe-memory-test', '../unit-safe-memory.c',
        dependencies: dependency('threads'),
        link_with: libcryptsetup,
        c_args: ['-DNO_CRYPTSETUP_PATH'],
        include_directories: includes_lib)
    test('unit-safe-memory', memory_test)
endif

# FreeBSD installs bash under /usr/local, outside the generator's shebang.
bash = find_program('bash', required: false)
if bash.found() and not enable_static
    symbols = custom_target('test-symbols-list.h',
        output: 'test-symbols-list.h',
        input: libcryptsetup_sym_path,
        capture: true,
        command: [bash, files('../generate-symbols-list'), '@INPUT@'])
    symbols_test = executable('all-symbols-test', '../all-symbols-test.c', symbols,
        dependencies: dl)
    test('libcryptsetup-symbols', symbols_test, args: [libcryptsetup])
endif

info_test = executable('gate-info-test', 'info.c', '../../lib/freebsd/info.c',
    dependencies: uuid,
    link_with: libcrypto_backend,
    include_directories: includes_lib)
test('gate-info', info_test)

io_test = executable('gate-io-test', 'io.c', '../../lib/freebsd/io.c',
    link_with: libcrypto_backend,
    include_directories: includes_lib)
test('gate-io', io_test)

api_test = executable('luks1-api-test', 'api.c',
    link_with: libcryptsetup,
    include_directories: includes_lib)
test('luks1-api', api_test)

sync_test = executable('metadata-sync-test', 'metadata-sync.c',
    link_with: libcryptsetup,
    include_directories: includes_lib)
test('metadata-sync', sync_test)

# Explicitly invoked as root, never as part of the regular test suite.
executable('gate-md-test', 'md.c', '../../lib/freebsd/md.c',
    include_directories: includes_lib)

if get_option('cryptsetup')
    test('luks1-options', find_program('options'), args: [cryptsetup])
    test('luks1-benchmark', find_program('benchmark'), args: [cryptsetup])
    test('luks1-keyslots', find_program('keyslots'), args: [cryptsetup])
    test('luks1-invalid-headers', find_program('invalid-headers'), args: [cryptsetup])
    test('luks1-images', find_program('luks1-images'), args: [cryptsetup])
endif
