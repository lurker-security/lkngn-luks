# The main API test harness links directly to Linux libdevmapper.
vectors_test = executable('vectors-test', '../crypto-vectors.c',
    link_with: libcrypto_backend,
    c_args: ['-DNO_CRYPTSETUP_PATH'],
    include_directories: includes_lib)
test('crypto-vectors', vectors_test)

info_test = executable('gate-info-test', 'info.c', '../../lib/freebsd/info.c',
    dependencies: uuid,
    link_with: libcrypto_backend,
    include_directories: includes_lib)
test('gate-info', info_test)
