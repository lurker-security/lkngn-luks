# The main API test harness links directly to Linux libdevmapper.
vectors_test = executable('vectors-test', '../crypto-vectors.c',
    link_with: libcrypto_backend,
    dependencies: dependency('threads'),
    c_args: ['-DNO_CRYPTSETUP_PATH'],
    include_directories: includes_lib)
test('crypto-vectors', vectors_test)
