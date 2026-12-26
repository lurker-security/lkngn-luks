libcryptsetup_sources += files(
    'activate.c',
    'benchmark.c',
    'control.c',
    'device.c',
    'devpath.c',
    'info.c',
    'launch.c',
    'md.c',
    'query.c',
    'resize.c',
    'target.c',
    'unsupported.c',
)
loop_source = files('loop.c')

gate_worker = executable('cryptsetup-ggate',
    'worker.c', 'info.c', 'io.c', 'md.c',
    dependencies: uuid,
    link_with: libcrypto_backend,
    include_directories: includes_lib,
    install: true,
    install_dir: get_option('libexecdir'))
