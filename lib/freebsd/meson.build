gate_worker = executable('cryptsetup-ggate',
    'worker.c', 'info.c', 'io.c',
    dependencies: uuid,
    link_with: libcrypto_backend,
    include_directories: includes_lib,
    install: true,
    install_dir: get_option('libexecdir'))
