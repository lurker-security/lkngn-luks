# Use the same LUKS1 metadata code as Linux, with a native mapping backend.
if get_option('kernel_crypto') or get_option('keyring') or get_option('hw-opal') or get_option('default-luks-format') != 'LUKS1'
    error('Use meson setup build --native-file freebsd/meson.ini on FreeBSD.')
endif

mapper_backend = cc.find_library('geom')
assert(cc.has_function('geom_gettree_geom',
        prefix: '#include <libgeom.h>', dependencies: mapper_backend),
    'FreeBSD libgeom with per-geom queries is required.')
assert(cc.has_function('posix_spawn_file_actions_addclosefrom_np',
        prefix: '#include <spawn.h>'),
    'The GEOM worker requires posix_spawn_file_actions_addclosefrom_np.')
assert(cc.has_function('cap_enter', prefix: '#include <sys/capsicum.h>'),
    'The GEOM worker requires Capsicum.')

disk_headers = '#include <sys/param.h>\n#include <sys/ioctl.h>'
assert(cc.has_header_symbol('geom/gate/g_gate.h', 'G_GATE_NAME_GIVEN', prefix: disk_headers),
    'FreeBSD GEOM Gate with named providers is required.')
assert(cc.has_header_symbol('sys/mdioctl.h', 'MDIOCRESIZE', prefix: disk_headers),
    'FreeBSD md with disk resize support is required.')

conf.set10('USE_GEOM_GATE', true)
conf.set_quoted('CRYPTSETUP_GATE_WORKER',
    join_paths(get_option('prefix'), get_option('libexecdir'), 'cryptsetup-ggate'))
conf.set10('LUKS1_ONLY', true)
# Token APIs use ENOANO to report that authentication is needed.
conf.set('ENOANO', 'ENEEDAUTH')
