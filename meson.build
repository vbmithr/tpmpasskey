project('fidod', 'c',
  default_options: ['c_std=gnu11', 'warning_level=2', 'werror=true'])

inc = include_directories('src')
libsystemd = dependency('libsystemd')

libcrypto = dependency('libcrypto')
ctap2 = files('src/cbor.c', 'src/ctap2.c', 'src/soft.c')

executable('fidod', 'src/main.c', 'src/ctaphid.c', 'src/uhid.c',
  'src/fprint.c', ctap2,
  dependencies: [libsystemd, libcrypto],
  install: true, install_dir: get_option('libexecdir') / 'fidod')

paths = {'libexecdir': get_option('prefix') / get_option('libexecdir')}
systemd = dependency('systemd')
configure_file(input: 'packaging/fidod.service.in', output: 'fidod.service',
  configuration: paths,
  install_dir: systemd.get_variable('systemd_system_unit_dir'))
configure_file(input: 'packaging/approve-all.conf.in',
  output: 'approve-all.conf', configuration: paths,
  install_dir: get_option('datadir') / 'fidod')
install_data('packaging/50-fidod.rules',
  install_dir: get_option('datadir') / 'polkit-1' / 'rules.d')
install_data('README.md', 'doc/coexistence.md',
  install_dir: get_option('datadir') / 'doc' / 'fidod')

test('ctaphid',
  executable('test_ctaphid', 'tests/test_ctaphid.c', 'src/ctaphid.c',
    include_directories: inc,
    override_options: ['b_sanitize=address,undefined']))

test('ctap2',
  executable('test_ctap2', 'tests/test_ctap2.c', ctap2,
    include_directories: inc, dependencies: libcrypto,
    override_options: ['b_sanitize=address,undefined']))

cc = meson.get_compiler('c')
fuzz = ['-fsanitize=fuzzer,address,undefined']
if cc.get_id() == 'clang'
  executable('fuzz_ctaphid', 'tests/fuzz_ctaphid.c', 'src/ctaphid.c',
    include_directories: inc, c_args: fuzz, link_args: fuzz)
  executable('fuzz_ctap2', 'tests/fuzz_ctap2.c', ctap2,
    include_directories: inc, dependencies: libcrypto,
    c_args: fuzz, link_args: fuzz)
endif
