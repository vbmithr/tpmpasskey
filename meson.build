project('tpmpasskey', 'c',
  version: '0.5.0', license: 'ISC',
  default_options: ['c_std=gnu11', 'warning_level=2', 'werror=true'])

inc = include_directories('src')
libsystemd = dependency('libsystemd')

libcrypto = dependency('libcrypto')
tss = [dependency('tss2-esys'), dependency('tss2-mu'),
  dependency('tss2-tctildr'), dependency('tss2-rc')]
ctap2 = files('src/cbor.c', 'src/ctap2.c', 'src/store.c')
soft = files('src/soft.c')

executable('tpmpasskey', 'src/main.c', 'src/ctaphid.c', 'src/uhid.c',
  'src/events.c', 'src/fprint.c', 'src/session.c', 'src/tpm.c', ctap2,
  dependencies: [libsystemd, libcrypto, tss],
  install: true, install_dir: get_option('libexecdir') / 'tpmpasskey')

executable('tpmpasskey-helper', 'src/helper.c', dependencies: libsystemd,
  install: true, install_dir: get_option('libexecdir') / 'tpmpasskey')

paths = {'libexecdir': get_option('prefix') / get_option('libexecdir')}
systemd = dependency('systemd')
configure_file(input: 'packaging/tpmpasskey.service.in', output: 'tpmpasskey.service',
  configuration: paths,
  install_dir: systemd.get_variable('systemd_system_unit_dir'))
install_data('packaging/tpmpasskey.socket',
  install_dir: systemd.get_variable('systemd_system_unit_dir'))
configure_file(input: 'packaging/tpmpasskey-helper.service.in',
  output: 'tpmpasskey-helper.service', configuration: paths,
  install_dir: systemd.get_variable('systemd_user_unit_dir'))
configure_file(input: 'packaging/approve-all.conf.in',
  output: 'approve-all.conf', configuration: paths,
  install_dir: get_option('datadir') / 'tpmpasskey')
install_data('packaging/50-tpmpasskey.rules',
  install_dir: get_option('datadir') / 'polkit-1' / 'rules.d')
install_data('README.md', 'doc/coexistence.md',
  install_dir: get_option('datadir') / 'doc' / 'tpmpasskey')

test('ctaphid',
  executable('test_ctaphid', 'tests/test_ctaphid.c', 'src/ctaphid.c',
    include_directories: inc,
    override_options: ['b_sanitize=address,undefined']))

test('ctap2',
  executable('test_ctap2', 'tests/test_ctap2.c', ctap2, soft,
    include_directories: inc, dependencies: libcrypto,
    override_options: ['b_sanitize=address,undefined']))

# events.c with a stand-in for session.c, to say who is at the machine.
test('events',
  executable('test_events', 'tests/test_events.c', 'src/events.c',
    include_directories: inc, dependencies: libsystemd,
    override_options: ['b_sanitize=address,undefined']))

# Needs a TPM: TPMPASSKEY_TEST_TCTI=device:/dev/tpmrm0 (or swtpm:...), else skipped.
# It only makes temporary objects.
test('tpm',
  executable('test_tpm', 'tests/test_tpm.c', ctap2, 'src/tpm.c',
    include_directories: inc, dependencies: [libcrypto, tss]))

cc = meson.get_compiler('c')
fuzz = ['-fsanitize=fuzzer,address,undefined']
if cc.get_id() == 'clang'
  executable('fuzz_ctaphid', 'tests/fuzz_ctaphid.c', 'src/ctaphid.c',
    include_directories: inc, c_args: fuzz, link_args: fuzz)
  executable('fuzz_ctap2', 'tests/fuzz_ctap2.c', ctap2,
    include_directories: inc, dependencies: libcrypto,
    c_args: fuzz, link_args: fuzz)
endif
