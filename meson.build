project('fidod', 'c',
  default_options: ['c_std=gnu11', 'warning_level=2', 'werror=true'])

inc = include_directories('src')
libsystemd = dependency('libsystemd')

libcrypto = dependency('libcrypto')
ctap2 = files('src/cbor.c', 'src/ctap2.c', 'src/soft.c')

executable('fidod', 'src/main.c', 'src/ctaphid.c', 'src/uhid.c', ctap2,
  dependencies: [libsystemd, libcrypto])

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
