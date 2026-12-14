{
  lib,
  stdenv,
  meson,
  ninja,
  pkg-config,
  openssl,
  systemd,
  tpm2-tss,
}:
let
  # The version is meson.build's, so a release changes it in one place.
  version = builtins.head (
    builtins.match ".*project\\('tpmpasskey',[^)]*version: '([^']+)'.*" (
      builtins.readFile ../meson.build
    )
  );
in
stdenv.mkDerivation {
  pname = "tpmpasskey";
  inherit version;

  # What the build reads, and nothing else: editing the Nix files or the
  # PKGBUILD does not rebuild the package.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../meson.build
      ../src
      ../tests
      (lib.fileset.difference ../packaging ../packaging/arch)
      ../README.md
      ../doc
      ../LICENSE
    ];
  };

  nativeBuildInputs = [
    meson
    ninja
    pkg-config
  ];

  buildInputs = [
    openssl
    systemd # libsystemd, and systemd.pc for the unit directories
    tpm2-tss
  ];

  # As on the AUR: a newer compiler's warnings must not break an install.
  mesonFlags = [ (lib.mesonBool "werror" false) ];

  # meson.build asks systemd's pkg-config file where units go, which names
  # systemd's own store path.
  env = {
    PKG_CONFIG_SYSTEMD_SYSTEMD_SYSTEM_UNIT_DIR = "${placeholder "out"}/lib/systemd/system";
    PKG_CONFIG_SYSTEMD_SYSTEMD_USER_UNIT_DIR = "${placeholder "out"}/lib/systemd/user";
  };

  postPatch = ''
    substituteInPlace packaging/tpmpasskey.service.in \
      --replace-fail "file:///usr/share/doc" "file://$out/share/doc"
  '';

  # ctaphid, ctap2 and events; tpm skips itself without a TPM (the NixOS
  # test runs the daemon against one).
  doCheck = true;

  meta = {
    description = "Software FIDO2 security key: passkeys in the TPM, approved by fingerprint";
    homepage = "https://github.com/vbmithr/tpmpasskey";
    license = lib.licenses.isc;
    platforms = lib.platforms.linux;
  };
}
