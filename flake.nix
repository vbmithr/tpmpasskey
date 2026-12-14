{
  description = "Software FIDO2 security key: passkeys in the TPM, approved by fingerprint";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: rec {
        tpmpasskey = pkgs.callPackage ./nix/package.nix { };
        default = tpmpasskey;
      });

      overlays.default = final: _prev: {
        tpmpasskey = final.callPackage ./nix/package.nix { };
      };

      # services.tpmpasskey, with this flake's package unless set otherwise.
      nixosModules.default =
        { lib, pkgs, ... }:
        {
          imports = [ ./nix/module.nix ];
          services.tpmpasskey.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };

      checks = forAllSystems (pkgs: {
        package = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        nixos = import ./nix/test.nix { inherit self pkgs; };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = with pkgs; [
            clang # CC=clang meson setup build: also builds the fuzzers
            libfido2 # fido2-token, fido2-cred, fido2-assert: tests/e2e.sh
            python3 # tests/hid.py, tests/web/serve.py
            swtpm # a TPM for the tpm test: TPMPASSKEY_TEST_TCTI=swtpm:...
          ];
          # The compiler wrapper adds _FORTIFY_SOURCE, which warns at -O0, the
          # debug build's level; werror=true would then fail the build.
          hardeningDisable = [ "fortify" ];
        };
      });

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
