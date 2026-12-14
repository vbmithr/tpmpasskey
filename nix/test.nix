# The NixOS module end to end, without a finger: a TPM emulated by swtpm, the
# daemon approving everything (--approve-after, as packaging/approve-all.conf),
# and tests/e2e.sh registering and signing in with libfido2's tools.
{ self, pkgs }:
pkgs.testers.runNixOSTest {
  name = "tpmpasskey";

  nodes.machine =
    { config, pkgs, ... }:
    {
      imports = [ self.nixosModules.default ];
      services.tpmpasskey.enable = true;
      virtualisation.tpm.enable = true;

      systemd.services.tpmpasskey.serviceConfig.ExecStart = [
        ""
        "${config.services.tpmpasskey.package}/libexec/tpmpasskey/tpmpasskey --approve-after 500"
      ];

      environment.systemPackages = [ pkgs.libfido2 ];
    };

  testScript = ''
    machine.wait_for_unit("tpmpasskey.service")
    machine.wait_until_succeeds("fido2-token -L | grep -q tpmpasskey")
    print(machine.succeed("sh ${../tests/e2e.sh}"))
  '';
}
