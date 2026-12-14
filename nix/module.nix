{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.tpmpasskey;
in
{
  options.services.tpmpasskey = {
    enable = lib.mkEnableOption ''
      tpmpasskey, a software FIDO2 security key: passkeys held by the TPM,
      approved with the fingerprint reader. This also turns on fprintd, whose
      `services.fprintd.enablePam` then adds the reader to every PAM service;
      set it to false to keep the reader to tpmpasskey'';

    package = lib.mkPackageOption pkgs "tpmpasskey" { };

    helper.enable = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = ''
        Whether to run the helper in every user's session, to tell which
        site asks through the notification server. It only informs: nothing
        it does approves a request.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.security.tpm2.tssGroup == "tss";
        message = ''
          services.tpmpasskey: the daemon opens the TPM as a member of the
          group tss (SupplementaryGroups=tss in its unit), so
          security.tpm2.tssGroup must stay "tss".
        '';
      }
    ];

    # Also installs the polkit rule that lets the daemon's DynamicUser ask
    # fprintd to verify: polkit reads share/polkit-1 from the system profile.
    environment.systemPackages = [ cfg.package ];

    # NixOS ignores the [Install] sections of packaged units. The socket
    # needs nothing: the service pulls it in.
    systemd.packages = [ cfg.package ];
    systemd.services.tpmpasskey.wantedBy = [ "multi-user.target" ];
    systemd.user.services.tpmpasskey-helper = lib.mkIf cfg.helper.enable {
      wantedBy = [ "default.target" ];
      # Every user manager reads the same units, a greeter's included.
      unitConfig.ConditionUser = "!@system";
    };

    # The unit orders itself after systemd-modules-load for /dev/uhid.
    boot.kernelModules = [ "uhid" ];
    # The tss group, and /dev/tpmrm0 for it.
    security.tpm2.enable = true;
    services.fprintd.enable = true;
    security.polkit.enable = true;
  };
}
