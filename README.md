# tpmpasskey

A software FIDO2 security key for Linux: passkeys whose private keys are held by
the TPM, approved with your fingerprint. Browsers see it as a USB key.

## Requirement: never clash with a USB security key

This is why the project exists. A dongle plugged in next to tpmpasskey must work as
if tpmpasskey were not there.

- Never answer for the user. An authenticator that approves at once wins every
  "touch your key" race.
- Stop at once on `CTAPHID_CANCEL`.
- Answer silent checks (`up=false`) without prompting.

The rules and where they come from: [doc/coexistence.md](doc/coexistence.md).
Registration and login work in Firefox and Chromium with tpmpasskey as the only
key (2026-12-14).

**Known clash:** with a NEOWAVE Winkeo FIDO2 also plugged in, Chromium cannot
use the Winkeo, because of how that key answers. Stop tpmpasskey while you need
it: `sudo systemctl stop tpmpasskey`. [Details](doc/coexistence.md). Other
dongles were not tested.

## State

| Piece | State |
|---|---|
| `src/uhid.c`, virtual key | done |
| `src/ctaphid.c`, framing (no I/O) | done; CBOR and PING only, no U2F, WINK or LOCK |
| `src/cbor.c`, `src/ctap2.c` (no I/O) | done: getInfo, makeCredential, getAssertion, getNextAssertion, selection; no reset, PIN or extensions |
| `src/tpm.c`, keys held by the TPM | done |
| `src/store.c`, passkeys, counter, secret | done, in `/var/lib/tpmpasskey` |
| `src/fprint.c`, approval by fingerprint | done |
| `src/events.c`, `src/helper.c`, notification of what asks | done |

The fingerprint check is made only for the user of the active local session on
`seat0`. Three wrong fingers, or 30 s, end the request with a timeout.

## Install

On Arch Linux, from the [AUR](https://aur.archlinux.org/packages/tpmpasskey):

    git clone https://aur.archlinux.org/tpmpasskey.git
    cd tpmpasskey && makepkg -si
    sudo systemctl enable --now tpmpasskey

A request is approved by touching the fingerprint reader, with a finger enrolled
by `fprintd-enroll`. To be told which site asks,
run the helper in your session, with a notification server such as `mako`:

    systemctl --user enable --now tpmpasskey-helper

It only informs: nothing it does or fails to do approves a request.

On NixOS, from this repository's flake:

    # flake.nix
    inputs.tpmpasskey.url = "github:vbmithr/tpmpasskey";
    # in the system configuration
    imports = [ inputs.tpmpasskey.nixosModules.default ];
    services.tpmpasskey.enable = true;

This also runs the helper, in every user's session, and turns on fprintd, which
then adds the reader to every PAM service: `services.fprintd.enablePam = false`
keeps it to tpmpasskey. `nix flake check` runs the tests, and registration and
sign-in in a VM with an emulated TPM; `nix develop` has what the commands below
need.

For automated tests, `/usr/share/tpmpasskey/approve-all.conf` approves everything.

## Keys

Keys cannot be copied off this machine and do not survive it: clearing the TPM,
reinstalling without `/var/lib/tpmpasskey`, or losing the laptop loses every one.
Register a second authenticator, such as a USB key, on any account that matters.

What protects what:

- The TPM keeps the private keys secret. Using one needs the installation
  secret, so a process that can open the TPM cannot sign with a credential id.
- The TPM does not check the fingerprint: `tpmpasskey` does. Root, or anyone who
  takes over the daemon, can sign without you.
- The authorisation values cross the bus to the TPM unencrypted.

## Use

    CC=clang meson setup build   # clang also builds the fuzzers
    meson test -C build
    TPMPASSKEY_TEST_TCTI=device:/dev/tpmrm0 meson test -C build tpm  # as group tss
    ./build/fuzz_ctap2 -max_total_time=60     # and fuzz_ctaphid
    ./run.sh                     # sudo; then: fido2-token -L

Against a running daemon:

    tests/hid.py /dev/hidrawN    # cancel and keepalive; do not touch the reader
    tests/e2e.sh                 # register, sign in; with the flag below
    tests/web/serve.py           # browsers: http://localhost:8765; same flag
    ./run.sh --approve-after 500 # approves everything: tests only

`run.sh` runs the daemon as a systemd `DynamicUser`. systemd opens `/dev/uhid`
and passes the descriptor (`OpenFile=`), so the daemon has no rights on it.
`PrivateDevices=yes` then needs `DeviceAllow=/dev/uhid rw`.

## License

ISC, see [LICENSE](LICENSE).
