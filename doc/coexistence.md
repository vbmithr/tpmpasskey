# Living next to a USB security key

Read from browser sources on 2026-12-14. What was then tried with a real dongle
is under "Known clash".

## Known clash: NEOWAVE Winkeo FIDO2

With the Winkeo (`1e0d:f1d0`, FIDO_2_0, PIN set) and tpmpasskey both plugged in,
the browser often cannot use the Winkeo: it does not blink, touching it has no
effect, and the dialog stays. Recorded with Chromium 159 and Firefox Nightly:

| Both plugged in | Winkeo |
|---|---|
| Chromium, site discourages user verification | works: registration and sign-in |
| Chromium, site asks for verification, or sign-in without a username | fails |
| Firefox | fails |

To have the user choose between two keys, a browser first sends each a dummy
`makeCredential`, and gives the real request only to the key that was touched.
The Winkeo refuses the dummy at once with `0x14`, `MISSING_PARAMETER`, so it can
never be chosen.

- **Chromium** does this only when it needs a PIN: rp `.dummy`, user `dummy`,
  empty `pinUvAuthParam` (`MakeCredentialTask::GetTouchRequest`). Otherwise the
  Winkeo gets the real request, over U2F for a registration.
- **Firefox** does this whenever there are two keys: rp `make.me.blink`.

What the Winkeo misses is the rp `name`. Chromium's request, sent straight to
the key:

| Sent | Answer |
|---|---|
| as Chromium sends it | `0x14` at once |
| with `user.displayName` | `0x14` at once |
| with `rp.name` | waits for a touch |

With the Winkeo alone there is nothing to choose, and it gets the real request.
Any second authenticator should set this off, not only tpmpasskey, though only
tpmpasskey was tried.

tpmpasskey does nothing about it: the fault is the key's, and working around it
would mean hiding whenever another key is plugged in. Switch it off while you use
the Winkeo, as if unplugging it:

    sudo systemctl stop tpmpasskey
    sudo systemctl start tpmpasskey   # afterwards; a reboot starts it too

Firefox Nightly also failed with the Winkeo alone, after asking for its PIN. The
cause was not looked into.

## Chromium

It sends the real request to every authenticator at once, except those it needs
a PIN for: they get the touch request above, and the real one once chosen. The
first final answer ends it for all of them (`device/fido/fido_device_authenticator.cc`,
`ConvertDeviceResponseCodeTo*Status`):

| Final answer | getAssertion | makeCredential |
|---|---|---|
| success | yes | yes |
| `NO_CREDENTIALS` | yes | |
| `OPERATION_DENIED`, `PIN_AUTH_INVALID` | yes | yes |
| `PIN_REQUIRED` | yes | |
| `CREDENTIAL_EXCLUDED`, `KEY_STORE_FULL`, `UNSUPPORTED_ALGORITHM` | | yes |

Every other error only drops the authenticator that sent it, when it is a USB
one.

## Firefox (authenticator-rs, branch `ctap2-2021`)

With two keys it first asks each for a touch: a dummy `makeCredential` (rp
`make.me.blink`), or `authenticatorSelection` for FIDO_2_1 devices. Success,
`PIN_INVALID`, `PIN_AUTH_INVALID` and `PIN_NOT_SET` all mean "the user chose
this one". Only the chosen key gets the real request.

## Rules

1. No final answer unless the user did something at tpmpasskey. This includes "I
   have no such credential" and "unsupported algorithm".
2. Never succeed on a touch probe without the user.
3. Silent checks (`up=false`) are answered at once, from storage.
   When tpmpasskey cannot serve a request at all (no credential, unsupported
   algorithm), it does not scan either: it says nothing until the host cancels,
   or times out. Alone, the user sees no "not recognised", only that timeout.
4. On `CTAPHID_CANCEL`, stop: no key created, no prompt left open.
5. **For the fingerprint step:** a wrong finger or a scan nobody answers must
   not become `OPERATION_DENIED`. Use `USER_ACTION_TIMEOUT` or stay silent: the
   user may be about to touch the dongle.
6. Do not advertise FIDO_2_1 without revisiting the Firefox path.

## Credential lists

Chromium sends a long `allowList` to a key in batches, sized by
`maxCredentialCountInList` in `getInfo`: one id at a time unless that and
`maxCredentialIdLength` are both there (`FilterAndBatchCredentialDescriptors`).
With several batches and no match it asks the key for a touch. tpmpasskey advertises
16 ids of 256 bytes, so only longer lists do that. Ids longer than 256 bytes are
dropped by Chromium before sending.

## Not verified

- Firefox's pre-flight code and the contents of its dummy request.
- What either browser shows when tpmpasskey is the only key and drops out.
- The order of `NO_CREDENTIALS` and user presence in the CTAP 2.1 text (known
  only from a summary). Chromium's source says it comes after interaction.
