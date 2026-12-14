# Living next to a USB security key

Read from browser sources on 2026-12-14, not tested against a browser.

## Chromium

It sends the real request to every authenticator at once. The first final
answer ends it for all of them (`device/fido/fido_device_authenticator.cc`,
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
