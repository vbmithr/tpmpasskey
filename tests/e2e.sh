#!/bin/sh
# Register and sign in with libfido2's tools against a running
# `./run.sh --approve-after 500`, which this script does not start.
set -eu
dev=$(fido2-token -L | awk -F: '/\( *tpmpasskey\)/{print $1; exit}')
[ -n "$dev" ] || { echo "tpmpasskey is not running" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rand() { head -c 32 /dev/urandom | base64; }

check() { # name, then fido2-cred options; extra: -r for a passkey
	rp=$1.example
	shift
	printf '%s\n%s\nalice\n%s\n' "$(rand)" "$rp" "$(rand)" >"$tmp/cred.in"
	fido2-cred -M "$@" -i "$tmp/cred.in" -o "$tmp/cred" "$dev"
	fido2-cred -V -i "$tmp/cred" -o "$tmp/pub"
	id=$(head -n 1 "$tmp/pub")
	tail -n +2 "$tmp/pub" >"$tmp/pem"
	{ rand; echo "$rp"; } >"$tmp/assert.in"
	case " $* " in
	*" -r "*) resident=-r ;;
	*) resident= && echo "$id" >>"$tmp/assert.in" ;;
	esac
	fido2-assert -G $resident -i "$tmp/assert.in" -o "$tmp/assert" "$dev"
	fido2-assert -V -i "$tmp/assert" "$tmp/pem" es256
}

check plain
echo "ok: register and sign in"
check verified -v
echo "ok: with user verification"
check passkey -r
echo "ok: passkey, no credential id given"
