#!/bin/sh
# Development run: tpmpasskey as a throwaway system user, with its own state in
# /var/lib/tpmpasskey-dev and /dev/uhid opened by
# systemd. Ctrl-C stops it. Needs sudo. Arguments go to tpmpasskey.
# Requests are approved with the fingerprint reader. --approve-after MS is for tests only.
set -eu
cd "$(dirname "$0")"
dir=/run/tpmpasskey-dev
[ -d build ] || meson setup build
meson compile -C build tpmpasskey
rule=/etc/polkit-1/rules.d/50-tpmpasskey-dev.rules
trap 'sudo systemctl stop tpmpasskey-dev.service 2>/dev/null || true
	sudo rm -rf "$dir" "$rule"' EXIT
trap 'exit 130' INT TERM
sudo install -Dm755 build/tpmpasskey "$dir/tpmpasskey"
# The package ships this rule; without it, install it for the run.
[ -e /usr/share/polkit-1/rules.d/50-tpmpasskey.rules ] ||
	sudo install -m644 packaging/50-tpmpasskey.rules "$rule"
sudo systemd-run --unit=tpmpasskey-dev --pipe --wait --collect \
	-p DynamicUser=yes -p User=tpmpasskey -p OpenFile=/dev/uhid:uhid \
	-p DevicePolicy=closed -p 'DeviceAllow=/dev/uhid rw' \
	-p 'DeviceAllow=/dev/tpmrm0 rw' -p SupplementaryGroups=tss \
	-p StateDirectory=tpmpasskey-dev -p PrivateNetwork=yes -p ProtectHome=yes \
	-p ProtectSystem=strict -p NoNewPrivileges=yes \
	"$dir/tpmpasskey" "$@"
