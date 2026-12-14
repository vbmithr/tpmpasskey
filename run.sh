#!/bin/sh
# Development run: fidod as a throwaway system user, with /dev/uhid opened by
# systemd. Ctrl-C stops it. Needs sudo. Arguments go to fidod.
# By default nothing is approved. --approve-after MS is for tests only.
set -eu
cd "$(dirname "$0")"
dir=/run/fidod-dev
[ -d build ] || meson setup build
meson compile -C build fidod
trap 'sudo systemctl stop fidod-dev.service 2>/dev/null || true; sudo rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
sudo install -Dm755 build/fidod "$dir/fidod"
sudo systemd-run --unit=fidod-dev --pipe --wait --collect \
	-p DynamicUser=yes -p OpenFile=/dev/uhid:uhid \
	-p PrivateDevices=yes -p 'DeviceAllow=/dev/uhid rw' -p PrivateNetwork=yes -p ProtectHome=yes \
	-p ProtectSystem=strict -p NoNewPrivileges=yes \
	"$dir/fidod" "$@"
