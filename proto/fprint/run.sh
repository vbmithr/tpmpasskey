#!/bin/sh
# usage: ./run.sh [--no-rule] USER [TIMEOUT_SECONDS]
# Runs fpprobe as a throwaway system user (systemd DynamicUser). The polkit
# rule and the copied binary are removed again on exit. Needs sudo.
set -eu
cd "$(dirname "$0")"
rule=/etc/polkit-1/rules.d/50-fidofp-probe.rules
dir=/run/fidofp-probe
with_rule=1
if [ "$1" = --no-rule ]; then with_rule=0; shift; fi

make -s fpprobe
sudo test ! -e "$rule"
trap 'sudo rm -rf "$rule" "$dir"' EXIT
trap 'exit 130' INT TERM
sudo install -Dm755 fpprobe "$dir/fpprobe"
if [ "$with_rule" = 1 ]; then
	sudo install -m644 50-fidofp-probe.rules "$rule"
	sleep 1 # polkitd reloads rules on change
fi
sudo systemd-run --quiet --pipe --wait --collect \
	-p DynamicUser=yes -p User=fidofp-probe \
	-p ProtectHome=yes -p ProtectSystem=strict -p NoNewPrivileges=yes \
	"$dir/fpprobe" "$@"
