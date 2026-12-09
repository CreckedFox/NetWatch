#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Run this installer as root."
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || fail "This release contains a Linux x86-64 binary."

replace=no
case "${1:-}" in
	'') ;;
	--replace) replace=yes; shift ;;
	*) fail "Usage: $0 [--replace]" ;;
esac
[ "$#" -eq 0 ] || fail "Usage: $0 [--replace]"

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
binary=/usr/local/bin/netwatch
if command -v rc-service >/dev/null 2>&1 && [ -d /etc/init.d ] && [ -d /run/openrc ]; then
	system=openrc
	service=/etc/init.d/netwatch
	template=netwatch.openrc
elif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	system=systemd
	service=/etc/systemd/system/netwatch.service
	template=netwatch.service
else
	fail "OpenRC or systemd is required for service installation. See README.ru.md for a manual launch."
fi

check_replace() {
	[ ! -e "$1" ] && [ ! -L "$1" ] && return 0
	[ ! -L "$1" ] || fail "Refusing to overwrite symbolic link $1"
	[ -f "$1" ] || fail "Refusing to overwrite non-file $1"
	cmp -s "$1" "$2" && return 0
	[ "$replace" = yes ] || fail "A different file exists at $1. Stop the old daemon, then use --replace."
}
check_replace "$binary" "$here/netwatch"
check_replace "$service" "$here/$template"

daemon_pid() {
	for pid in $(pgrep -x netwatch 2>/dev/null || true); do
		subcommand=$(tr '\000' '\n' 2>/dev/null < "/proc/$pid/cmdline" | sed -n '2p')
		if [ "$subcommand" = daemon ]; then
			printf '%s\n' "$pid"
			return 0
		fi
	done
	return 1
}

if [ -f "$service" ] && [ "$system" = openrc ]; then
	if rc-service netwatch status >/dev/null 2>&1; then
		[ "$replace" = yes ] || fail "An OpenRC netwatch service is running. Use --replace to upgrade it."
		rc-service netwatch stop
	else
		status=$?
		if [ "$status" -eq 32 ] || [ "$status" -eq 64 ]; then
			if pid=$(daemon_pid); then
				fail "Stop the netwatch daemon (PID $pid) before replacing the crashed OpenRC service."
			fi
			rc-service netwatch zap
		fi
	fi
elif [ -f "$service" ] && systemctl is-active --quiet netwatch.service; then
	[ "$replace" = yes ] || fail "A systemd netwatch service is running. Use --replace to upgrade it."
	systemctl stop netwatch.service
fi

if pid=$(daemon_pid); then
	fail "Stop the manually running netwatch daemon (PID $pid) before installing."
fi

if ! id netwatch >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd -r -M -U -s /sbin/nologin netwatch
	else
		addgroup -S netwatch
		adduser -S -D -H -s /sbin/nologin -G netwatch netwatch
	fi
fi
[ "$(id -u netwatch)" -ne 0 ] || fail "The netwatch account must be unprivileged."
getent group netwatch >/dev/null || fail "The netwatch group is missing."

for dir in /run/netwatch /var/lib/netwatch; do
	[ ! -L "$dir" ] || fail "Refusing to use symbolic link $dir"
	install -d -m 0755 -o netwatch -g netwatch "$dir"
done
for file in /run/netwatch/state.json.lock /var/lib/netwatch/history.log /var/lib/netwatch/history.log.lock /var/lib/netwatch/devices.json; do
	[ ! -L "$file" ] || fail "Refusing to migrate symbolic link $file"
	if [ -f "$file" ]; then
		chown netwatch:netwatch "$file"
	fi
done

put() {
	tmp=$(mktemp "$1.install.XXXXXX")
	trap 'rm -f -- "$tmp"' EXIT HUP INT TERM
	install -m "$2" -- "$3" "$tmp"
	mv -Tf -- "$tmp" "$1"
	trap - EXIT HUP INT TERM
}
install -d -m 0755 /usr/local/bin
put "$binary" 0755 "$here/netwatch"
startup_error() {
	if [ "$system" = openrc ]; then
		rc-service netwatch status >&2 || true
		if [ -r /var/log/netwatch.log ]; then
			tail -n 15 /var/log/netwatch.log >&2
		fi
		fail "Netwatch did not publish fresh measurements. Check /var/log/netwatch.log and /etc/conf.d/netwatch."
	fi
	systemctl status netwatch.service --no-pager -l >&2 || true
	fail "Netwatch did not publish fresh measurements. Check journalctl -u netwatch."
}

if [ "$system" = openrc ]; then
	put "$service" 0755 "$here/$template"
	rc-update add netwatch default
	rc-service netwatch start || startup_error
else
	put "$service" 0644 "$here/$template"
	systemctl daemon-reload
	systemctl enable --now netwatch.service || startup_error
fi

expected=$("$binary" --version)
expected=${expected#netwatch }
attempt=0
while [ "$attempt" -lt 15 ]; do
	if "$binary" check 2>/dev/null | grep -Fq "Daemon $expected · "; then
		printf '\n%s\n' "Installed netwatch. Open the dashboard with: netwatch"
		exit 0
	fi
	attempt=$((attempt + 1))
	sleep 1
done
startup_error
