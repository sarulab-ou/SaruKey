#!/bin/sh
set -eu
umask 022

if [ "$(id -u)" -ne 0 ]; then
    echo 'Run this installer with sudo.' >&2
    exit 1
fi
if [ "$(uname -s)" != Linux ] || [ ! -d /run/systemd/system ]; then
    echo 'SaruKey requires Linux with a running systemd.' >&2
    exit 1
fi
base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
payload="$base/app"
destination=/opt/sarukey-linux
if [ ! -x "$payload/SaruKey.Linux" ]; then
    echo 'The distribution must include the published app/ directory.' >&2
    exit 1
fi
if [ ! -x /usr/bin/setfacl ] || ! ldconfig -p | grep -F 'libevdev.so.2' >/dev/null; then
    echo 'Install the acl and libevdev2 packages first.' >&2
    exit 1
fi
if [ -n "$(find "$payload" ! -type f ! -type d -print -quit)" ]; then
    echo 'The published payload must contain only regular files and directories.' >&2
    exit 1
fi
if [ -e "$destination" ] || [ -e /etc/systemd/system/sarukey-linux.service ]; then
    echo 'SaruKey is already installed. Uninstall it before installing a different build.' >&2
    exit 1
fi

for account in sarukey-linux sarukey-input; do
    entry=$(getent passwd "$account" || true)
    if [ -z "$entry" ]; then
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$account"
    elif [ "$(id -u "$account")" -eq 0 ] || [ "$(id -gn "$account")" != "$account" ] ||
         [ "$(printf '%s\n' "$entry" | cut -d: -f6,7)" != /nonexistent:/usr/sbin/nologin ]; then
        echo "The existing $account account is not a dedicated SaruKey account." >&2
        exit 1
    fi
done
install -d -m 0755 "$destination"
cp -R --no-preserve=ownership,mode "$payload/." "$destination/"
chmod 0755 "$destination/SaruKey.Linux"
install -d -o sarukey-linux -g sarukey-linux -m 0700 /var/lib/sarukey-linux
install -m 0644 "$base/sarukey-linux.service" "$base/sarukey-linux-input.service" \
    "$base/sarukey-linux-input.socket" /etc/systemd/system/
install -m 0644 "$base/70-sarukey-linux.rules" /etc/udev/rules.d/
install -m 0644 "$base/sarukey-linux.modules.conf" /etc/modules-load.d/sarukey-linux.conf
modprobe uinput
udevadm control --reload
udevadm trigger --action=change --subsystem-match=misc --sysname-match=uinput
udevadm settle --timeout=10
systemctl daemon-reload
systemctl enable sarukey-linux.service
echo 'Installed. Configure the receiver before starting it.'
