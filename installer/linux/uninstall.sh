#!/bin/sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo 'Run this uninstaller with sudo.' >&2
    exit 1
fi
systemctl disable --now sarukey-linux.service
systemctl stop sarukey-linux-input.socket sarukey-linux-input.service
rm -f -- /etc/systemd/system/sarukey-linux.service /etc/systemd/system/sarukey-linux-input.service \
    /etc/systemd/system/sarukey-linux-input.socket /etc/udev/rules.d/70-sarukey-linux.rules \
    /etc/modules-load.d/sarukey-linux.conf
rm -rf -- /opt/sarukey-linux
systemctl daemon-reload
udevadm control --reload
if [ -c /dev/uinput ]; then
    if getent passwd sarukey-input >/dev/null; then
        setfacl -x u:sarukey-input /dev/uinput
    fi
    udevadm trigger --action=change --subsystem-match=misc --sysname-match=uinput
fi
echo 'SaruKey was removed. Configuration and device registration are preserved.'
