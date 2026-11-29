#!/bin/bash
# Removes everything the Airlock installer added. Run: sudo ./uninstall.sh
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
launchctl bootout system/io.github.sky93.airlock 2>/dev/null
pkill -f "/Library/PrivilegedHelperTools/airlock" 2>/dev/null
pfctl -a airlock/bypass -F all 2>/dev/null
pfctl -a airlock -F all 2>/dev/null
pfctl -q -f /etc/pf.conf
[ "$(readlink /usr/local/bin/airlock 2>/dev/null)" = /Library/PrivilegedHelperTools/airlock ] && rm -f /usr/local/bin/airlock
rm -f /Library/LaunchDaemons/io.github.sky93.airlock.plist /Library/PrivilegedHelperTools/airlock \
      /etc/pf.anchors/airlock /etc/pf.airlock.conf /etc/airlock.conf /etc/airlock.disabled \
      /etc/airlock.allow-bypass /etc/sudoers.d/airlock /var/db/airlock/servers
rmdir /var/db/airlock 2>/dev/null
echo "Airlock removed. Normal network access is restored."
