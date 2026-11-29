#!/bin/bash
# Airlock installer: firewall rules, control script and boot daemon.
# The menu bar app runs this for you (Install / Update). Manual: sudo ./install.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
cd "$(dirname "$0")"

U="${SUDO_USER:-${AIRLOCK_USER:-}}"
[ -n "$U" ] && [ "$U" != root ] || { echo "can't tell which user this is for; run with sudo from your account"; exit 1; }
[[ "$U" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "unexpected user name"; exit 1; }
HOME_DIR=$(dscl . -read "/Users/$U" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
[ -d "$HOME_DIR" ] || HOME_DIR="/Users/$U"

BIN=/Library/PrivilegedHelperTools/airlock
LABEL=io.github.sky93.airlock

# migrate from the pre-release "killswitch" installs
for old in com.sky.killswitch io.github.sky93.killswitch; do
  if [ -f "/Library/LaunchDaemons/$old.plist" ]; then
    launchctl bootout "system/$old" 2>/dev/null || true
    rm -f "/Library/LaunchDaemons/$old.plist"
  fi
done
pkill -f "/usr/local/sbin/killswitch" 2>/dev/null || true
pfctl -a killswitch/direct -F all 2>/dev/null || true
pfctl -a killswitch -F all 2>/dev/null || true
rm -f /usr/local/sbin/killswitch /etc/pf.anchors/killswitch /etc/pf.killswitch.conf /etc/killswitch.conf \
      /etc/killswitch.disabled /etc/killswitch.allow-direct /etc/sudoers.d/killswitch

# root-owned locations only (a root daemon must never run a user-writable file)
mkdir -p /Library/PrivilegedHelperTools /etc/pf.anchors /var/db/airlock
chown root:wheel /Library/PrivilegedHelperTools /var/db/airlock
chmod 755 /Library/PrivilegedHelperTools /var/db/airlock
install -m 755 -o root -g wheel airlock  "$BIN"
install -m 644 -o root -g wheel pf.anchor /etc/pf.anchors/airlock
install -m 644 -o root -g wheel pf.conf   /etc/pf.airlock.conf
install -m 644 -o root -g wheel "$LABEL.plist" "/Library/LaunchDaemons/$LABEL.plist"
pfctl -nf /etc/pf.airlock.conf

# settings: keep the user's file on updates
if [ ! -f /etc/airlock.conf ]; then
  cat > /etc/airlock.conf <<CONF
# Airlock settings. Edit with: sudo nano /etc/airlock.conf
# then apply with: sudo airlock reload
#
# Home folder of the user whose VPN/proxy configs are read
AIRLOCK_USER_HOME="$HOME_DIR"
#
# Extra servers to always allow, space separated (IPs or hostnames).
# Servers in Surge, WireGuard, OpenVPN, Xray, V2Ray, sing-box and Clash configs are found automatically.
EXTRA_SERVERS="${AIRLOCK_EXTRA_SERVERS:-}"
#
# Plain DNS servers that may be reached directly (Surge's dns-server IPs are added automatically).
DNS_SERVERS="8.8.8.8 1.1.1.1"
CONF
  chown root:wheel /etc/airlock.conf; chmod 644 /etc/airlock.conf
fi

# the menu bar app may run exactly these subcommands without a password
{
  printf '%s ALL=(root) NOPASSWD: ' "$U"
  first=1
  for c in version status stats stream watch-blocked servers on off reload sync "bypass on" "bypass off"; do
    [ $first = 1 ] || printf ', '; first=0; printf '%s %s' "$BIN" "$c"
  done
  printf '\n'
} > /tmp/airlock.sudoers.$$
visudo -cf /tmp/airlock.sudoers.$$ >/dev/null && install -m 440 -o root -g wheel /tmp/airlock.sudoers.$$ /etc/sudoers.d/airlock
rm -f /tmp/airlock.sudoers.$$

# convenience command (only if /usr/local/bin is root-owned)
if [ -d /usr/local/bin ] && [ "$(stat -f %u /usr/local/bin)" = 0 ]; then ln -sf "$BIN" /usr/local/bin/airlock; fi

rm -f /etc/airlock.disabled
launchctl bootout "system/$LABEL" 2>/dev/null || true
launchctl bootstrap system "/Library/LaunchDaemons/$LABEL.plist"
"$BIN" reload >/dev/null   # load new rules even if old ones are active
sleep 1
"$BIN" sync >/dev/null     # discover servers with the new DNS allowance in place
"$BIN" status
