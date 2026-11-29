<p align="center">
  <img src="assets/icon.png" width="128" alt="Airlock icon">
</p>

<h1 align="center">Airlock</h1>

<p align="center">A firewall kill switch for VPNs and proxy clients on macOS, with a menu bar app.</p>

<p align="center">
  <img src="assets/screenshot.png" width="420" alt="Airlock menu bar panel: protected via WireGuard, live blocked and proxied traffic chart, list of blocked connections">
</p>

When your VPN drops, quits, crashes or updates itself, apps silently fall back to your normal connection and your real IP leaks. Airlock uses the macOS packet filter (`pf`) so that **nothing leaves your Mac unless it goes through the VPN tunnel or to your VPN's own servers**. If the VPN goes down, the Mac stays offline until it's back.

Works with **Surge, WireGuard, OpenVPN (incl. Tunnelblick and OpenVPN Connect), Xray, V2Ray, sing-box and Clash/mihomo**. Servers are discovered from their configs automatically.

## Install

```bash
brew trust --cask sky93/tap/airlock   # Homebrew 7+ requires trusting third-party casks
brew install --cask sky93/tap/airlock
```

Open **Airlock**, click the shield in the menu bar, then **Install Airlock…**. macOS asks for your password once.

## Features

- **Strict kill switch.** Only VPN tunnels, your LAN and your VPN/proxy servers are reachable. It's enforced by the kernel firewall, so it keeps working when the VPN client is dead.
- **Automatic server discovery.** Airlock reads:

  | Client | Where it looks |
  |---|---|
  | Surge | profiles (local and iCloud), WireGuard sections, subscriptions |
  | WireGuard | `wg-quick` configs |
  | OpenVPN | `.ovpn` files, Tunnelblick, OpenVPN Connect, running `openvpn --config/--remote` |
  | Xray / V2Ray / sing-box | JSON outbounds |
  | Clash / mihomo | YAML `server:` entries |

  Running clients' `-c` config files are read too. Servers are cached, so a VPN can reconnect after it drops.
- **Correct "protected" check.** You count as protected only when the Internet route goes through a tunnel. A split-tunnel VPN that only routes office subnets doesn't count.
- **Allow bypass while connected (optional).** For Surge `DIRECT` rules or split tunneling: traffic may leave outside the VPN, but only while the VPN tunnel is up. When it drops, everything is blocked again.
- **Menu bar app:**
  - live chart (100 ms) of blocked traffic and traffic to your VPN servers
  - public IP and country
  - exactly what is being blocked and why
  - discovered servers grouped by client
- **Notifications** when the VPN drops or comes back.
- **Global shortcut** `⌃⌥⌘K`.
- Starts at boot, before your VPN, so nothing leaks during startup.

## How it works

| Piece | What it does |
|---|---|
| `/etc/pf.anchors/airlock` | pf rules: allow tunnels, LAN, `<al_servers>` and `<al_dns>`; drop and log everything else |
| `/Library/PrivilegedHelperTools/airlock` | Control script (root-owned) |
| `io.github.sky93.airlock` (LaunchDaemon) | Keeps the rules loaded, discovers servers, and opens or closes bypass as the tunnel comes and goes |
| `/etc/airlock.conf` | Settings |
| `/var/db/airlock/servers` | Discovered server cache |
| `/etc/sudoers.d/airlock` | Lets the menu bar app run only the specific `airlock` subcommands it needs, without a password |

Airlock never changes your VPN client's settings. It only reads their configs.

## Command line

```bash
sudo airlock status
sudo airlock on | off
sudo airlock bypass on | off    # allow traffic outside the VPN while the tunnel is up
sudo airlock sync               # re-discover servers now
sudo airlock reload             # re-apply rules after editing settings
```

## Settings

`/etc/airlock.conf` (edit with `sudo nano /etc/airlock.conf`, then run `sudo airlock reload`):

```bash
EXTRA_SERVERS=""                  # extra servers to always allow (IPs or hostnames)
DNS_SERVERS="8.8.8.8 1.1.1.1"     # plain DNS servers that may be reached directly
```

## Good to know

- **VPN apps with their own firewall** (Windscribe, Mullvad, ProtonVPN, NordVPN…) also manage `pf` and will fight with Airlock. Turn their firewall or kill switch off, or don't use Airlock with them. The app warns you when it sees one.
- **Clients whose config Airlock can't read** (for example the WireGuard App Store app, which keeps tunnels in the Keychain): add the server to `EXTRA_SERVERS`.
- **DNS.** Plain DNS to your LAN resolver and `DNS_SERVERS` stays allowed, so names still resolve while the VPN is down, but nothing can connect.
- **IPv6** outside the tunnel is blocked, apart from link-local.
- **Captive portals** (hotels, airports) won't load. Turn Airlock off to log in.

## Uninstall

```bash
brew uninstall --cask airlock
```

This removes the firewall rules, daemon, settings and sudoers entry, and restores normal networking. Manual equivalent: `sudo /Applications/Airlock.app/Contents/Resources/uninstall.sh`.

## Build from source

```bash
./build.sh            # dist/Airlock.app and dist/Airlock-<version>.zip (universal)
./build.sh --install  # also copy to ~/Applications and launch
```

Requires the Xcode command line tools and macOS 14 or newer.

To regenerate the README images: `swift tools/make-icon.swift assets/icon.png` for the icon, and `dist/Airlock.app/Contents/MacOS/Airlock --demo assets/screenshot.png` for the screenshot (it uses sample data, not your real connection).

## License

MIT
