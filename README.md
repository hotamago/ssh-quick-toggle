# SSH Quick Toggle

A lightweight GNOME Shell extension for toggling the local OpenSSH server directly from Quick Settings — with one-click copyable `ssh` commands per network interface, SHA-256 host key fingerprint, and live active session monitoring.

<p align="center">
  <img src="docs/screenshot.png" alt="SSH Quick Toggle menu in GNOME Quick Settings" width="360">
</p>

## Features

- **One-click SSH toggle in Quick Settings.** Start and stop your local OpenSSH server via `systemd` over System D-Bus with native GNOME Polkit authentication — no custom `pkexec` scripts or root helper wrappers.
- **Copyable commands per interface.** Automatically discovers active network interfaces (`LAN`, `Wi-Fi`, `USB`, `Tailscale`, `ZeroTier`, `VPN`), skips virtual container/bridge interfaces (`docker*`, `podman*`, `veth*`, `virbr*`, …), and includes `hostname.local` when Avahi mDNS is active. The most useful commands come first (the interface with the default route, then Tailscale, then mDNS); past three, the rest fold behind an expandable "N more addresses" row so the menu never runs off the screen.
- **Host key verification.** Computes and displays the SHA-256 host key fingerprint (`ED25519` / `ECDSA` / `RSA`) directly in the menu; click to copy so connecting clients can verify trust on first login.
- **Live session tracking.** Shows the active connection count in the tile subtitle and one row per connected host in the expanded menu; past four hosts, the rest fold behind an expandable "N more hosts" row.
- **Clean shutdown.** Optionally terminates active remote SSH sessions via `systemd-logind` when turning SSH off so open shells do not outlive the toggle.
- **Distro-agnostic.** Automatically detects `ssh.service` / `ssh.socket` (Debian, Ubuntu) or `sshd.service` / `sshd.socket` (Fedora, Arch, RHEL, openSUSE), including socket-configured or `sshd_config` (`Include`) TCP ports.
- **GNOME 46 – 51 ready.** Pure ESM GJS + GTK4/Libadwaita preferences dialog, dark/light theme adaptive styling, and localization support (`en`, `vi`).

## Requirements

- **GNOME Shell:** `46`, `47`, `48`, `49`, `50`, or `51`
- **System services:** `systemd` and `systemd-logind`
- **OpenSSH Server:** `openssh-server` (Debian/Ubuntu/Fedora) or `openssh` (Arch Linux)
- **Tools:** `iproute2` (`ip`), `glib-compile-schemas` (for installation)
- **Build tools:** Node.js 22.18+ and npm (building from source)

## Installation

### From source

```sh
git clone https://github.com/hotamago/ssh-quick-toggle.git
cd ssh-quick-toggle
npm ci
npm run build
./scripts/install.sh
gnome-extensions enable ssh-quick-toggle@hotamago.github.io
```

On Wayland, log out and log back in after installing for the first time before enabling the extension.

### System-wide installation (multi-user / live images)

```sh
sudo ./scripts/install.sh --system
```

### Packaging a bundle `.zip`

```sh
npm run build
./scripts/pack.sh
# -> dist/ssh-quick-toggle@hotamago.github.io.shell-extension.zip
gnome-extensions install --force dist/ssh-quick-toggle@hotamago.github.io.shell-extension.zip
```

## Distribution Notes

- **Debian / Ubuntu:** Ubuntu 24.04+ and Debian may use `ssh.socket` socket activation alongside `ssh.service`. The extension starts `ssh.service` cleanly and stops both `ssh.socket` and `ssh.service` when turning SSH off so incoming connections cannot re-spawn the daemon.
- **Fedora / Arch / RHEL / openSUSE:** Enable or keep `sshd.service` stopped as desired; the extension auto-detects `sshd.service` / `sshd.socket`.
- **Host keys missing on live/fresh systems:** When starting `ssh.service` via systemd, distributions that ship without pre-generated `/etc/ssh/ssh_host_*_key` files may require a host-key generator drop-in (for example systemd's `ExecStartPre=/usr/bin/ssh-keygen -A`) if `sshd -t` runs first.
- **Authentication prompts:** Toggling the SSH unit or terminating active sessions triggers standard Polkit (`org.freedesktop.systemd1.manage-units` / `org.freedesktop.login1.manage`). Users without passwordless Polkit rules will be prompted cleanly via GNOME's native authentication dialog.

## Preferences

Open settings directly from **Settings…** at the bottom of the SSH Quick Settings menu, or via Extension Manager / `gnome-extensions prefs ssh-quick-toggle@hotamago.github.io`.

| Setting | Default | Description |
|---|---|---|
| Disconnect active sessions on stop | `true` | Terminate remote SSH sessions via `logind` when turning SSH off |
| Show top-bar indicator | `true` | Show an icon in the system tray while SSH is running |
| Show desktop notifications | `true` | Notify on SSH start and when copying commands/fingerprints |
| Refresh interval | `5s` | Polling interval (`2`–`60` seconds) while the SSH menu is open |
| Show host key fingerprint | `true` | Display SHA-256 fingerprint from `/etc/ssh/ssh_host_*_key.pub` |
| Show mDNS command | `true` | Include `ssh <user>@<hostname>.local` when Avahi is running |
| Show IPv6 addresses | `false` | Include non-deprecated global IPv6 addresses |
| Port override | `0` | Force a port in generated commands (`0` = auto-detect) |
| Username override | `""` | Force a username in generated commands (blank = current user) |

## Architecture

Instead of wrapping `systemctl` inside a privileged helper script invoked via `pkexec`, SSH Quick Toggle talks directly to `org.freedesktop.systemd1` and `org.freedesktop.login1` over System D-Bus with `ALLOW_INTERACTIVE_AUTHORIZATION`.

- **No background polling:** The extension polls only while its menu is open. Otherwise it follows systemd `PropertiesChanged` signals and refreshes once when the Quick Settings panel opens, so it does no periodic work.
- **Asynchronous I/O:** Active sessions and the default route are read from `/proc/net` (no `ss`), `ip -j addr` runs only when the network changes or the menu opens, and `sshd_config` parsing and SHA-256 host key hashing (`GLib.compute_checksum_for_data`) run asynchronously without blocking the GNOME Shell compositor thread.
- **Strict teardown:** All D-Bus subscriptions, timeouts, `Gio.Cancellable` handles, and settings signals are cleaned up in `disable()`.

## Development

The extension is written in strict TypeScript and compiled 1:1 to ES modules for GJS by `tsc`.

```sh
npm ci         # Install the TypeScript toolchain
npm run check  # Typecheck sources and tests
npm test       # Run unit tests (node --test)
npm run build  # Compile src/ into dist/ (plus data/, schemas and translations)
npm run ci     # check + test + build
npm run test:systemd     # start/stop/cancel/signal paths against throwaway units on your user systemd
tools/headless-test.sh   # the built extension in a private headless GNOME Shell (never clicks the toggle)
```

`./scripts/install.sh` and `./scripts/pack.sh` work on the built `dist/` directory, so run `npm run build` first.

## License

GNU General Public License v2.0 or later — see [LICENSE](LICENSE).
