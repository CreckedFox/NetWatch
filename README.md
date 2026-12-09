<h1 align="center">Netwatch</h1>

<p align="center"><strong>A terminal dashboard for Linux network monitoring</strong></p>

<p align="center">
  <img alt="Platform: Linux x86-64" src="https://img.shields.io/badge/Platform-Linux_x86--64-20252D?style=flat-square">
  <img alt="Language: Go" src="https://img.shields.io/badge/Language-Go-007D9C?style=flat-square">
  <a href="COPYING"><img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/License-GPL--2.0--only-20252D?style=flat-square"></a>
</p>

<p align="center">
  <img src="docs/interface.png" alt="Netwatch Overview in demo mode, showing gateway and Internet probe results, interface traffic, and separate IPv4 and IPv6 latency graphs" width="900">
</p>

<p align="center"><sub>Overview in demo mode. IPv4 is cyan, IPv6 is violet, and the line turns red at zero during an outage.</sub></p>

Netwatch shows gateway and Internet reachability, latency, jitter, packet loss, interface traffic, and LAN devices in one terminal. A single background daemon gathers the measurements. The dashboard and desktop panel both read its results.

## Quick start

Download `netwatch-1.1.0-linux-x86_64.zip` from the repository’s **Releases** page, then extract it.

```sh
unzip netwatch-1.1.0-linux-x86_64.zip
cd netwatch-1.1.0
./netwatch --demo
```

The demo uses sample data. Press `q` to exit. To monitor your own network, install the background service and run `netwatch`.

## Install the service

The release installer supports OpenRC and systemd. It detects the running service manager, installs `/usr/local/bin/netwatch`, creates a dedicated service account, enables the daemon at boot, and waits for fresh measurements. Run the installer from the extracted directory. The dashboard and panel run as your regular user.

### OpenRC

```sh
sudo ./install.sh
sudo rc-service netwatch status
netwatch check
netwatch
```

The installer adds the service to the `default` runlevel and starts it. To manage or diagnose it later:

```sh
sudo rc-service netwatch restart
sudo tail -n 50 /var/log/netwatch.log
```

OpenRC runs the daemon as an unprivileged user by default. Where OpenRC supports ambient capabilities, you can enable raw ICMP and passive ARP by adding `netwatch_ambient="yes"` to `/etc/conf.d/netwatch` and restarting the service.

### systemd

```sh
sudo ./install.sh
systemctl status netwatch.service --no-pager
netwatch check
netwatch
```

The installer enables and starts `netwatch.service`. The unit runs under the dedicated service account and grants `CAP_NET_RAW` for ICMP and passive ARP. To manage or diagnose it later:

```sh
sudo systemctl restart netwatch.service
sudo journalctl -u netwatch.service -n 50 --no-pager
```

For an upgrade on either system, run `sudo ./install.sh --replace` from the new release directory. If you started a daemon manually, stop that instance first. The installer keeps the saved history and device records under `/var/lib/netwatch`.

## How it works

| What | How Netwatch measures it |
| --- | --- |
| **Link quality** | The daemon probes the gateway and checks IPv4 and IPv6 separately. It reports latency, jitter, and loss, with TCP as a fallback for external probes when ICMP fails. IPv6 shows `N/A` when the routing check finds no IPv6 route to the probe targets. |
| **Probe cadence** | External checks run every 5 minutes while idle and every 30 seconds while the dashboard or panel is active. The panel updates once per second from the daemon’s published state. |
| **Traffic and LAN** | RX and TX rates come from Linux interface counters, sampled every second by default. The Traffic view shows the configured sampling interval. Device discovery uses the kernel’s neighbor table and listens for ARP traffic when raw sockets are available. |
| **History** | Each completed probe cycle adds a sample to disk. The dashboard plots IPv4 and IPv6 separately on a shared scale for the last 30 minutes, 1 hour, 3 hours, or 24 hours. During link loss, an Internet outage, or a failed probe, the line drops to zero and turns red. The normal color and measured latency return when probes recover. |
| **Network path** | The Network view shows local addresses, gateways, and detected tunnel interfaces. Public IP and approximate exit location are available with the optional `--geo` lookup through **ipinfo.io**. |

The default state file is `/run/netwatch/state.json`. Latency history is stored in `/var/lib/netwatch/history.log`, and device records are stored in the same directory. With the daemon stopped, the dashboard can still display saved history. The overview includes current probe quality and the number and total observed duration of outages in the past 24 hours.

## Dashboard and desktop panels

| View | Controls |
| --- | --- |
| **Overview, Devices, Traffic, History, Network, Events, Flows, LAN** | Press `Tab` or `Shift+Tab` to switch tabs, or click the bottom tab bar. The row above it lists shortcuts for the current screen. Number keys `1`–`8` select tabs outside the History view. |
| **History** | Press `←` or `→` to change the time range. Keys `1`–`4` select a range directly. |
| **Devices** | Use `↑` and `↓` or click a device to select it. Press `e` to edit its local label. |
| **Overview widgets** | Press `w`, select a row with `↑`/`↓`, and toggle it with `Space`. Press `v` to toggle IPv6 or `Shift+V` to toggle IPv4 directly. |
| **Traffic sampling** | Press `+` for faster sampling, `-` for slower sampling, or `0` for the daemon default. The preference is saved per user and applied while the TUI is open. |
| **Flows and endpoint details** | Select a flow with `↑`/`↓` and press `Enter`. Use `←`/`→` to select an endpoint, `r` for its reverse DNS name, and `g` for its estimated country. |
| **Help** | Press `?` or `F1`. |
| **Quit** | Press `q`. |

```sh
netwatch check                     # Print current probe results and daemon status
netwatch --panel                   # Stream one ANSI status line per second
netwatch --panel --format plain    # Stream plain text
netwatch --panel --format waybar   # Stream JSON lines
netwatch --panel --format polybar  # Stream Polybar-formatted text
```

For **Waybar**, set `exec` to `netwatch --panel --format waybar` and `return-type` to `json` in a custom module. Leave `interval` unset for streaming. The status classes are `online`, `degraded`, `offline`, `waiting`, and `unavailable`.

For **Polybar**, set `exec = netwatch --panel --format polybar` and `tail = true` in a `custom/script` module. Add `--notify` to the dashboard or panel to enable desktop alerts through `notify-send`.

## Flow, VPN and LAN views

**Flows** displays IP endpoint directions as `source → destination`, along with the protocol, observed interface and byte rate when available. Public IP details include a plain-text lookup link. Pressing `g` sends the selected public IP to ipinfo.io, whose result is an approximate IP location. Pressing `r` queries your DNS resolver for a PTR record.

The interface collector observes IP headers on this host's interfaces and keeps a bounded 60-second view. It requires `CAP_NET_RAW`. The built-in systemd unit grants that capability, and OpenRC can grant it with `netwatch_ambient="yes"` when ambient capabilities are supported. The interface snapshot is readable by the daemon user and members of the `netwatch` group. To grant your desktop account access, run `sudo usermod -aG netwatch "$USER"` and log in again. Without capture or access to the snapshot, the TUI displays connected sockets from the local Linux namespace. Socket rows lack interface and per-flow byte-rate data.

**Network** lists detected tunnel interfaces and the routes to the IPv4 and IPv6 probes. For WireGuard, it uses peer endpoints reported by `wg` when available. You can also supply known transport endpoints with `netwatch daemon --vpn-peers IP:port` (comma-separated for multiple peers). Outbound public flows observed on physical interfaces outside known tunnel transport appear as **Possible bypass**. Split tunneling and unknown VPN peers can produce the same observation. This view describes packets observed on this host during the current window.

**LAN** groups local interface addresses, subnets, gateways, and observed IPv4/IPv6 neighbors. Discovery uses existing kernel and ARP observations. Press `↑`/`↓` to scroll.

## Configure the daemon

Run `netwatch daemon --help` for all daemon options. Use `--ipv4` and `--ipv6` to change probe targets, `--fast` and `--idle` to change the probe intervals, or `--tcp` to select TCP for external probes. Use `--traffic-interval` to set the daemon’s default RX/TX counter interval, from `250ms` to `1m`, or `--no-flow-capture` to use the socket view. This setting is independent of the history range and probe cadence.

- **OpenRC.** Set `netwatch_args="--traffic-interval 500ms"` in `/etc/conf.d/netwatch`, then run `sudo rc-service netwatch restart`.
- **systemd.** Run `sudo systemctl edit netwatch.service` and add a drop-in such as the one below. After saving, run `sudo systemctl restart netwatch.service`.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/netwatch daemon --traffic-interval 500ms
```

Both examples sample interface counters twice per second. To enable the optional public IP and approximate exit-location lookup, append `--geo` to the daemon arguments.

<details>
<summary>Run without installing a service</summary>

Start the daemon in one terminal as your regular user:

```sh
dir="$HOME/.local/state/netwatch"
./netwatch daemon --state "$dir/state.json" --history "$dir/history.log"
```

Open the dashboard in another terminal from the same directory:

```sh
dir="$HOME/.local/state/netwatch"
./netwatch --state "$dir/state.json" --history "$dir/history.log"
```

</details>

## Build from source

Build on Linux with Go 1.22 or later. Netwatch uses the Go standard library.

```sh
CGO_ENABLED=0 go build -trimpath -o netwatch netwatch.go
./netwatch --version
```

To install the binary you just built, keep it next to `install.sh`, `netwatch.openrc`, and `netwatch.service`, then follow the installation steps above.

## License

Netwatch is licensed under the **GNU General Public License v2.0 only** (SPDX `GPL-2.0-only`). [Full license text](COPYING) · [Third-party notices](THIRD_PARTY_NOTICES)
