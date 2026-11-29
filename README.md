# Home Wi-Fi Manager

A lightweight, zero-dependency web dashboard for managing a Linux `create_ap` Wi-Fi hotspot (`ap0`) and upstream Wi-Fi (`wlo1`).

![Home Wi-Fi Manager](docs/preview.png)

## Features

- **Live Bento Dashboard**: Monitor your hotspot status, upstream Wi-Fi signal/link speed, connected devices, and real-time throughput.
- **Per-Device Controls**:
  - **Block / Unblock** devices via `iptables` MAC rules.
  - **Countdown & Clock-Time Timers**: Auto-block or auto-unblock any device after a duration or at an exact 24h clock time.
  - **Traffic & App Activity**: Per-device live throughput chart plus DNS-based app/domain activity (`tcpdump`).
  - **Custom Nicknames & Icons**: Name your home devices (`devices.json`, gitignored).
- **Inline Hotspot & Upstream Wi-Fi Switcher**:
  - Start, stop, or update hotspot SSID, WPA2 password (`hotspot.json`, `0600`, gitignored), channel, and gateway.
  - Scan and switch upstream Wi-Fi networks via `nmcli`.
- **Low-Latency Tuning**: Launches `create_ap` with `--ieee80211n`, disables `wlo1` power saving, and enables `fq_codel` anti-bufferbloat queuing.

## Quick Start

```bash
sudo python3 server.py
```

Open `http://localhost:8777` on your machine, or `http://<gateway-ip>:8777` from any connected device.

## Requirements

- Linux with Python 3.10+
- `create_ap`, `iw`, `ip`, `nmcli`, `iptables`, `tc`, and `tcpdump`
