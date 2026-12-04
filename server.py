#!/usr/bin/env python3
"""
Home Wi-Fi & Hotspot Manager
Reads live hotspot (create_ap / ap0), DHCP leases, and upstream Wi-Fi (wlo1)
state, tracks per-device traffic & DNS activity, and supports blocking,
unblocking, and countdown/clock-time timers via iptables.
"""

from __future__ import annotations

import datetime
import glob
import json
import os
import re
import subprocess
import threading
import time
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DATA_FILE = BASE_DIR / "devices.json"
HOTSPOT_FILE = BASE_DIR / "hotspot.json"

DEFAULT_HOST = os.environ.get("WIFI_MGR_HOST", "0.0.0.0")
DEFAULT_PORT = int(os.environ.get("WIFI_MGR_PORT", "8777"))

OUI_PREFIXES = {
    "00:1a:11": "Google",
    "3c:5a:b4": "Google",
    "54:60:09": "Google",
    "a4:77:33": "Google",
    "f4:f5:d8": "Google",
    "00:17:f2": "Apple",
    "28:cf:e9": "Apple",
    "3c:15:c2": "Apple",
    "70:56:81": "Apple",
    "88:66:a5": "Apple",
    "a4:83:e7": "Apple",
    "dc:a9:04": "Apple",
    "f0:18:98": "Apple",
    "00:16:32": "Samsung",
    "34:23:ba": "Samsung",
    "5c:3c:27": "Samsung",
    "8c:77:12": "Samsung",
    "cc:07:ab": "Samsung",
    "e4:7c:f9": "Samsung",
    "04:cf:8c": "Xiaomi",
    "28:6c:07": "Xiaomi",
    "64:cc:2e": "Xiaomi",
    "7c:1d:d9": "Xiaomi",
    "f8:a4:5f": "Xiaomi",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:e0:4c": "Realtek",
    "94:bb:43": "Intel",
    "e8:68:19": "TP-Link",
}

SERVICE_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("YouTube", ("youtube.com", "googlevideo.com", "ytimg.com", "youtu.be")),
    ("TikTok", ("tiktok.com", "tiktokv.com", "tiktokcdn.com", "byteoversea.com", "musical.ly")),
    ("Snapchat", ("snapchat.com", "sc-cdn.net", "sc-gw.com", "snap-dev.net", "snapkit.com")),
    ("Instagram", ("instagram.com", "cdninstagram.com")),
    ("WhatsApp", ("whatsapp.net", "whatsapp.com")),
    ("Facebook", ("facebook.com", "fbcdn.net", "fbsbx.com", "meta.com")),
    ("Netflix", ("netflix.com", "nflxvideo.net", "nflximg.net")),
    ("Spotify", ("spotify.com", "scdn.co")),
    ("X / Twitter", ("x.com", "twitter.com", "twimg.com")),
    ("Reddit", ("reddit.com", "redd.it", "redditmedia.com")),
    ("Discord", ("discord.com", "discordapp.com", "discord.gg")),
    ("Telegram", ("telegram.org", "t.me")),
    ("Twitch", ("twitch.tv", "ttvnw.net")),
    ("ChatGPT / AI", ("openai.com", "chatgpt.com", "anthropic.com", "claude.ai")),
    ("GitHub", ("github.com", "githubusercontent.com")),
    ("Apple / iCloud", ("apple.com", "icloud.com", "mzstatic.com")),
    ("Google", ("google.com", "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com")),
    ("Microsoft", ("microsoft.com", "live.com", "office.com", "windowsupdate.com")),
]

_state_lock = threading.Lock()
_prev_samples: dict[str, dict[str, float]] = {}
_history: list[dict[str, Any]] = []
_device_history: dict[str, list[dict[str, Any]]] = {}
_timers: dict[str, dict[str, Any]] = {}
_sleep_timer: dict[str, Any] | None = None
_ip_activity: dict[str, list[dict[str, Any]]] = {}
MAX_HISTORY = 60
MAX_ACTIVITY = 30


def run_cmd(cmd: list[str], timeout: float = 2.5) -> str:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return res.stdout
    except Exception:
        return ""


def run_priv(cmd: list[str], timeout: float = 3.0) -> tuple[bool, str]:
    full_cmd = cmd if os.geteuid() == 0 else ["sudo", "-n", *cmd]
    try:
        res = subprocess.run(
            full_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        ok = res.returncode == 0
        msg = (res.stderr or res.stdout or "").strip()
        return ok, msg
    except Exception as exc:
        return False, str(exc)


def can_run_iptables() -> bool:
    if os.geteuid() == 0:
        return True
    ok, _ = run_priv(["iptables", "-S", "FORWARD"])
    return ok


def get_blocked_macs(ap_iface: str) -> set[str]:
    full_cmd = ["iptables", "-S", "FORWARD"] if os.geteuid() == 0 else ["sudo", "-n", "iptables", "-S", "FORWARD"]
    try:
        res = subprocess.run(full_cmd, capture_output=True, text=True, timeout=2.5, check=False)
        if res.returncode != 0:
            return set()
        lines = res.stdout.splitlines()
    except Exception:
        return set()

    blocked: set[str] = set()
    for line in lines:
        if f"-i {ap_iface}" in line and "--mac-source" in line and "-j DROP" in line:
            m = re.search(r"--mac-source\s+([0-9a-fA-F:]{17})", line)
            if m:
                blocked.add(m.group(1).lower())
    return blocked


def kick_mac_station(mac: str) -> None:
    """Ask hostapd to immediately deauthenticate a client so active streams drop."""
    for d in find_create_ap_dirs():
        ctrl = d / "hostapd_ctrl"
        try:
            if ctrl.exists():
                run_priv(["hostapd_cli", "-p", str(ctrl), "deauthenticate", mac.lower()])
                break
        except OSError:
            pass


def set_mac_blocked(mac: str, ap_iface: str, block: bool) -> tuple[bool, str]:
    mac_u = mac.upper()
    fwd_rule = ["FORWARD", "-i", ap_iface, "-m", "mac", "--mac-source", mac_u, "-j", "DROP"]
    ui_rule = ["INPUT", "-i", ap_iface, "-m", "mac", "--mac-source", mac_u, "-p", "tcp", "--dport", str(DEFAULT_PORT), "-j", "DROP"]
    rules = [("iptables", fwd_rule), ("ip6tables", fwd_rule), ("iptables", ui_rule)]

    if block:
        primary_ok = False
        primary_msg = ""
        for bin_name, rule in rules:
            exists, _ = run_priv([bin_name, "-C", *rule])
            if exists:
                if bin_name == "iptables" and rule is fwd_rule:
                    primary_ok = True
                continue
            ok, msg = run_priv([bin_name, "-I", *rule])
            if bin_name == "iptables" and rule is fwd_rule:
                primary_ok, primary_msg = ok, msg
        if not primary_ok:
            return False, primary_msg or "Failed to add iptables rule"
        kick_mac_station(mac)
        return True, "Blocked"
    else:
        removed = False
        for bin_name, rule in rules:
            for _ in range(5):
                exists, _ = run_priv([bin_name, "-C", *rule])
                if not exists:
                    break
                ok, msg = run_priv([bin_name, "-D", *rule])
                if not ok:
                    if bin_name == "iptables" and rule is fwd_rule:
                        return False, msg
                    break
                removed = True
        return True, "Unblocked" if removed else "Already unblocked"


def classify_domain(domain: str) -> str:
    d = domain.lower().rstrip(".")
    for label, suffixes in SERVICE_RULES:
        for s in suffixes:
            if d == s or d.endswith("." + s):
                return label
    return ""


def activity_sniffer_worker() -> None:
    """Sniffs DNS queries (UDP port 53) on ap0 when running with root privileges."""
    while True:
        if os.geteuid() != 0:
            time.sleep(5.0)
            continue

        ap = parse_create_ap_info()
        if not ap["running"]:
            time.sleep(3.0)
            continue

        ap_iface = ap["ap_iface"]
        cmd = ["tcpdump", "-l", "-n", "-i", ap_iface, "udp", "port", "53"]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            dns_re = re.compile(r"IP\s+(\d+\.\d+\.\d+\.\d+)\.\d+\s+>\s+\d+\.\d+\.\d+\.\d+\.53:.*\b(?:A|AAAA|HTTPS)\?\s+([a-zA-Z0-9._-]+)")
            for line in proc.stdout:
                m = dns_re.search(line)
                if not m:
                    continue
                src_ip = m.group(1)
                domain = m.group(2).rstrip(".").lower()
                if not domain or domain.endswith(".local") or domain.endswith(".arpa"):
                    continue
                service = classify_domain(domain)
                ts = int(time.time())
                with _state_lock:
                    entries = _ip_activity.setdefault(src_ip, [])
                    # Avoid consecutive duplicates
                    if entries and entries[0]["domain"] == domain and (ts - entries[0]["ts"]) < 10:
                        entries[0]["ts"] = ts
                        continue
                    entries.insert(0, {"domain": domain, "service": service, "ts": ts})
                    if len(entries) > MAX_ACTIVITY:
                        del entries[MAX_ACTIVITY:]
            proc.wait(timeout=2)
        except Exception:
            time.sleep(3.0)


def load_device_prefs() -> dict[str, dict[str, Any]]:
    if not DATA_FILE.exists():
        return {}
    try:
        data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {}


def save_device_prefs(prefs: dict[str, dict[str, Any]]) -> None:
    DATA_FILE.write_text(json.dumps(prefs, indent=2, sort_keys=True), encoding="utf-8")


def is_randomized_mac(mac: str) -> bool:
    try:
        first_byte = int(mac.split(":")[0], 16)
        return bool(first_byte & 0x02)
    except Exception:
        return False


def lookup_vendor(mac: str) -> str:
    mac_l = mac.lower()
    if is_randomized_mac(mac_l):
        return "Private MAC"
    prefix = mac_l[:8]
    return OUI_PREFIXES.get(prefix, "Unknown Vendor")


def guess_device_type(hostname: str, nickname: str) -> str:
    text = f"{hostname} {nickname}".lower()
    if any(k in text for k in ("iphone", "redmi", "galaxy", "pixel", "oppo", "vivo", "tecno", "infinix", "phone", "android", "a13", "oneplus")):
        return "phone"
    if any(k in text for k in ("macbook", "laptop", "thinkpad", "dell", "hp", "lenovo", "asus", "pc", "desktop", "ubuntu")):
        return "laptop"
    if any(k in text for k in ("tv", "roku", "chromecast", "firetv", "bravia", "lgwebos", "smarttv")):
        return "tv"
    if any(k in text for k in ("ipad", "tablet", "tab")):
        return "tablet"
    return "device"


def signal_quality(dbm: int | None) -> str:
    if dbm is None:
        return "offline"
    if dbm >= -50:
        return "excellent"
    if dbm >= -65:
        return "good"
    if dbm >= -75:
        return "fair"
    return "weak"


def find_create_ap_dirs() -> list[Path]:
    dirs: list[Path] = []
    for p in sorted(glob.glob("/tmp/create_ap.*")):
        path = Path(p)
        if path.is_dir():
            dirs.append(path)
    return dirs


def parse_create_ap_info() -> dict[str, Any]:
    ap_iface = "ap0"
    upstream_iface = "wlo1"
    pid = None
    ssid = "home"
    channel = "10"
    gateway = "192.168.77.1"
    leases: dict[str, dict[str, Any]] = {}

    for d in find_create_ap_dirs():
        for fname, key in (("wifi_iface", "ap"), ("nat_internet_iface", "up"), ("pid", "pid")):
            try:
                fpath = d / fname
                if fpath.exists():
                    val = fpath.read_text(encoding="utf-8", errors="ignore").strip()
                    if val:
                        if key == "ap":
                            ap_iface = val
                        elif key == "up":
                            upstream_iface = val
                        elif key == "pid" and val.isdigit():
                            pid = int(val)
            except OSError:
                pass

        try:
            lease_file = d / "dnsmasq.leases"
            if lease_file.exists():
                for line in lease_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    parts = line.strip().split()
                    if len(parts) >= 4:
                        exp_ts, mac, ip_addr, hostname = parts[0], parts[1].lower(), parts[2], parts[3]
                        leases[mac] = {
                            "lease_expires": int(exp_ts) if exp_ts.isdigit() else None,
                            "ip": ip_addr,
                            "hostname": "" if hostname == "*" else hostname,
                        }
        except OSError:
            pass

    ps_out = run_cmd(["ps", "-eo", "args"])
    for line in ps_out.splitlines():
        if "create_ap" in line:
            m_chan = re.search(r"(?:-c|--channel)\s+(\d+)", line)
            if m_chan:
                channel = m_chan.group(1)
            m_gw = re.search(r"-g\s+(\d+\.\d+\.\d+\.\d+)", line)
            if m_gw:
                gateway = m_gw.group(1)
            m_ssid = re.search(r"create_ap\s+.*?\bwlo1\s+\bwlo1\s+['\"]?([^'\"\s]+)['\"]?", line)
            if m_ssid:
                ssid = m_ssid.group(1)
            break

    ap_info_out = run_cmd(["iw", "dev", ap_iface, "info"])
    ap_up = bool(ap_info_out.strip())
    for line in ap_info_out.splitlines():
        line_s = line.strip()
        if line_s.startswith("ssid "):
            ssid = line_s[5:].strip()
        elif line_s.startswith("channel "):
            m = re.match(r"channel\s+(\d+)", line_s)
            if m:
                channel = m.group(1)

    addr_out = run_cmd(["ip", "-4", "-o", "addr", "show", ap_iface])
    m_ip = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", addr_out)
    if m_ip:
        gateway = m_ip.group(1)

    return {
        "running": ap_up,
        "ap_iface": ap_iface,
        "upstream_iface": upstream_iface,
        "pid": pid,
        "ssid": ssid,
        "channel": channel,
        "gateway": gateway,
        "leases": leases,
    }


def parse_iw_stations(ap_iface: str) -> dict[str, dict[str, Any]]:
    out = run_cmd(["iw", "dev", ap_iface, "station", "dump"])
    stations: dict[str, dict[str, Any]] = {}
    current_mac: str | None = None

    for raw_line in out.splitlines():
        line = raw_line.strip()
        if line.startswith("Station "):
            parts = line.split()
            if len(parts) >= 2:
                current_mac = parts[1].lower()
                stations[current_mac] = {
                    "mac": current_mac,
                    "rx_bytes": 0,
                    "tx_bytes": 0,
                    "rx_packets": 0,
                    "tx_packets": 0,
                    "signal_dbm": None,
                    "signal_avg_dbm": None,
                    "tx_bitrate": "",
                    "rx_bitrate": "",
                    "connected_seconds": 0,
                    "inactive_ms": 0,
                }
        elif current_mac and ":" in line:
            key, _, val = line.partition(":")
            key = key.strip().lower()
            val = val.strip()
            st = stations[current_mac]
            if key == "rx bytes":
                st["rx_bytes"] = int(val)
            elif key == "tx bytes":
                st["tx_bytes"] = int(val)
            elif key == "rx packets":
                st["rx_packets"] = int(val)
            elif key == "tx packets":
                st["tx_packets"] = int(val)
            elif key == "signal":
                m = re.match(r"(-?\d+)", val)
                if m:
                    st["signal_dbm"] = int(m.group(1))
            elif key == "signal avg":
                m = re.match(r"(-?\d+)", val)
                if m:
                    st["signal_avg_dbm"] = int(m.group(1))
            elif key == "tx bitrate":
                st["tx_bitrate"] = val.split()[0] + " Mbps" if val else ""
            elif key == "rx bitrate":
                st["rx_bitrate"] = val.split()[0] + " Mbps" if val else ""
            elif key == "connected time":
                m = re.match(r"(\d+)", val)
                if m:
                    st["connected_seconds"] = int(m.group(1))
            elif key == "inactive time":
                m = re.match(r"(\d+)", val)
                if m:
                    st["inactive_ms"] = int(m.group(1))

    return stations


def parse_neighbors(ap_iface: str) -> dict[str, dict[str, str]]:
    out = run_cmd(["ip", "neigh", "show", "dev", ap_iface])
    neighbors: dict[str, dict[str, str]] = {}
    for line in out.splitlines():
        parts = line.split()
        if "lladdr" in parts:
            idx = parts.index("lladdr")
            ip_addr = parts[0]
            if idx + 1 < len(parts):
                mac = parts[idx + 1].lower()
                state = parts[-1] if len(parts) > idx + 2 else "UNKNOWN"
                neighbors[mac] = {"ip": ip_addr, "state": state}
    return neighbors


def parse_upstream(iface: str) -> dict[str, Any]:
    link_out = run_cmd(["iw", "dev", iface, "link"])
    addr_out = run_cmd(["ip", "-4", "-o", "addr", "show", iface])

    connected = "Connected to " in link_out
    ssid = ""
    bssid = ""
    freq = ""
    signal_dbm = None
    rx_bytes = 0
    tx_bytes = 0
    rx_bitrate = ""
    tx_bitrate = ""
    ip_addr = ""

    m_ip = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", addr_out)
    if m_ip:
        ip_addr = m_ip.group(1)

    for raw_line in link_out.splitlines():
        line = raw_line.strip()
        if line.startswith("Connected to "):
            bssid = line.split()[2]
        elif line.startswith("SSID:"):
            ssid = line[5:].strip()
        elif line.startswith("freq:"):
            freq = line[5:].strip()
        elif line.startswith("signal:"):
            m = re.search(r"(-?\d+)", line)
            if m:
                signal_dbm = int(m.group(1))
        elif line.startswith("RX:"):
            m = re.search(r"(\d+)\s+bytes", line)
            if m:
                rx_bytes = int(m.group(1))
        elif line.startswith("TX:"):
            m = re.search(r"(\d+)\s+bytes", line)
            if m:
                tx_bytes = int(m.group(1))
        elif line.startswith("rx bitrate:"):
            rx_bitrate = line.split(":", 1)[1].strip().split(" MCS")[0]
        elif line.startswith("tx bitrate:"):
            tx_bitrate = line.split(":", 1)[1].strip().split(" MCS")[0]

    return {
        "iface": iface,
        "connected": connected,
        "ssid": ssid or "Disconnected",
        "bssid": bssid,
        "ip": ip_addr or "—",
        "freq": freq,
        "signal_dbm": signal_dbm,
        "signal_quality": signal_quality(signal_dbm),
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "rx_bitrate": rx_bitrate,
        "tx_bitrate": tx_bitrate,
    }


def timer_worker() -> None:
    global _sleep_timer
    while True:
        time.sleep(1.0)
        now = time.time()
        due: list[tuple[str, str, str]] = []
        do_sleep = False
        with _state_lock:
            for mac, tinfo in list(_timers.items()):
                if now >= tinfo["expires_at"]:
                    due.append((mac, tinfo["action"], tinfo.get("ap_iface", "ap0")))
                    del _timers[mac]
            if _sleep_timer and now >= _sleep_timer["expires_at"]:
                _sleep_timer = None
                do_sleep = True

        for mac, action, ap_iface in due:
            set_mac_blocked(mac, ap_iface, block=(action == "block"))
        if do_sleep:
            run_priv(["systemctl", "suspend"], timeout=5.0)


def collect_snapshot() -> dict[str, Any]:
    now = time.time()
    ap = parse_create_ap_info()
    stations = parse_iw_stations(ap["ap_iface"]) if ap["running"] else {}
    neighbors = parse_neighbors(ap["ap_iface"]) if ap["running"] else {}
    upstream = parse_upstream(ap["upstream_iface"])
    prefs = load_device_prefs()
    can_ctrl = can_run_iptables()
    blocked_macs = get_blocked_macs(ap["ap_iface"]) if can_ctrl else set()

    all_macs = sorted(set(stations.keys()) | set(ap["leases"].keys()) | set(neighbors.keys()) | set(blocked_macs))
    devices: list[dict[str, Any]] = []

    total_down_bytes = 0
    total_up_bytes = 0
    total_down_bps = 0.0
    total_up_bps = 0.0
    online_count = 0

    with _state_lock:
        for mac in all_macs:
            st = stations.get(mac)
            lease = ap["leases"].get(mac, {})
            neigh = neighbors.get(mac, {})
            pref = prefs.get(mac, {})

            online = st is not None
            if online:
                online_count += 1

            client_down_bytes = st["tx_bytes"] if st else 0
            client_up_bytes = st["rx_bytes"] if st else 0
            total_down_bytes += client_down_bytes
            total_up_bytes += client_up_bytes

            down_bps = 0.0
            up_bps = 0.0
            prev = _prev_samples.get(mac)
            if st and prev:
                dt = now - prev["ts"]
                if 0.2 <= dt <= 30.0:
                    d_down = client_down_bytes - prev["down_bytes"]
                    d_up = client_up_bytes - prev["up_bytes"]
                    if d_down >= 0:
                        down_bps = d_down / dt
                    if d_up >= 0:
                        up_bps = d_up / dt

            if st:
                _prev_samples[mac] = {
                    "ts": now,
                    "down_bytes": float(client_down_bytes),
                    "up_bytes": float(client_up_bytes),
                }

            dev_hist = _device_history.setdefault(mac, [])
            dev_hist.append(
                {
                    "ts": int(now),
                    "down_bps": round(down_bps, 1),
                    "up_bps": round(up_bps, 1),
                }
            )
            if len(dev_hist) > MAX_HISTORY:
                del dev_hist[: len(dev_hist) - MAX_HISTORY]

            total_down_bps += down_bps
            total_up_bps += up_bps

            hostname = lease.get("hostname") or ""
            nickname = pref.get("nickname") or ""
            dev_type = pref.get("type") or guess_device_type(hostname, nickname)
            ip_addr = lease.get("ip") or neigh.get("ip") or "—"
            signal_dbm = st["signal_dbm"] if st else None

            tinfo = _timers.get(mac)
            timer_payload = None
            if tinfo:
                rem = max(0, int(round(tinfo["expires_at"] - now)))
                timer_payload = {
                    "action": tinfo["action"],
                    "expires_at": int(tinfo["expires_at"]),
                    "remaining_seconds": rem,
                    "target_time": tinfo.get("target_time", ""),
                }

            raw_act = list(_ip_activity.get(ip_addr, []))
            svc_map: dict[str, dict[str, Any]] = {}
            unique_domains: list[dict[str, Any]] = []
            seen_dom: set[str] = set()
            for item in raw_act:
                svc = item.get("service")
                if svc:
                    if svc not in svc_map:
                        svc_map[svc] = {"name": svc, "last_ts": item["ts"], "hits": 1}
                    else:
                        svc_map[svc]["hits"] += 1
                dom = item.get("domain", "")
                if dom and dom not in seen_dom:
                    seen_dom.add(dom)
                    unique_domains.append(item)

            service_summary = sorted(svc_map.values(), key=lambda x: -x["last_ts"])[:8]
            services_seen = [s["name"] for s in service_summary]

            devices.append(
                {
                    "mac": mac,
                    "ip": ip_addr,
                    "hostname": hostname or "Unknown Device",
                    "nickname": nickname,
                    "display_name": nickname or hostname or mac.upper(),
                    "note": pref.get("note", ""),
                    "type": dev_type,
                    "vendor": lookup_vendor(mac),
                    "is_private_mac": is_randomized_mac(mac),
                    "online": online,
                    "blocked": mac in blocked_macs,
                    "timer": timer_payload,
                    "neighbor_state": neigh.get("state", ""),
                    "signal_dbm": signal_dbm,
                    "signal_quality": signal_quality(signal_dbm),
                    "tx_bitrate": st["tx_bitrate"] if st else "",
                    "rx_bitrate": st["rx_bitrate"] if st else "",
                    "down_bytes": client_down_bytes,
                    "up_bytes": client_up_bytes,
                    "down_bps": round(down_bps, 1),
                    "up_bps": round(up_bps, 1),
                    "connected_seconds": st["connected_seconds"] if st else 0,
                    "inactive_ms": st["inactive_ms"] if st else 0,
                    "traffic_history": list(dev_hist),
                    "activity": {
                        "services": services_seen[:6],
                        "service_summary": service_summary,
                        "recent_domains": unique_domains[:12],
                    },
                }
            )

        devices.sort(key=lambda d: (not d["online"], -(d["down_bytes"] + d["up_bytes"]), d["ip"]))

        _history.append(
            {
                "ts": int(now),
                "down_bps": round(total_down_bps, 1),
                "up_bps": round(total_up_bps, 1),
                "online_count": online_count,
            }
        )
        if len(_history) > MAX_HISTORY:
            del _history[: len(_history) - MAX_HISTORY]

        history_copy = list(_history)
        sleep_payload = None
        if _sleep_timer:
            rem_s = max(0, int(round(_sleep_timer["expires_at"] - now)))
            sleep_payload = {
                "expires_at": int(_sleep_timer["expires_at"]),
                "remaining_seconds": rem_s,
                "target_time": _sleep_timer["target_time"],
            }

    return {
        "timestamp": int(now),
        "can_control": can_ctrl,
        "can_sniff": os.geteuid() == 0,
        "sleep_timer": sleep_payload,
        "hotspot": {
            "running": ap["running"],
            "ssid": ap["ssid"],
            "channel": ap["channel"],
            "gateway": ap["gateway"],
            "ap_iface": ap["ap_iface"],
            "pid": ap["pid"],
        },
        "upstream": upstream,
        "summary": {
            "online_count": online_count,
            "known_count": len(devices),
            "blocked_count": len(blocked_macs),
            "total_down_bytes": total_down_bytes,
            "total_up_bytes": total_up_bytes,
            "total_down_bps": round(total_down_bps, 1),
            "total_up_bps": round(total_up_bps, 1),
        },
        "devices": devices,
        "history": history_copy,
    }


def compute_next_clock_timestamp(hhmm: str) -> tuple[float, str] | None:
    m = re.match(r"^(\d{2}):(\d{2})$", hhmm.strip())
    if not m:
        return None
    hour, minute = int(m.group(1)), int(m.group(2))
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        return None
    now_dt = datetime.datetime.now()
    target_dt = now_dt.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target_dt <= now_dt:
        target_dt += datetime.timedelta(days=1)
    return target_dt.timestamp(), target_dt.strftime("%H:%M")


def load_hotspot_config() -> dict[str, Any]:
    defaults = {
        "ssid": "home",
        "password": "",
        "channel": "10",
        "gateway": "192.168.77.1",
        "upstream_iface": "wlo1",
    }
    if HOTSPOT_FILE.exists():
        try:
            data = json.loads(HOTSPOT_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                defaults.update(data)
        except Exception:
            pass
    if not defaults["password"]:
        for d in find_create_ap_dirs():
            try:
                hp = d / "hostapd.conf"
                if hp.exists():
                    for line in hp.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if line.startswith("wpa_passphrase="):
                            defaults["password"] = line.split("=", 1)[1].strip()
                            break
            except OSError:
                pass
            if defaults["password"]:
                break
    return defaults


def save_hotspot_config(cfg: dict[str, Any]) -> None:
    HOTSPOT_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    try:
        os.chmod(HOTSPOT_FILE, 0o600)
    except OSError:
        pass


def list_wifi_networks(rescan: bool = False) -> list[dict[str, Any]]:
    cmd = ["nmcli", "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"]
    if rescan:
        cmd.extend(["--rescan", "yes"])
    out = run_cmd(cmd, timeout=6.0)
    seen: dict[str, dict[str, Any]] = {}
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) < 4:
            continue
        in_use = parts[0].strip() == "*"
        ssid = parts[1].strip()
        if not ssid:
            continue
        sig = int(parts[2]) if parts[2].strip().isdigit() else 0
        sec = parts[3].strip() or "Open"
        prev = seen.get(ssid)
        if not prev or in_use or sig > prev["signal"]:
            seen[ssid] = {"ssid": ssid, "in_use": in_use, "signal": sig, "security": sec}
    return sorted(seen.values(), key=lambda x: (not x["in_use"], -x["signal"], x["ssid"]))


def stop_hotspot(ap_iface: str) -> tuple[bool, str]:
    ok, msg = run_priv(["create_ap", "--stop", ap_iface], timeout=8.0)
    time.sleep(1.2)
    return ok, msg


def tune_network_latency(ap_iface: str, upstream_iface: str) -> dict[str, bool]:
    """Disable Wi-Fi power saving and enable fq_codel anti-bufferbloat."""
    res = {"power_save_off": False, "fq_codel": False}
    if os.geteuid() != 0:
        return res
    ok1, _ = run_priv(["iw", "dev", upstream_iface, "set", "power_save", "off"])
    ok2, _ = run_priv(["iw", "dev", ap_iface, "set", "power_save", "off"])
    res["power_save_off"] = ok1 or ok2

    ok3, _ = run_priv(["tc", "qdisc", "replace", "dev", upstream_iface, "root", "fq_codel"])
    ok4, _ = run_priv(["tc", "qdisc", "replace", "dev", ap_iface, "root", "fq_codel"])
    res["fq_codel"] = ok3 or ok4
    return res


def get_iface_channel(iface: str) -> str | None:
    out = run_cmd(["iw", "dev", iface, "info"])
    m = re.search(r"channel\s+(\d+)", out)
    return m.group(1) if m else None


def apply_hotspot_config(ssid: str, password: str, channel: str, gateway: str, upstream_iface: str) -> tuple[bool, str]:
    if os.geteuid() != 0:
        return False, "Root privileges required. Start server with sudo."
    ap = parse_create_ap_info()
    if ap["running"]:
        stop_hotspot(ap["ap_iface"])

    # Match upstream radio channel if wlo1 is already associated so hostapd never hits a channel mismatch
    actual_chan = get_iface_channel(upstream_iface) or str(channel)

    log_path = Path("/tmp/wifi-manager-create_ap.log")
    cmd = [
        "create_ap",
        "--ieee80211n",
        "--ht_capab", "[SHORT-GI-20]",
        "-g", gateway,
        upstream_iface,
        upstream_iface,
        ssid,
    ]
    if password:
        cmd.append(password)
    cmd.extend(["-c", str(actual_chan)])

    try:
        with open(log_path, "ab") as lf:
            proc = subprocess.Popen(
                cmd,
                stdout=lf,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
    except Exception as exc:
        return False, str(exc)

    # Wait briefly for ap interface to come up, or detect early exit
    for _ in range(12):
        time.sleep(0.5)
        if proc.poll() is not None:
            return False, "Hotspot failed to start (check /tmp/wifi-manager-create_ap.log)"
        info = parse_create_ap_info()
        if info["running"]:
            tune_network_latency(info["ap_iface"], upstream_iface)
            return True, f"Hotspot started on Ch {actual_chan} (802.11n + Low-Latency)"
    return True, f"Hotspot starting on Ch {actual_chan}…"


class WifiManagerHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def read_json(self) -> dict[str, Any] | None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/status":
            self.send_json(collect_snapshot())
            return
        if parsed.path == "/api/wifi/networks":
            rescan = "rescan=1" in (parsed.query or "")
            self.send_json({"networks": list_wifi_networks(rescan=rescan)})
            return
        if parsed.path == "/":
            self.path = "/index.html"
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        body = self.read_json()
        if body is None:
            self.send_json({"error": "Invalid JSON"}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/sleep":
            global _sleep_timer
            action = str(body.get("action", "set")).strip()
            if action == "cancel":
                with _state_lock:
                    _sleep_timer = None
                self.send_json({"ok": True, "sleep_timer": None})
                return
            at_time = str(body.get("at_time", "")).strip()
            parsed_time = compute_next_clock_timestamp(at_time)
            if parsed_time is None:
                self.send_json({"error": "Invalid clock time (use HH:MM)"}, status=HTTPStatus.BAD_REQUEST)
                return
            expires_at, target_label = parsed_time
            with _state_lock:
                _sleep_timer = {"expires_at": expires_at, "target_time": target_label}
            self.send_json({"ok": True, "target_time": target_label, "expires_at": int(expires_at)})
            return

        if parsed.path == "/api/hotspot/apply":
            ssid = str(body.get("ssid", "")).strip()[:32]
            password = str(body.get("password", ""))
            channel = str(body.get("channel", "10")).strip()
            gateway = str(body.get("gateway", "192.168.77.1")).strip()
            upstream_iface = str(body.get("upstream_iface", "wlo1")).strip() or "wlo1"

            if not ssid:
                self.send_json({"error": "Hotspot name (SSID) is required"}, status=HTTPStatus.BAD_REQUEST)
                return
            if password and len(password) < 8:
                self.send_json({"error": "WPA2 password must be at least 8 characters"}, status=HTTPStatus.BAD_REQUEST)
                return
            if not channel.isdigit() or not (1 <= int(channel) <= 13):
                self.send_json({"error": "Channel must be between 1 and 13"}, status=HTTPStatus.BAD_REQUEST)
                return
            if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gateway):
                self.send_json({"error": "Invalid gateway IP"}, status=HTTPStatus.BAD_REQUEST)
                return

            saved = load_hotspot_config()
            final_pw = password if password else saved.get("password", "")
            if not final_pw:
                self.send_json({"error": "Enter a password (min 8 characters)"}, status=HTTPStatus.BAD_REQUEST)
                return

            cfg = {
                "ssid": ssid,
                "password": final_pw,
                "channel": channel,
                "gateway": gateway,
                "upstream_iface": upstream_iface,
            }
            save_hotspot_config(cfg)
            ok, msg = apply_hotspot_config(ssid, final_pw, channel, gateway, upstream_iface)
            if not ok:
                self.send_json({"ok": False, "error": msg}, status=HTTPStatus.FORBIDDEN)
                return
            self.send_json({"ok": True, "message": msg})
            return

        if parsed.path == "/api/hotspot/stop":
            ap = parse_create_ap_info()
            ok, msg = stop_hotspot(ap["ap_iface"])
            if not ok:
                self.send_json({"ok": False, "error": msg or "Permission denied"}, status=HTTPStatus.FORBIDDEN)
                return
            self.send_json({"ok": True, "message": "Hotspot stopped"})
            return

        if parsed.path == "/api/wifi/connect":
            ssid = str(body.get("ssid", "")).strip()
            password = str(body.get("password", ""))
            iface = str(body.get("iface", "wlo1")).strip() or "wlo1"
            if not ssid:
                self.send_json({"error": "Wi-Fi SSID is required"}, status=HTTPStatus.BAD_REQUEST)
                return
            cmd = ["nmcli", "dev", "wifi", "connect", ssid, "ifname", iface]
            if password:
                cmd.extend(["password", password])
            ok, msg = run_priv(cmd, timeout=15.0)
            if not ok:
                self.send_json({"ok": False, "error": msg or "Failed to connect"}, status=HTTPStatus.BAD_REQUEST)
                return
            self.send_json({"ok": True, "message": f"Connected to {ssid}"})
            return

        mac = str(body.get("mac", "")).strip().lower()
        if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
            self.send_json({"error": "Invalid MAC address"}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/device":
            with _state_lock:
                prefs = load_device_prefs()
                entry = prefs.get(mac, {})
                if "nickname" in body:
                    entry["nickname"] = str(body["nickname"]).strip()[:40]
                if "type" in body and body["type"] in ("phone", "laptop", "tv", "tablet", "device"):
                    entry["type"] = body["type"]
                if "note" in body:
                    entry["note"] = str(body["note"]).strip()[:120]
                prefs[mac] = entry
                save_device_prefs(prefs)

            self.send_json({"ok": True, "mac": mac, "prefs": entry})
            return

        if parsed.path == "/api/device/block":
            block = bool(body.get("block", True))
            ap = parse_create_ap_info()
            ok, msg = set_mac_blocked(mac, ap["ap_iface"], block=block)
            if not ok:
                self.send_json(
                    {"ok": False, "error": msg or "Permission denied. Run server with sudo to block/unblock devices."},
                    status=HTTPStatus.FORBIDDEN,
                )
                return
            with _state_lock:
                _timers.pop(mac, None)
            self.send_json({"ok": True, "mac": mac, "blocked": block, "message": msg})
            return

        if parsed.path == "/api/device/timer":
            mode = str(body.get("mode", "")).strip()
            ap = parse_create_ap_info()

            if mode == "cancel":
                with _state_lock:
                    _timers.pop(mac, None)
                self.send_json({"ok": True, "mac": mac, "timer": None})
                return

            if mode == "block_in":
                ok, msg = set_mac_blocked(mac, ap["ap_iface"], block=False)
                action = "block"
            elif mode == "unblock_in":
                ok, msg = set_mac_blocked(mac, ap["ap_iface"], block=True)
                action = "unblock"
            else:
                self.send_json({"error": "Invalid timer mode"}, status=HTTPStatus.BAD_REQUEST)
                return

            if not ok:
                self.send_json(
                    {"ok": False, "error": msg or "Permission denied. Run server with sudo to use timers."},
                    status=HTTPStatus.FORBIDDEN,
                )
                return

            at_time = str(body.get("at_time", "")).strip()
            target_label = ""
            if at_time:
                parsed_time = compute_next_clock_timestamp(at_time)
                if parsed_time is None:
                    self.send_json({"error": "Invalid clock time (use HH:MM)"}, status=HTTPStatus.BAD_REQUEST)
                    return
                expires_at, target_label = parsed_time
            else:
                try:
                    minutes = float(body.get("minutes", 0))
                except (TypeError, ValueError):
                    minutes = 0
                if minutes <= 0 or minutes > 1440:
                    self.send_json({"error": "Minutes must be between 1 and 1440"}, status=HTTPStatus.BAD_REQUEST)
                    return
                expires_at = time.time() + (minutes * 60.0)
                target_label = datetime.datetime.fromtimestamp(expires_at).strftime("%H:%M")

            with _state_lock:
                _timers[mac] = {
                    "action": action,
                    "expires_at": expires_at,
                    "ap_iface": ap["ap_iface"],
                    "target_time": target_label,
                }

            self.send_json({"ok": True, "mac": mac, "action": action, "expires_at": int(expires_at), "target_time": target_label})
            return

        self.send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


def main() -> None:
    ap = parse_create_ap_info()
    if os.geteuid() == 0 and ap["running"]:
        tune_network_latency(ap["ap_iface"], ap["upstream_iface"])
    threading.Thread(target=timer_worker, daemon=True).start()
    threading.Thread(target=activity_sniffer_worker, daemon=True).start()
    server = ThreadingHTTPServer((DEFAULT_HOST, DEFAULT_PORT), WifiManagerHandler)
    print(f"Home Wi-Fi Manager running at http://localhost:{DEFAULT_PORT}")
    print(f"Also reachable on hotspot at http://192.168.77.1:{DEFAULT_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.shutdown()


if __name__ == "__main__":
    main()
