#!/usr/bin/env python3
"""Device registry + per-device policy, persisted to data/devices.json.

Every AP that fetches config or opens a nextunnel stream is tracked by
MAC (lowercase). Two policy switches per device decide how the mock
treats it:

- serve_config:     whether /config/node returns a config (true) or 404s
                    (false -> the AP keeps its current config).
- accept_nextunnel: whether nextunnel streams are served and telemetry
                    is collected.

Unknown devices default to observe-only: accept_nextunnel=True,
serve_config=False. Policies and the optional alias are persisted;
runtime fields (ip, build, tunnel state, ...) are not.

The optional per-device config IP allowlist restricts which source IPs
may fetch this device's config from /config/node; empty list = allow
from anywhere (default). Fetches from other IPs still get recorded (so
they can be accepted from the UI) but receive the same 404 as a policy
denial.
"""

import ipaddress
import json
import os
import re
import threading
import time


ONLINE_GRACE_SECONDS = 300


def norm_mac(mac) -> str:
    """Return a canonical colon-separated MAC; empty means ``unknown``."""
    value = (mac or "").strip().lower()
    if not value or value == "unknown":
        return "unknown"
    compact = re.sub(r"[:.-]", "", value)
    if not re.fullmatch(r"[0-9a-f]{12}", compact):
        raise ValueError(f"bad device id: {value!r}")
    return ":".join(compact[i:i + 2] for i in range(0, 12, 2))


def validate_ip_list(entries):
    """Validate allowlist entries (plain IPs or CIDRs) -> cleaned list."""
    out = []
    for e in entries or []:
        e = str(e).strip()
        if not e:
            continue
        try:
            ipaddress.ip_network(e, strict=False)
        except ValueError:
            raise ValueError(f"bad IP/CIDR entry: {e!r}")
        out.append(e)
    return out


def _ip_in(ip_str, entries):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n
               for n in (ipaddress.ip_network(e, strict=False)
                         for e in entries))


class DeviceManager:
    def __init__(self, db_path=None):
        self._lock = threading.RLock()
        self._devices = {}   # mac -> runtime record (includes policy)
        self._db_path = db_path
        if db_path:
            self._load_db()

    # -- persistence ------------------------------------------------------

    def _load_db(self):
        try:
            with open(self._db_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (FileNotFoundError, ValueError):
            return
        for mac, saved in (data.get("devices") or {}).items():
            try:
                mac = norm_mac(mac)
            except ValueError:
                continue
            d = self._ensure(mac)
            d["alias"] = str(saved.get("alias", ""))
            serve = saved.get("serve_config", False)
            accept = saved.get("accept_nextunnel", True)
            d["serve_config"] = serve if isinstance(serve, bool) else False
            d["accept_nextunnel"] = accept if isinstance(accept, bool) else True
            d["first_seen"] = saved.get("first_seen", "")
            try:
                d["ip_allowlist"] = validate_ip_list(
                    saved.get("ip_allowlist") or [])
            except ValueError:
                d["ip_allowlist"] = []

    def _save_db(self):
        if not self._db_path:
            return
        data = {"devices": {}}
        for mac, d in self._devices.items():
            if mac == "unknown":
                continue
            data["devices"][mac] = {
                "alias": d["alias"],
                "serve_config": d["serve_config"],
                "accept_nextunnel": d["accept_nextunnel"],
                "first_seen": d["first_seen"],
                "ip_allowlist": d["ip_allowlist"],
            }
        tmp = self._db_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._db_path)

    # -- records ----------------------------------------------------------

    def _ensure(self, mac):
        if mac not in self._devices:
            self._devices[mac] = {
                "mac": mac,
                "alias": "",
                "serve_config": False,        # default: observe-only
                "accept_nextunnel": True,
                "ip_allowlist": [],
                "ip": "",
                "build": "",
                "board": "",
                "reason": "",
                "first_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
                "last_seen": "",
                "_last_activity_at": 0.0,
                "fetch_count": 0,
                "config_denied_count": 0,
                "nextunnel_connected_at": None,
            }
        return self._devices[mac]

    def record_fetch(self, ip, params):
        mac = norm_mac(params.get("mac"))
        with self._lock:
            d = self._ensure(mac)
            d.update({
                "ip": ip,
                "build": params.get("build", ""),
                "board": params.get("board", ""),
                "reason": params.get("reason", ""),
                "last_seen": time.strftime("%H:%M:%S"),
                "_last_activity_at": time.monotonic(),
                "fetch_count": d["fetch_count"] + 1,
            })
            self._save_db()
            return dict(d)

    def record_config_denied(self, mac):
        mac = norm_mac(mac)
        with self._lock:
            d = self._ensure(mac)
            d["config_denied_count"] += 1
            return dict(d)

    def record_nextunnel_connect(self, mac, metadata=None, ip=""):
        mac = norm_mac(mac)
        with self._lock:
            d = self._ensure(mac)
            d["nextunnel_connected_at"] = time.strftime("%H:%M:%S")
            d["_last_activity_at"] = time.monotonic()
            if ip:
                d["ip"] = ip
            self._save_db()
            return dict(d)

    def record_nextunnel_disconnect(self, mac):
        mac = norm_mac(mac)
        with self._lock:
            d = self._ensure(mac)
            d["nextunnel_connected_at"] = None
            d["_last_activity_at"] = time.monotonic()
            return dict(d)

    # -- policy -----------------------------------------------------------

    def get_policy(self, mac):
        mac = norm_mac(mac)
        with self._lock:
            d = self._ensure(mac)
            return {"serve_config": d["serve_config"],
                    "accept_nextunnel": d["accept_nextunnel"]}

    def set_policy(self, mac, serve_config=None, accept_nextunnel=None,
                   alias=None):
        mac = norm_mac(mac)
        with self._lock:
            d = self._ensure(mac)
            if serve_config is not None:
                if not isinstance(serve_config, bool):
                    raise ValueError("serve_config must be a boolean")
                d["serve_config"] = serve_config
            if accept_nextunnel is not None:
                if not isinstance(accept_nextunnel, bool):
                    raise ValueError("accept_nextunnel must be a boolean")
                d["accept_nextunnel"] = accept_nextunnel
            if alias is not None:
                d["alias"] = str(alias)
            self._save_db()
            return dict(d)

    # -- per-device config IP allowlist -------------------------------------

    def set_ip_allowlist(self, mac, entries):
        """Replace a device's allowlist. Raises ValueError on bad input."""
        mac = norm_mac(mac)
        if isinstance(entries, str):
            entries = entries.replace(",", " ").split()
        entries = validate_ip_list(entries)
        with self._lock:
            d = self._ensure(mac)
            d["ip_allowlist"] = entries
            self._save_db()
            return list(entries)

    def config_ip_allowed(self, mac, ip_str):
        """Empty per-device allowlist = allowed from anywhere (default)."""
        mac = norm_mac(mac)
        with self._lock:
            entries = list(self._ensure(mac)["ip_allowlist"])
        if not entries:
            return True
        return _ip_in(ip_str, entries)

    def remove(self, mac):
        """Delete a device from the registry (returns True if it existed)."""
        mac = norm_mac(mac)
        with self._lock:
            existed = mac in self._devices
            self._devices.pop(mac, None)
            self._save_db()
            return existed

    # -- lookups ----------------------------------------------------------

    def ip_to_mac(self, ip):
        """Map a syslog source IP to a known device MAC ('' if unknown)."""
        with self._lock:
            for mac, d in self._devices.items():
                if mac != "unknown" and d.get("ip") == ip:
                    return mac
        return ""

    def find(self, mac):
        """Return an existing device without creating a registry entry."""
        mac = norm_mac(mac)
        with self._lock:
            device = self._devices.get(mac)
            return dict(device) if device else None

    def get(self, mac):
        mac = norm_mac(mac)
        with self._lock:
            return dict(self._ensure(mac))

    def list(self):
        now = time.monotonic()
        with self._lock:
            out = []
            for device in self._devices.values():
                if device["mac"] == "unknown":
                    continue
                item = dict(device)
                last_activity = item.pop("_last_activity_at", 0.0)
                item["online"] = bool(
                    item["nextunnel_connected_at"] or
                    (last_activity and
                     now - last_activity <= ONLINE_GRACE_SECONDS))
                out.append(item)
            return out
