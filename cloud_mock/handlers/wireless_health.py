#!/usr/bin/env python3
"""Wireless health poller (Dashboard "Wireless > Health" equivalent).

Pulls the AP's association_table health views via `/click_read`:

- `time_to_arp` / `time_to_dhcp` / `time_to_dns` : per-client seconds
  spent in each post-association stage (big values = struggling client)
- `current_alerts`    : clients with active alerts ("NO DHCP ack", ...)
- `clients_alerting`  : count of alerting clients

MACs are normalized to lowercase to join with the clients tracker.
"""

import re

from . import CLICK
from .base import BasePoller

_TIMING_RE = re.compile(
    r"^([0-9A-Fa-f:]{17})\s+\d+\s+\d+\s+([0-9.]+)\s*$")
_ALERT_RE = re.compile(
    r"^([0-9A-Fa-f:]{17})\s+\d+\s+(\d+)\s+\d+\s+\d+\s+"
    r"type='([^']*)'\s+associated='([^']*)'")


def _parse_timing(text):
    """time_to_* table -> {mac: seconds (float)}."""
    out = {}
    for line in text.splitlines():
        m = _TIMING_RE.match(line.strip())
        if m:
            try:
                out[m.group(1).lower()] = round(float(m.group(2)), 3)
            except ValueError:
                pass
    return out


def _parse_alerts(text):
    """current_alerts table -> [{mac, vap, type, associated}]."""
    out = []
    for line in text.splitlines():
        m = _ALERT_RE.search(line.strip())
        if m:
            out.append({"mac": m.group(1).lower(), "vap": m.group(2),
                        "type": m.group(3), "associated": m.group(4)})
    return out


class WirelessHealthPoller(BasePoller):
    NAME = "wireless_health"

    def __init__(self, sessions, interval=30.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> {"clients": {...}, ...}

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        arp = _parse_timing(self._click(sess, CLICK["time_to_arp"]))
        dhcp = _parse_timing(self._click(sess, CLICK["time_to_dhcp"]))
        dns = _parse_timing(self._click(sess, CLICK["time_to_dns"]))
        alerts = _parse_alerts(self._click(sess, CLICK["cur_alerts"]))
        alerting_raw = self._click(sess, CLICK["clients_alerting"]).strip()
        try:
            alerting = int(alerting_raw)
        except ValueError:
            alerting = None
        clients = {}
        for mac in set(arp) | set(dhcp) | set(dns):
            clients[mac] = {"time_to_arp": arp.get(mac),
                            "time_to_dhcp": dhcp.get(mac),
                            "time_to_dns": dns.get(mac)}
        with self._lock:
            self._data[sess.mac] = {
                "clients": clients,
                "alerts": alerts,
                "clients_alerting": alerting,
            }
            self.stats["polls"] += 1

    def list(self, mac=None):
        """-> {"clients": [rows], "alerts": [rows], "clients_alerting": n}."""
        with self._lock:
            macs = [mac] if mac else sorted(self._data)
            clients, alerts, alerting = [], [], 0
            for ap in macs:
                d = self._data.get(ap, {})
                for m, t in sorted(d.get("clients", {}).items()):
                    clients.append({"ap": ap, "mac": m, **t})
                for a in d.get("alerts", []):
                    alerts.append({"ap": ap, **a})
                if d.get("clients_alerting"):
                    alerting += d["clients_alerting"]
            return {"clients": clients, "alerts": alerts,
                    "clients_alerting": alerting}

    def status(self, mac=None):
        with self._lock:
            return {"devices": len(self._data), **self.stats}
