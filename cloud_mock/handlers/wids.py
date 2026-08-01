#!/usr/bin/env python3
"""WIDS telemetry: pulls every connected AP's Click WIDS trackers through
the overlay tunnel and merges them into dashboard-style views.

Data sources (all via `/click_read` on the AP's evhttpd, both client
radios mon0 = 2.4 GHz and mon1 = 5 GHz):
- `proberesp_tracker/list`    : nearby APs (the passive airspace view —
                                Meraki's own AirMarshal pipeline source)
- `probereq_tracker/list`     : nearby probing devices
- `promisc_client_tracker/list` : unassociated/rogue clients

Failures are logged, never fatal to the rest of the mock or other devices.
"""

from . import RADIOS
from .base import BasePoller

TRACKERS = {
    "rogue_aps": "mon{n}_decap/proberesp_tracker/list",
    "probing_devices": "mon{n}_decap/probereq_tracker/list",
    "rogue_clients": "mon{n}_decap/promisc_client_tracker/list",
}


def _parse_table(text):
    """Whitespace table with header line -> list of row dicts (best effort).

    A column named "ssid" may contain spaces; it is reassembled from the
    tokens between the fields before it and the trailing fields after it.
    """
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 2:
        return []
    header = lines[0].split()
    ssid_idx = header.index("ssid") if "ssid" in header else None
    rows = []
    for line in lines[1:]:
        p = line.split()
        row = {}
        # Junk lines (e.g. a stray "0" terminal chunk leaking through
        # http_unchunk) can't be a data row: skip rather than mis-parse.
        if ssid_idx is not None and len(p) < len(header) - 1:
            continue
        if ssid_idx is None and len(p) < 2:
            continue
        # len(p) == len(header)-1: hidden/broadcast SSID -> empty column;
        # the tail math below then yields ssid="" and keeps the trailing
        # fields aligned (no mis-mapping like ssid="false").
        if ssid_idx is not None and len(p) >= len(header) - 1:
            for i, h in enumerate(header[:ssid_idx]):
                row[h] = p[i]
            tail = len(header) - ssid_idx - 1  # fields after ssid
            row["ssid"] = " ".join(p[ssid_idx:len(p) - tail])
            for j, h in enumerate(header[ssid_idx + 1:]):
                row[h] = p[len(p) - tail + j]
        else:
            for i, h in enumerate(header):
                row[h] = p[i] if i < len(p) else ""
        rows.append(row)
    return rows


class WidsTracker(BasePoller):
    NAME = "wids"

    def __init__(self, sessions, interval=60.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> {name: [rows]}

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        data = {}
        for name, handler in TRACKERS.items():
            rows = []
            for n in RADIOS:
                rows += _parse_table(
                    self._click(sess, handler.format(n=n)))
            data[name] = rows
        with self._lock:
            self._data[sess.mac] = data
            self.stats["polls"] += 1

    def list(self, mac=None):
        with self._lock:
            if mac:
                return {k: list(v)
                        for k, v in self._data.get(mac, {}).items()}
            out = {k: [] for k in TRACKERS}
            for ap, tables in sorted(self._data.items()):
                for name, rows in tables.items():
                    for row in rows:
                        out[name].append({"ap_mac": ap, **row})
            return out

    def status(self, mac=None):
        with self._lock:
            if mac:
                counts = {k: len(v)
                          for k, v in self._data.get(mac, {}).items()}
            else:
                counts = {k: 0 for k in TRACKERS}
                for tables in self._data.values():
                    for name, rows in tables.items():
                        counts[name] = counts.get(name, 0) + len(rows)
            return {**counts, **self.stats}
