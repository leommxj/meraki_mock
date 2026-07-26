#!/usr/bin/env python3
"""WIDS telemetry: pulls every connected AP's Click WIDS trackers through
the overlay tunnel and merges them into dashboard-style views.

Data sources (all via `/click_read` on the AP's evhttpd):
- `mon1_decap/proberesp_tracker/list` : nearby APs (rogue AP candidates)
- `mon1_decap/probereq_tracker/list`  : nearby probing devices
- `mon1_decap/promisc_client_tracker/list` : unassociated/rogue clients

Failures are logged, never fatal to the rest of the mock or other devices.
"""

import threading

from telemetry import http_unchunk

TRACKERS = {
    "rogue_aps": "mon1_decap/proberesp_tracker/list",
    "probing_devices": "mon1_decap/probereq_tracker/list",
    "rogue_clients": "mon1_decap/promisc_client_tracker/list",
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


class WidsTracker:
    def __init__(self, sessions, interval=60.0, log=None):
        self._sessions = sessions    # SessionManager
        self.interval = interval
        self._log = log or (lambda s: None)
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._data = {}              # ap_mac -> {name: [rows]}
        self.stats = {"polls": 0, "errors": 0}

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.wait(self.interval):
            for sess in self._sessions.active():
                try:
                    self.poll_device(sess)
                except Exception as exc:
                    self.stats["errors"] += 1
                    self._log(f"wids poll error ({sess.mac}): {exc}")

    @staticmethod
    def _get(sess, handler):
        body = sess.dp.http_get(f"/click_read?handler={handler}",
                                sess.peer_addr, timeout=15)
        return http_unchunk(body) if body else ""

    def poll_device(self, sess):
        if not sess.dp or not sess.peer_addr:
            return
        data = {}
        for name, handler in TRACKERS.items():
            data[name] = _parse_table(self._get(sess, handler))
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
