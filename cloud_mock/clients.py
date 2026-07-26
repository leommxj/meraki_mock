#!/usr/bin/env python3
"""Current wireless client tracker for the mock cloud.

Periodically pulls every connected AP's Click tables through the overlay
tunnel and merges them into a per-device, per-client view:

- `client_ip_table/dump_xml`        : ip, hostname, vap, port, 802.11 caps
- `association_table/cur_assoc_list_xml` : live associations (band/chan)
- `rssi_tracker/list`               : per-MAC latest RSSI

All traffic goes via the overlay dataplane; failures are logged, never
fatal to other mock components or other devices.
"""

import threading
import xml.etree.ElementTree as ET

from telemetry import http_unchunk


def _parse_client_dump(text):
    """client_ip_table/dump_xml -> {mac: {ip, hostname, vap, port, caps}}"""
    out = {}
    try:
        start = text.find("<clients>")
        if start < 0:
            return out
        root = ET.fromstring(text[start:])
        for c in root.iter("client"):
            mac = c.get("mac") or c.get("id")
            if not mac:
                continue
            caps = []
            for k, label in (("cap_11n", "n"), ("cap_11ac", "ac"),
                             ("cap_11ax", "ax")):
                if c.get(k) == "true":
                    w = c.get(k + "_w")
                    caps.append(label + (f"/{w}" if w else ""))
            out[mac] = {
                "ip": c.get("seen_ip", ""),
                "hostname": c.get("dhcp_hostname", ""),
                "vap": c.get("vap", ""),
                "port": c.get("port", ""),
                "caps": " ".join(caps),
            }
    except Exception:
        pass
    return out


def _parse_assoc_list(text):
    """association_table/cur_assoc_list_xml -> {mac: {band, chan, assoc_time}}"""
    out = {}
    try:
        start = text.find("<assoc_list>")
        if start < 0:
            return out
        root = ET.fromstring(text[start:])
        for e in root.iter("e"):
            mac = e.get("mac")
            if not mac:
                continue
            out[mac] = {
                "band": e.get("band", ""),
                "chan": e.get("chan", ""),
                "vap": e.get("vap", ""),
                "assoc_time": e.get("assoc_time", ""),
                "auth": e.get("completed_auth", ""),
            }
    except Exception:
        pass
    return out


def _parse_rssi_table(text):
    """rssi_tracker/list -> {mac: {rssi, band, chan}} (freshest row wins).

    The table has one row per (mac, channel, radio): the monitor radio
    also overhears clients' probe requests on foreign channels. Keep the
    row with the smallest latest_record (seconds since last heard).
    """
    out = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) < 11 or ":" not in p[0]:
            continue
        # columns: mac band channel radio is_legitimate num_record count
        #          first_rssi first_record latest_rssi latest_record
        try:
            age = float(p[10])
        except ValueError:
            continue
        cur = out.get(p[0])
        if cur is not None and cur[0] <= age:
            continue
        out[p[0]] = (age, {"rssi": p[9], "band": p[1], "chan": p[2]})
    return {mac: v[1] for mac, v in out.items()}


class ClientsTracker:
    def __init__(self, sessions, interval=30.0, log=None):
        self._sessions = sessions    # SessionManager
        self.interval = interval
        self._log = log or (lambda s: None)
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
        self._clients = {}           # ap_mac -> {client_mac: {...}}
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
                    self._log(f"clients poll error ({sess.mac}): {exc}")

    @staticmethod
    def _get(sess, handler):
        body = sess.dp.http_get(f"/click_read?handler={handler}",
                                sess.peer_addr, timeout=15)
        return http_unchunk(body) if body else ""

    def poll_device(self, sess):
        if not sess.dp or not sess.peer_addr:
            return
        dump = _parse_client_dump(self._get(sess, "client_ip_table/dump_xml"))
        assoc = _parse_assoc_list(
            self._get(sess, "association_table/cur_assoc_list_xml"))
        rssi = _parse_rssi_table(self._get(sess, "rssi_tracker/list"))
        self.stats["polls"] += 1
        merged = {}
        for mac, d in dump.items():
            c = dict(d)
            c.update(rssi.get(mac, {}))
            c.update(assoc.get(mac, {}))  # assoc is authoritative (band/chan)
            merged[mac] = c
        for mac, a in assoc.items():
            if mac not in merged:
                c = dict(rssi.get(mac, {}))
                c.update(a)
                merged[mac] = c
        with self._lock:
            self._clients[sess.mac] = merged

    def list(self, mac=None):
        with self._lock:
            if mac:
                return [{"mac": m, **c}
                        for m, c in sorted(self._clients.get(mac, {}).items())]
            out = []
            for ap, clients in sorted(self._clients.items()):
                for m, c in sorted(clients.items()):
                    out.append({"ap_mac": ap, "mac": m, **c})
            return out

    def status(self, mac=None):
        with self._lock:
            if mac:
                return {"clients": len(self._clients.get(mac, {})),
                        **self.stats}
            counts = {ap: len(c) for ap, c in self._clients.items()}
            return {"per_device": counts, **self.stats}
