#!/usr/bin/env python3
"""BLE beacon tracker (Dashboard "Wireless > Bluetooth clients" equiv).

Pulls the AP's BLE scan tables via `/click_read`:

- `ble_probe_tracker/list_ibeacon_xml`
- `ble_probe_tracker/list_eddystone_xml`

Attributes vary per beacon type (uuid/major/minor/namespace/...), so
rows keep the full attribute dict; the UI renders columns dynamically.
Empty tables are normal when no BLE beacons are around.
"""

import xml.etree.ElementTree as ET

from . import CLICK
from .base import BasePoller


def _parse_ble_xml(text, btype):
    """<ble_probe_tracker_table> children -> [{type, ...attributes}]."""
    out = []
    start = text.find("<ble_probe_tracker_table>")
    if start < 0:
        return out
    try:
        root = ET.fromstring(text[start:])
        for el in root:
            out.append({"type": btype, **el.attrib})
    except Exception:
        pass
    return out


class BleTracker(BasePoller):
    NAME = "ble"

    def __init__(self, sessions, interval=60.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> [rows]

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        rows = _parse_ble_xml(
            self._click(sess, CLICK["ble_ibeacon"]), "ibeacon")
        rows += _parse_ble_xml(
            self._click(sess, CLICK["ble_eddystone"]), "eddystone")
        with self._lock:
            self._data[sess.mac] = rows
            self.stats["polls"] += 1

    def list(self, mac=None):
        with self._lock:
            if mac:
                return list(self._data.get(mac, []))
            out = []
            for ap, rows in sorted(self._data.items()):
                for r in rows:
                    out.append({"ap": ap, **r})
            return out

    def status(self, mac=None):
        with self._lock:
            return {"devices": len(self._data), **self.stats}
