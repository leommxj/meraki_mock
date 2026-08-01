#!/usr/bin/env python3
"""RF environment poller (Dashboard "RF spectrum" equivalent).

Per client-serving radio (mon0 = 2.4 GHz, mon1 = 5 GHz) pulls the
driver-measured per-channel utilization table via `/read_file`:

- `/proc/net/madwifi/monN/channel_utilization` : channel, 0..1
  utilization, freq — the radio's own view of how busy each channel is

Neighbor-AP information is deliberately NOT sourced here: the driver's
`scan_results` proc file is a debug dump (sanitizes non-ASCII SSIDs to
"unprintable", stale, sparse on 5G). The proper source for surrounding
APs is the Click `proberesp_tracker` pipeline, displayed in the WIDS
section (see handlers/wids.py).
"""

from . import PROC, RADIOS, RADIO_BAND
from .base import BasePoller


def _parse_util_table(text):
    """"36 0.019 5180" lines -> [{channel, utilization(%), freq}]."""
    out = []
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 3 and p[0].isdigit():
            try:
                out.append({"channel": p[0],
                            "utilization": round(float(p[1]) * 100, 1),
                            "freq": p[2]})
            except ValueError:
                continue
    return out


class RfEnvironmentPoller(BasePoller):
    NAME = "rf_env"

    def __init__(self, sessions, interval=60.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> {"radio0": {...}, ...}

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        radios = {}
        for n in RADIOS:
            radios[f"radio{n}"] = {
                "radio": f"radio{n}",
                "band": RADIO_BAND.get(n, ""),
                "channel_utilization": _parse_util_table(
                    self._read(sess, PROC["util_table"].format(n=n))),
            }
        with self._lock:
            self._data[sess.mac] = radios
            self.stats["polls"] += 1

    def list(self, mac=None):
        """Flat rows: [{"ap": mac, "radio": "radio0", ...}, ...]."""
        with self._lock:
            macs = [mac] if mac else sorted(self._data)
            out = []
            for ap in macs:
                for radio in sorted(self._data.get(ap, {})):
                    out.append({"ap": ap, **self._data[ap][radio]})
            return out

    def status(self, mac=None):
        with self._lock:
            return {"devices": len(self._data), **self.stats}
