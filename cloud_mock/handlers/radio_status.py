#!/usr/bin/env python3
"""Per-radio operational status poller.

For each client-serving radio (mon0 = 2.4 GHz, mon1 = 5 GHz) pulls the
ACTUAL running state — the values the driver/FW are operating with,
which can differ from both the served config and the beacon
advertisement (see docs/mr56_device_notes.md, 160 MHz section):

- Click (`/click_read`): current_channel, current_width, txstats,
  dfs_nol_list
- files (`/read_file`): current_channel_utilization, all_channel_info
  (per-channel regulatory/driver power caps), sta_assoc

The configured TX power limit is merged in at the API layer
(http_server), keeping this poller config-free.
"""

import re
import xml.etree.ElementTree as ET

from . import CLICK, PROC, RADIOS, RADIO_BAND
from .base import BasePoller

_TX_RE = re.compile(r"tx='(\d+)'\s+fail='(\d+)'\s+retries='(\d+)'")


def _parse_txstats(text):
    """txstats/stats_xml -> {tx, fail, retries} summed over gi types."""
    out = {"tx": 0, "fail": 0, "retries": 0}
    for m in _TX_RE.finditer(text):
        out["tx"] += int(m.group(1))
        out["fail"] += int(m.group(2))
        out["retries"] += int(m.group(3))
    return out


def _count_nol(text):
    """dfs_nol_list -> number of data rows (header-only when empty)."""
    n = 0
    for line in text.splitlines()[1:]:
        p = line.split()
        if len(p) >= 3 and p[0].isdigit() and p[1].isdigit():
            n += 1
    return n


def _parse_chan_caps(text, chan):
    """all_channel_info -> (regulatory limit dBm, driver cap dBm) for chan.

    Lines look like:
      freq 5180 flags 0x... ieee 36 avail 1 active 1 regl 30 minp 0 maxp 63
    maxp is in 0.5 dBm units.
    """
    for line in text.splitlines():
        p = line.split()
        if "ieee" in p and chan and chan in p:
            try:
                if p[p.index("ieee") + 1] != str(chan):
                    continue
                regl = p[p.index("regl") + 1]
                maxp = p[p.index("maxp") + 1]
                return int(regl), int(maxp) / 2.0
            except (ValueError, IndexError):
                continue
    return None, None


def _pct(text):
    """"0.145" -> 14.5 (percent, 1 decimal); unparseable -> None."""
    try:
        return round(float(text.strip()) * 100, 1)
    except (ValueError, AttributeError):
        return None


class RadioStatusPoller(BasePoller):
    NAME = "radio_status"

    def __init__(self, sessions, interval=30.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> {"radio0": {...}, ...}

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        radios = {}
        for n in RADIOS:
            chan_raw = self._click(
                sess, CLICK["cur_channel"].format(n=n)).strip()   # "5/36"
            band, _, chan = chan_raw.partition("/")
            width = self._click(
                sess, CLICK["cur_width"].format(n=n)).strip()
            regl, maxp = _parse_chan_caps(
                self._read(sess, PROC["chan_caps"].format(n=n)), chan)
            radios[f"radio{n}"] = {
                "radio": f"radio{n}",
                "band": band or RADIO_BAND.get(n, ""),
                "channel": chan,
                "width": width,
                "utilization": _pct(self._read(
                    sess, PROC["util_cur"].format(n=n))),
                "tx": _parse_txstats(self._click(
                    sess, CLICK["txstats"].format(n=n))),
                "dfs_nol": _count_nol(self._click(
                    sess, CLICK["dfs_nol"].format(n=n))),
                "assoc": self._read(
                    sess, PROC["sta_assoc"].format(n=n)).strip(),
                "reg_limit_dbm": regl,
                "driver_cap_dbm": maxp,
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
                    out.append({"ap": ap,
                                **self._data[ap][radio]})
            return out

    def status(self, mac=None):
        with self._lock:
            return {"devices": len(self._data), **self.stats}
