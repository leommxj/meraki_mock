#!/usr/bin/env python3
"""Uplink (wired) status poller.

Per AP pulls the uplink negotiation state:

- `/read_file` on /sys/class/net/wired0/{speed,duplex} : link state
- `/click_read` on lldp_snoop_wired0/* and cdp_snoop_wired0/* : what the
  connected switch advertised (PoE allocation, UPOE/802.3bt capability)

This answers "which power budget and link speed did the AP actually
get" — the wired counterpart of radio_status.
"""

from . import CLICK, SYS, UPLINK_IFACE
from .base import BasePoller


class UplinkPoller(BasePoller):
    NAME = "uplink"

    def __init__(self, sessions, interval=60.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._data = {}              # ap_mac -> {...}

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        data = {
            "iface": UPLINK_IFACE,
            "speed": self._read(
                sess, SYS["link_speed"].format(ifname=UPLINK_IFACE)).strip(),
            "duplex": self._read(
                sess, SYS["link_duplex"].format(ifname=UPLINK_IFACE)).strip(),
            "lldp_poe_alloc": self._click(sess, CLICK["lldp_poe"]).strip(),
            "lldp_upoe_capable": self._click(sess, CLICK["lldp_upoe"]).strip(),
            "lldp_bt_capable": self._click(sess, CLICK["lldp_bt"]).strip(),
            "cdp_poe_alloc": self._click(sess, CLICK["cdp_poe"]).strip(),
        }
        with self._lock:
            self._data[sess.mac] = data
            self.stats["polls"] += 1

    def list(self, mac=None):
        with self._lock:
            macs = [mac] if mac else sorted(self._data)
            return [{"ap": ap, **self._data[ap]}
                    for ap in macs if ap in self._data]

    def status(self, mac=None):
        with self._lock:
            return {"devices": len(self._data), **self.stats}
