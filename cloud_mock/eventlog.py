#!/usr/bin/env python3
"""Meraki eventlog (syslog over tunnel) receiver/parser.

Fed by the overlay dataplane with UDP payloads addressed at UDP port 5555
(the AP's Click `SyslogSourceUDP` destination port) and by the LAN syslog
receiver. Messages are Meraki syslog lines; we keep the most recent ones
in a ring buffer and expose them to the web UI / API, tagged with the
originating device MAC when known.
"""

import re
import threading
import time

EVENTLOG_PORT = 5555
MAX_EVENTS = 500

# <pri>timestamp tag: message  -- tolerate both with and without pri
_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$")


class EventLog:
    def __init__(self, maxlen=MAX_EVENTS):
        self._lock = threading.Lock()
        self._events = []
        self._maxlen = maxlen
        self.total = 0

    def feed_udp(self, mac, src_addr, sport, dport, payload: bytes):
        """Dataplane callback for UDP packets. Returns True if consumed."""
        if dport != EVENTLOG_PORT:
            return False
        text = payload.decode("utf-8", "replace")
        for line in text.splitlines():
            line = line.strip("\x00\r\n ")
            if line:
                self.add(src_addr, line, mac=mac)
        return True

    def add(self, src, line, mac=""):
        pri = ""
        m = _PRI_RE.match(line)
        if m:
            pri, line = m.group(1), m.group(2).strip()
        ev = {
            "ts": time.strftime("%H:%M:%S"),
            "src": src,
            "mac": mac,
            "pri": pri,
            "msg": line,
        }
        with self._lock:
            self._events.append(ev)
            if len(self._events) > self._maxlen:
                self._events = self._events[-self._maxlen:]
            self.total += 1

    def list(self, limit=200, mac=None, src=None):
        with self._lock:
            events = self._events
            if mac:
                events = [e for e in events
                          if e.get("mac") == mac or
                          (src and not e.get("mac") and
                           e.get("src") == src)]
            return list(reversed(events[-limit:]))

    def status(self):
        with self._lock:
            return {"count": len(self._events), "total": self.total}
