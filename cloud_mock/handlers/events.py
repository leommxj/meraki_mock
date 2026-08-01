#!/usr/bin/env python3
"""Event-log poller: pulls each AP's Click event_log through the overlay
tunnel (evhttpd `/click_read?handler=event_log/log_state`) and feeds new
events into the EventLog ring buffer.

This is the cloud's actual read path for dashboard events (client
associations, state changes, WIDS-ish detections, ssh logins, ...). It
requires the overlay dataplane; failures are logged and never fatal to
the rest of the mock. One failing device never blocks the others.
"""

import re

from .base import BasePoller

EVENT_RE = re.compile(
    r'^(\d+)\s+(\d+\.\d+)\s+(\S+)\s+(\S+)\s+"([^"]*)"\s+"(.*)"\s*$')


class TelemetryPoller(BasePoller):
    NAME = "telemetry"

    def __init__(self, sessions, eventlog, interval=30.0, log=None):
        super().__init__(sessions, interval=interval, log=log)
        self._ev = eventlog
        self.stats["events"] = 0
        self._last_idx = {}          # mac -> newest event index seen

    def poll_device(self, sess):
        if not self._ready(sess):
            return
        text = self._click(sess, "event_log/log_state")
        self.stats["polls"] += 1
        if not text:
            return
        events = []
        for line in text.splitlines():
            m = EVENT_RE.match(line.strip())
            if m:
                events.append((int(m.group(1)), m))
        if not events:
            return
        events.sort(key=lambda e: e[0])
        newest = events[-1][0]
        last = self._last_idx.get(sess.mac)
        if last is None:
            # first poll: only adopt the newest event to avoid flooding
            # the buffer with history; history is available via pull anyway.
            self._last_idx[sess.mac] = newest
            return
        for idx, m in events:
            if idx <= last:
                continue
            ts, mac, ip, etype, details = (m.group(2), m.group(3),
                                           m.group(4), m.group(5), m.group(6))
            who = mac if mac != "00:00:00:00:00:00" else ip
            self._ev.add(etype, f"{etype} {who} {details}".strip(),
                         mac=sess.mac)
            self.stats["events"] += 1
        self._last_idx[sess.mac] = newest
