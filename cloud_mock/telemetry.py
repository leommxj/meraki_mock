#!/usr/bin/env python3
"""Telemetry poller: pulls each AP's Click event_log through the overlay
tunnel (evhttpd `/click_read?handler=event_log/log_state`) and feeds new
events into the EventLog ring buffer.

This is the cloud's actual read path for dashboard events (client
associations, state changes, WIDS-ish detections, ssh logins, ...). It
requires the overlay dataplane; failures are logged and never fatal to
the rest of the mock. One failing device never blocks the others.
"""

import re
import threading

EVENT_RE = re.compile(
    r'^(\d+)\s+(\d+\.\d+)\s+(\S+)\s+(\S+)\s+"([^"]*)"\s+"(.*)"\s*$')


def http_unchunk(body: bytes) -> str:
    """Best-effort HTTP/1.x response -> text: strip headers, de-chunk."""
    text = body.decode("utf-8", "replace")
    if "\r\n\r\n" in text:
        text = text.split("\r\n\r\n", 1)[1]
    if "chunked" not in body[:400].decode("utf-8", "replace").lower():
        return text
    out = []
    rest = text
    while rest:
        line, _, rest = rest.partition("\r\n")
        line = line.strip()
        try:
            n = int(line, 16)
        except ValueError:
            break
        if n == 0:
            break
        out.append(rest[:n])
        rest = rest[n:]
        if rest.startswith("\r\n"):
            rest = rest[2:]
    return "".join(out) if out else text


class TelemetryPoller:
    def __init__(self, sessions, eventlog, interval=30.0, log=None):
        self._sessions = sessions    # SessionManager
        self._ev = eventlog
        self.interval = interval
        self._log = log or (lambda s: None)
        self._stop = threading.Event()
        self._thread = None
        self._last_idx = {}          # mac -> newest event index seen
        self.stats = {"polls": 0, "events": 0, "errors": 0}

    def start(self):
        if self._thread is not None:
            return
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
                    self._log(f"telemetry poll error ({sess.mac}): {exc}")

    def poll_device(self, sess):
        if not sess.dp or not sess.peer_addr:
            return  # tunnel not up yet for this device
        body = sess.dp.http_get(
            "/click_read?handler=event_log/log_state",
            sess.peer_addr, timeout=15)
        self.stats["polls"] += 1
        if not body:
            return
        text = http_unchunk(body)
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
