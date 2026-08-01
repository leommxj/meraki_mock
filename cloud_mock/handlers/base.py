#!/usr/bin/env python3
"""Shared plumbing for device-data pollers.

`http_unchunk` converts the AP evhttpd's HTTP/1.x response (headers +
optional chunked body) to plain text. `BasePoller` provides the polling
loop, per-device error isolation, stats, and the two fetch helpers:

- `_click(sess, handler)` -> `/click_read?handler=...`
- `_read(sess, path)`     -> `/read_file?file=...`

Both go through the overlay dataplane (`sess.dp.http_get`); timeouts or
missing dataplanes yield "" and never raise into the loop.
"""

import threading
import urllib.parse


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


class BasePoller:
    """Polling loop shared by all device-data trackers.

    Subclasses set NAME and implement poll_device(sess). One failing
    device never blocks the others; fetch errors are counted and logged.
    """

    NAME = "poller"

    def __init__(self, sessions, interval=30.0, log=None):
        self._sessions = sessions    # SessionManager
        self.interval = interval
        self._log = log or (lambda s: None)
        self._stop = threading.Event()
        self._thread = None
        self._lock = threading.Lock()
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
                    self._log(f"{self.NAME} poll error ({sess.mac}): {exc}")

    def poll_device(self, sess):
        raise NotImplementedError

    # ----------------------------------------------------- fetch helpers

    @staticmethod
    def _ready(sess):
        return bool(sess.dp and sess.peer_addr)

    @classmethod
    def _click(cls, sess, handler):
        """Read a Click handler (e.g. "mon1_decap/txstats/stats_xml")."""
        body = sess.dp.http_get(f"/click_read?handler={handler}",
                                sess.peer_addr, timeout=15)
        return http_unchunk(body) if body else ""

    @classmethod
    def _read(cls, sess, path):
        """Read a file on the AP (e.g. "/proc/net/madwifi/mon1/...")."""
        q = urllib.parse.quote(path, safe="/")
        body = sess.dp.http_get(f"/read_file?file={q}",
                                sess.peer_addr, timeout=15)
        return http_unchunk(body) if body else ""
