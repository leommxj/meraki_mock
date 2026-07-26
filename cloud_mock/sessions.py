#!/usr/bin/env python3
"""Per-device nextunnel sessions.

Each AP that opens a Route stream gets a DeviceSession keyed by MAC. A
session owns its outbound queue and (optionally) its own userspace
OverlayDataplane + TCP engine, so multiple APs are fully independent:
streams flap, reconnect and poll without affecting each other.

Sessions survive disconnects (stats stay queryable); a reconnect rebinds
the dataplane emit to the new stream's queue.
"""

import threading
import time
from collections import deque

from dataplane import OverlayDataplane
from grpc_server import peer_ipv6_from_mac


class DeviceSession:
    def __init__(self, mac, dp=None):
        self.mac = mac
        self.dp = dp                    # OverlayDataplane or None
        self.peer_addr = peer_ipv6_from_mac(mac)
        self.connected = False
        self.since = ""
        self.rpc = ""
        self.messages = 0
        self.gateway_state = ""
        self.metadata = {}
        # Debug Route-message capture: off by default, in-memory only,
        # cleared on every enable. Not a persistent/message log feature.
        self.msglog_enabled = False
        self._msglog = deque(maxlen=300)
        self._msglog_lock = threading.Lock()

    def log_msg(self, direction, mtype, detail=""):
        if not self.msglog_enabled:
            return
        now = time.time()
        with self._msglog_lock:
            self._msglog.append({
                "ts": time.strftime("%H:%M:%S", time.localtime(now))
                      + f".{int(now * 1000) % 1000:03d}",
                "dir": direction,
                "type": mtype,
                "detail": detail,
            })

    def set_msglog(self, enabled):
        with self._msglog_lock:
            enabled = bool(enabled)
            if enabled and not self.msglog_enabled:
                self._msglog.clear()
            self.msglog_enabled = enabled

    def msglog_state(self):
        with self._msglog_lock:
            return {"enabled": self.msglog_enabled,
                    "messages": list(self._msglog)}

    def status(self):
        return {
            "mac": self.mac,
            "connected": self.connected,
            "since": self.since,
            "rpc": self.rpc,
            "messages": self.messages,
            "gateway_state": self.gateway_state,
            "metadata": self.metadata,
            "peer_addr": self.peer_addr,
            "dataplane": self.dp.status() if self.dp else None,
        }


class SessionManager:
    """mac -> DeviceSession registry. Thread-safe."""

    def __init__(self, backend_name, overlay_addr, udp_handler_factory=None,
                 log=None, want_dataplane=True):
        self._backend_name = backend_name
        self._overlay_addr = overlay_addr
        # udp_handler_factory(mac) -> callable(src, sport, dport, payload)
        self._udp_factory = udp_handler_factory or (lambda mac: None)
        self._log = log or (lambda s: None)
        self._want_dp = want_dataplane
        self._lock = threading.Lock()
        self._sessions = {}

    def get_or_create(self, mac, out_q_put=None):
        with self._lock:
            sess = self._sessions.get(mac)
            if sess is None:
                dp = None
                if self._want_dp:
                    dp = OverlayDataplane(
                        backend_name=self._backend_name,
                        overlay_addr=self._overlay_addr,
                        on_udp_payload=self._udp_factory(mac),
                        log=self._log,
                    )
                sess = DeviceSession(mac, dp)
                self._sessions[mac] = sess
            sess.connected = True
            sess.since = time.strftime("%H:%M:%S")
            if sess.dp is not None and out_q_put is not None:
                sess.dp.attach(out_q_put)
            return sess

    def mark_disconnected(self, mac):
        with self._lock:
            sess = self._sessions.get(mac)
            if sess:
                sess.connected = False

    def get(self, mac):
        with self._lock:
            return self._sessions.get(mac)

    def all(self):
        with self._lock:
            return list(self._sessions.values())

    def active(self):
        """Connected sessions (pollable)."""
        with self._lock:
            return [s for s in self._sessions.values() if s.connected]

    def status_all(self):
        with self._lock:
            return {mac: s.status() for mac, s in self._sessions.items()}
