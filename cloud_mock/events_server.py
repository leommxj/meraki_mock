#!/usr/bin/env python3
"""UDP syslog receiver for AP-pushed event streams.

When the served config sets `event_log_syslog_servers` and/or
`airmarshal_events_syslog_servers` to the mock's address, the AP's Click
`SyslogSourceUDP` elements push event_log / airmarshal events as syslog
datagrams. This listener decodes them into the shared EventLog buffer,
tagged with the device MAC (resolved from the source IP).

Fully optional: if the port cannot be bound, the rest of the mock keeps
working (telemetry poller over the tunnel remains as fallback).
"""

import socket
import threading

from eventlog import EventLog


class SyslogReceiver:
    def __init__(self, eventlog: EventLog, devices=None, port=514, bind="",
                 log=None):
        self.eventlog = eventlog
        self.devices = devices
        self.port = port
        self.bind = bind
        self._log = log or (lambda s: None)
        self._stop = threading.Event()
        self._thread = None
        self._sock = None
        self.stats = {"datagrams": 0, "events": 0, "errors": 0}

    def start(self):
        try:
            host = self.bind or "::"
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            self._sock = socket.socket(family, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    self._sock.setsockopt(socket.IPPROTO_IPV6,
                                          socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
            self._sock.bind((host, self.port))
            self._sock.settimeout(1.0)
        except OSError as exc:
            self.stats["errors"] += 1
            self._log(f"syslog receiver bind failed :{self.port}: {exc}")
            self._sock = None
            return False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=2.0)

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self.stats["datagrams"] += 1
            host = addr[0]
            if host.startswith("::ffff:"):
                host = host[7:]
            mac = ""
            if self.devices is not None:
                try:
                    mac = self.devices.ip_to_mac(host)
                except Exception:
                    mac = ""
            text = data.decode("utf-8", "replace")
            for line in text.splitlines():
                line = line.strip("\x00\r\n ")
                if line:
                    self.eventlog.add(host, line, mac=mac)
                    self.stats["events"] += 1

    def status(self):
        s = dict(self.stats)
        s["port"] = self.port
        s["listening"] = self._sock is not None
        return s
