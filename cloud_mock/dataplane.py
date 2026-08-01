#!/usr/bin/env python3
"""Userspace IPv6 overlay dataplane for the nextunnel mock.

No kernel TUN available (unprivileged): this module crafts/parses raw IPv6
packets in-process and exchanges them with the AP through the gRPC Route
stream (`Message.ipv6_packet`).

Capabilities:
- route teaching: periodically sends ICMPv6 echo from our overlay address
  so the AP learns `map[our_addr] = backend_name` and gets a route to us;
- inbound dispatch: UDP/5555 -> eventlog, ICMP -> log/echo-reply, TCP -> the
  minimal TCP engine;
- minimal TCP client: single connection at a time, enough for HTTP GET to
  the AP's evhttpd (gRPC Route stream is ordered/reliable, so no
  retransmission logic is required).
"""

import random
import socket
import struct
import threading
import time

IPV6_HDR_LEN = 40
NH_ICMPV6 = 58
NH_UDP = 17
NH_TCP = 6


def _csum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _ipv6_hdr(src: bytes, dst: bytes, nh: int, plen: int, hlim=64) -> bytes:
    return struct.pack("!IHBB", 6 << 28, plen, nh, hlim) + src + dst


def _pseudo(src: bytes, dst: bytes, nh: int, length: int) -> bytes:
    return src + dst + struct.pack("!I3xB", length, nh)


def build_icmpv6_echo(src: bytes, dst: bytes, ident=0xBEEF, seq=1, data=b"mock") -> bytes:
    body = struct.pack("!BBHHH", 128, 0, 0, ident, seq) + data
    c = _csum(_pseudo(src, dst, NH_ICMPV6, len(body)) + body)
    body = struct.pack("!BBHHH", 128, 0, c, ident, seq) + data
    return _ipv6_hdr(src, dst, NH_ICMPV6, len(body)) + body


def parse_ipv6(pkt: bytes):
    """Return dict(src, dst, nh, payload) or None."""
    if len(pkt) < IPV6_HDR_LEN or (pkt[0] >> 4) != 6:
        return None
    plen = struct.unpack("!H", pkt[4:6])[0]
    nh = pkt[6]
    return {
        "src": pkt[8:24],
        "dst": pkt[24:40],
        "nh": nh,
        "payload": pkt[40:40 + plen],
    }


def addr_str(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


def addr_bytes(text: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6, text)


# ---------------------------------------------------------------- TCP engine

_TCP_FIN = 0x01
_TCP_SYN = 0x02
_TCP_RST = 0x04
_TCP_PSH = 0x08
_TCP_ACK = 0x10


class TcpClient:
    """Minimal single-connection TCP client over the overlay.

    The gRPC Route stream is ordered and reliable, so segments arrive in
    order and loss is not expected; the engine implements no retransmission.
    """

    def __init__(self, emit, log):
        self._emit = emit          # fn(packet_bytes)
        self._log = log            # fn(str)
        self._lock = threading.Lock()
        self.on_sport = None       # fn(sport): fired once sport is chosen
        self.reset()

    @property
    def busy(self):
        """True while an exchange holds this client."""
        return self._lock.locked()

    def reset(self):
        self.state = "CLOSED"
        self.sport = 0
        self.seq = 0
        self.ack = 0
        self.src = b""
        self.dst = b""
        self.buf = bytearray()
        self.done = threading.Event()

    def _seg(self, flags, payload=b""):
        doff_flags = (5 << 12) | flags
        hdr = struct.pack("!HHIIBBHHH", self.sport, self.dport, self.seq,
                          self.ack, doff_flags >> 8, doff_flags & 0xFF,
                          65535, 0, 0)
        c = _csum(_pseudo(self.src, self.dst, NH_TCP, len(hdr) + len(payload))
                  + hdr + payload)
        hdr = struct.pack("!HHIIBBHHH", self.sport, self.dport, self.seq,
                          self.ack, doff_flags >> 8, doff_flags & 0xFF,
                          65535, c, 0)
        self._emit(_ipv6_hdr(self.src, self.dst, NH_TCP, len(hdr) + len(payload)) + hdr + payload)

    def get(self, src: bytes, dst: bytes, dport: int, path: str, host: str,
            timeout=10.0):
        """HTTP/1.1 GET, returns response body bytes or None."""
        body, complete, _elapsed = self._xchg(src, dst, dport, path, host,
                                              timeout)
        return body if complete else None

    def get_ex(self, src: bytes, dst: bytes, dport: int, path: str,
               host: str, timeout=10.0):
        """HTTP/1.1 GET, returns (body, complete, elapsed).

        Unlike get(), a timeout still returns the partial body received so
        far (complete=False) — used by live tools whose output streams
        (tcpdump) and remains useful when cut short.
        """
        return self._xchg(src, dst, dport, path, host, timeout)

    def _xchg(self, src: bytes, dst: bytes, dport: int, path: str,
              host: str, timeout):
        start = time.time()
        with self._lock:
            self.reset()
            self.src, self.dst, self.dport = src, dst, dport
            self.sport = random.randint(49152, 65535)
            if self.on_sport:
                self.on_sport(self.sport)
            self.seq = random.randint(0, 0x7FFFFFFF)
            self.state = "SYN_SENT"
            self._seg(_TCP_SYN)
            self.seq += 1
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   "Connection: close\r\n\r\n").encode()
            deadline = time.time() + timeout
            complete = True
            while not self.done.wait(0.1):
                if time.time() > deadline:
                    self._log(f"tcp timeout :{dport}{path}")
                    complete = False
                    break
                if self.state == "ESTAB" and req is not None:
                    self._seg(_TCP_PSH | _TCP_ACK, req)
                    self.seq += len(req)
                    req = None
            body = bytes(self.buf)
            self.reset()
            return body, complete, time.time() - start

    def handle(self, ip: dict):
        if self.state == "CLOSED":
            return
        seg = ip["payload"]
        if len(seg) < 20 or ip["src"] != self.dst or ip["dst"] != self.src:
            return
        sport, dport, seq, ack = struct.unpack("!HHII", seg[:12])
        if dport != self.sport:
            return
        flags = seg[13]
        doff = (seg[12] >> 4) * 4
        data = seg[doff:]
        if flags & _TCP_RST:
            self._log("tcp RST")
            self.done.set()
            return
        if self.state == "SYN_SENT":
            if flags & _TCP_SYN and flags & _TCP_ACK:
                self.ack = seq + 1
                self.state = "ESTAB"
                self._seg(_TCP_ACK)
            return
        if self.state != "ESTAB":
            return
        if data and seq == self.ack:
            self.buf.extend(data)
            self.ack += len(data)
            self._seg(_TCP_ACK)
        elif data:
            # out-of-order (should not happen over gRPC); ack anyway
            self._seg(_TCP_ACK)
        if flags & _TCP_FIN:
            self.ack = seq + len(data) + 1
            self._seg(_TCP_ACK)
            self.done.set()


# ---------------------------------------------------------------- dataplane


class OverlayDataplane:
    """Packet-level dataplane attached to one Route stream.

    emit(Message) is called with `nextunnel_pb2.Message` objects to send.
    `on_udp_payload` receives (src_addr, sport, dport, payload) for UDP
    packets addressed at us (used by the eventlog listener).
    """

    def __init__(self, backend_name, overlay_addr="fd0a:9b09:1f7:1::3",
                 on_udp_payload=None, log=None):
        self.backend_name = backend_name
        self.our_addr = addr_bytes(overlay_addr)
        self.overlay_addr = overlay_addr
        self.on_udp_payload = on_udp_payload
        self._log = log or (lambda s: None)
        self._emit = None           # fn(Message)
        # overlay TCP connection pool: inbound segments are demuxed to
        # the owning client by source port (O(1)); outbound exchanges
        # acquire/release clients on demand, so long live-tool streams
        # never starve pollers or stop requests
        self._tcp_pool = {}            # sport -> TcpClient
        self._tcp_pool_lock = threading.Lock()
        self._tcp_pool_max = 8
        self.stats = {"rx": 0, "tx": 0, "icmp": 0, "udp": 0, "tcp": 0,
                      "other": 0}
        self.peer_addr = ""

    # -- overlay TCP pool -------------------------------------------------

    def _tcp_acquire(self):
        """Reserve a fresh TcpClient for one exchange (None if pooled out).

        The client self-registers its random sport via the on_sport hook
        once the exchange starts; callers must invoke _tcp_release().
        """
        with self._tcp_pool_lock:
            # safety reaper: drop registrations whose exchange finished
            for sport, cli in list(self._tcp_pool.items()):
                if not cli.busy:
                    del self._tcp_pool[sport]
            if len(self._tcp_pool) >= self._tcp_pool_max:
                return None
            cli = TcpClient(self._emit_raw, self._log)
            cli.on_sport = lambda sport, c=cli: self._tcp_register(sport, c)
            return cli

    def _tcp_register(self, sport, cli):
        with self._tcp_pool_lock:
            self._tcp_pool[sport] = cli

    def _tcp_release(self, cli):
        with self._tcp_pool_lock:
            if self._tcp_pool.get(cli.sport) is cli:
                del self._tcp_pool[cli.sport]

    def attach(self, emit):
        self._emit = emit

    def _emit_raw(self, packet: bytes):
        if self._emit is None:
            return
        try:
            import nextunnel_pb2
            self._emit(nextunnel_pb2.Message(
                src=self.backend_name, ipv6_packet=packet))
            self.stats["tx"] += 1
        except Exception as exc:  # stream may be closing
            self._log(f"dataplane emit failed: {exc}")

    def teach(self, peer_addr: str):
        """Send an ICMPv6 echo so the AP learns map[our_addr]=backend."""
        if not peer_addr:
            return
        try:
            self._emit_raw(build_icmpv6_echo(self.our_addr, addr_bytes(peer_addr)))
        except Exception as exc:
            self._log(f"dataplane teach failed: {exc}")

    # -- inbound ---------------------------------------------------------

    def handle_message(self, msg):
        pkt = bytes(msg.ipv6_packet or b"")
        ip = parse_ipv6(pkt) if pkt else None
        if ip is None:
            return
        self.stats["rx"] += 1
        self.peer_addr = self.peer_addr or addr_str(ip["src"])
        nh = ip["nh"]
        if nh == NH_UDP:
            self._handle_udp(ip)
        elif nh == NH_ICMPV6:
            self.stats["icmp"] += 1
            self._handle_icmp(ip)
        elif nh == NH_TCP:
            self.stats["tcp"] += 1
            seg = ip["payload"]
            if len(seg) >= 4:
                dport = struct.unpack("!H", seg[2:4])[0]
                cli = self._tcp_pool.get(dport)
                if cli is not None:
                    cli.handle(ip)
        else:
            self.stats["other"] += 1

    def _handle_udp(self, ip):
        p = ip["payload"]
        if len(p) < 8:
            return
        sport, dport = struct.unpack("!HH", p[:4])
        self.stats["udp"] += 1
        if self.on_udp_payload:
            try:
                self.on_udp_payload(addr_str(ip["src"]), sport, dport, p[8:])
            except Exception as exc:
                self._log(f"udp payload handler failed: {exc}")

    def _handle_icmp(self, ip):
        p = ip["payload"]
        if len(p) >= 4 and p[0] == 128:  # echo request -> reply
            body = b"\x81\x00\x00\x00" + p[4:]
            c = _csum(_pseudo(ip["dst"], ip["src"], NH_ICMPV6, len(body)) + body)
            body = b"\x81\x00" + struct.pack("!H", c) + p[4:]
            self._emit_raw(_ipv6_hdr(ip["dst"], ip["src"], NH_ICMPV6, len(body)) + body)

    # -- helpers ----------------------------------------------------------

    def http_get(self, path, peer_addr: str, dport=7749, timeout=10.0):
        if not peer_addr:
            return None
        cli = self._tcp_acquire()
        if cli is None:
            self._log("tcp pool exhausted")
            return None
        try:
            body, complete, _elapsed = cli.get_ex(
                self.our_addr, addr_bytes(peer_addr), dport, path,
                peer_addr, timeout)
            return body if complete else None
        finally:
            self._tcp_release(cli)

    def http_get_ex(self, path, peer_addr: str, dport=7749, timeout=10.0,
                    use_tcp2=False):
        """Like http_get but returns (body, complete, elapsed) and keeps
        partial bodies on timeout. use_tcp2 is deprecated and ignored:
        the pool demuxes by source port, so every exchange is isolated."""
        if not peer_addr:
            return b"", False, 0.0
        cli = self._tcp_acquire()
        if cli is None:
            self._log("tcp pool exhausted")
            return b"", False, 0.0
        try:
            return cli.get_ex(self.our_addr, addr_bytes(peer_addr), dport,
                              path, peer_addr, timeout)
        finally:
            self._tcp_release(cli)

    def status(self):
        s = dict(self.stats)
        s["overlay_addr"] = self.overlay_addr
        s["peer_addr"] = self.peer_addr
        return s
