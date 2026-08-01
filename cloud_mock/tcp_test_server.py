#!/usr/bin/env python3
"""test_tcp_server clone (Meraki /tcp_test throughput target).

Protocol (RE'd from usr/bin/test_tcp_server, 9.9 KB): there is none. On
accept the server writes 16 KB blocks as fast as TCP allows until the
client disconnects or a 60 s cap; it never reads. The AP-side
`test_tcp_client` (invoked by the evhttpd `/tcp_test` live tool) simply
connects, reads for the requested duration and reports Mbps.

This lets the mock host be the throughput target:
`/tcp_test?host=<mock-ip>&port=7752` measures the REAL AP <-> mock path
(unlike pointing the AP at its own :7751, which is loopback).

Fully self-contained (stdlib only) and runnable standalone — e.g. on a
bare metal host where the VM's virtual NIC is not in the path:

    python3 tcp_test_server.py --port 7752 --bind 0.0.0.0

cloud_mock starts it as an optional component (`tcp_test_port` in
server.yaml, 0 = disable); a bind failure only logs a warning and never
blocks the rest of the mock.
"""

import os
import select
import socket
import threading
import time

_BLOCK = b"\0" * 65536
_CHUNK = 1 << 20               # 1 MB per sendfile syscall
_MAX_SECONDS = 60


class TcpTestServer:
    def __init__(self, port=7752, bind="", log=None):
        self.port = port
        self.bind = bind
        self._log = log or (lambda s: None)
        self._sock = None
        self._thread = None
        self.stats = {"connections": 0, "bytes_sent": 0, "errors": 0}

    def start(self):
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.bind, self.port))
            self._sock.listen(64)
            self._sock.settimeout(1.0)
        except OSError as exc:
            self.stats["errors"] += 1
            self._log(f"tcp_test server bind failed :{self.port}: {exc}")
            self._sock = None
            return False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _run(self):
        while True:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return          # closed by stop()
            threading.Thread(target=self._serve, args=(conn, addr),
                             daemon=True).start()

    def _serve(self, conn, addr):
        conn.settimeout(10)
        sent = 0
        start = time.time()
        # zero-copy: sendfile from /dev/zero keeps the data in kernel
        # space (1 syscall/MB); fall back to userspace blocks if the
        # platform lacks it
        try:
            zero = os.open("/dev/zero", os.O_RDONLY)
        except OSError:
            zero = None
        try:
            while time.time() - start < _MAX_SECONDS:
                if zero is not None:
                    # offset=None: /dev/zero has size 0; an explicit
                    # offset makes sendfile report EOF after a few calls
                    try:
                        n = os.sendfile(conn.fileno(), zero, None, _CHUNK)
                    except BlockingIOError:
                        # Python's settimeout puts the socket in non-blocking
                        # mode; raw sendfile doesn't emulate timeouts, so a
                        # full kernel send buffer raises EAGAIN — wait for
                        # writability instead of treating it as failure
                        _, w, _ = select.select([], [conn], [], 10)
                        if not w:
                            break
                        continue
                else:
                    conn.sendall(_BLOCK)
                    n = len(_BLOCK)
                if n <= 0:
                    break
                sent += n
        except OSError:
            pass
        finally:
            if zero is not None:
                os.close(zero)
            try:
                conn.close()
            except OSError:
                pass
        self.stats["connections"] += 1
        self.stats["bytes_sent"] += sent
        self._log(f"tcp_test_server: {addr[0]}:{addr[1]} wrote "
                  f"{sent >> 10} KB")


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser(
        description="test_tcp_server-compatible throughput target "
                    "(standalone; zero dependencies)")
    p.add_argument("--bind", default="", help="bind address (default all)")
    p.add_argument("--port", type=int, default=7752)
    args = p.parse_args()
    srv = TcpTestServer(port=args.port, bind=args.bind,
                          log=lambda s: print(f"[tcp_test_server] {s}",
                                              flush=True))
    if not srv.start():
        raise SystemExit(2)
    print(f"tcp_test server listening on "
          f"{args.bind or '*'}:{args.port} (Ctrl-C to stop)", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.stop()
