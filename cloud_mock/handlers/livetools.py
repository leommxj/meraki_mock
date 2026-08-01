#!/usr/bin/env python3
"""Live tools: on-demand invocations of the AP's evhttpd live-tools
endpoints (Dashboard's toolbox), over the overlay tunnel.

Not a poller — request-scoped helpers used by the HTTP API.

Tool knowledge comes from RE of usr/bin/evhttpd (axe-30) plus live
probing on MR56:

- the command runner frames some tools' output as `DATA <n>\n<n bytes>`
  chunks ending with an empty chunk (ping); others stream plain text
  (tcp_test, tcpdump) — both are normalized by _parse_output()
- long tools are client-named sessions: pass `session_hash` at start,
  stop with `/command_stop?session_hash=<hash>` (verified SUCCESS)
- the overlay TCP pool demuxes inbound segments to the owning client
  by source port; every exchange is isolated, so a streaming capture
  starves neither pollers nor stop requests
- captures: mon0/mon1/mon2 deliver no packets to tcpdump on MR56 (AP /
  scan radios, verified) — use the VAP (aprNvM) or wired0
"""

import os
import re
import secrets
import time
import urllib.parse

from .base import http_unchunk

# tool -> (path template, fetch timeout s, uses secondary client)
# {hash} is filled with a client-chosen session hash for session tools.
TOOLS = {
    "ping": {
        "path": "/ping?host={target}&count={count}",
        "args": {"target": "", "count": "4"},
        "timeout": 20,
    },
    "traceroute": {
        "path": "/traceroute?host={target}",
        "args": {"target": ""},
        "timeout": 60,
    },
    "dns": {
        "path": "/dns_lookup?dns_server={server}&domain={target}",
        "args": {"server": "", "target": ""},
        "timeout": 20,
    },
    "tcp_test": {
        # throughput probe against a test_tcp_server (:7751 on Meraki
        # devices); duration limited to 1..10 s by the AP
        "path": "/tcp_test?host={target}&port={port}&timeout={duration}"
                "&parallel={parallel}",
        "args": {"target": "mock", "port": "7752", "duration": "3",
                 "parallel": "4"},
        "timeout": 25,
    },
    "tcpdump": {
        # c = packet count, session_hash + timeout bound the run;
        # expression is appended only when non-empty
        "path": "/tcpdump?device={device}&c={count}&timeout={duration}"
                "&session_hash={hash}",
        "args": {"device": "apr1v1", "count": "50", "duration": "60",
                 "expression": ""},
        "timeout": None,          # duration + margin, computed
        "session": True,
    },
}

_DATA_FRAME_RE = re.compile(r"^DATA \d+\r?$", re.M)


def _build_path(tool, args):
    spec = TOOLS[tool]
    merged = dict(spec["args"])
    merged.update({k: v for k, v in (args or {}).items() if v is not None})
    path = spec["path"]
    if spec.get("session"):
        merged.setdefault("hash", secrets.token_hex(4))
    # URL-encode every substituted value; braces not in args are literals
    for k, v in list(merged.items()):
        merged[k] = urllib.parse.quote(str(v), safe="" if k != "expression"
                                       else " |()=!<>")
    path = path.format(**merged)
    expr = str((args or {}).get("expression", "")).strip()
    if tool == "tcpdump" and expr:
        path += "&expression=" + urllib.parse.quote(expr, safe=" |()=!<>")
    return path, merged


def _parse_output(raw: bytes):
    """evhttpd response bytes -> (http_status, text).

    Strips HTTP headers, de-chunks, removes `DATA <n>` framing lines.
    """
    text = raw.decode("utf-8", "replace")
    status = 0
    m = re.match(r"HTTP/1\.\d (\d+)", text)
    if m:
        status = int(m.group(1))
    body = http_unchunk(raw)
    body = _DATA_FRAME_RE.sub("", body)
    return status, body.strip("\n")


def run_tool(sess, tool, args=None, mock_ip=None):
    """Run a live tool on sess's AP. Returns a result dict.

    target="mock" resolves to mock_ip (the mock host itself) — used by
    tcp_test to measure the real AP <-> mock path against the mock's
    built-in test_tcp_server clone (tcp_test_server.py).
    """
    if tool not in TOOLS:
        return {"ok": False, "error": f"unknown tool: {tool}"}
    if not sess.dp or not sess.peer_addr:
        return {"ok": False, "error": "no dataplane session for this device"}
    args = dict(args or {})
    if tool == "tcp_test" and not args.get("target"):
        args["target"] = "mock"      # 留空 = 内建测速服务器
    if args.get("target") == "mock":
        if not mock_ip:
            return {"ok": False, "error": "mock target requested but "
                                           "mock IP unknown"}
        args["target"] = mock_ip
    spec = TOOLS[tool]
    path, merged = _build_path(tool, args)
    timeout = spec["timeout"]
    if timeout is None:                      # session tool: duration + margin
        try:
            timeout = int(merged.get("duration", 60)) + 15
        except (TypeError, ValueError):
            timeout = 75
    body, complete, elapsed = sess.dp.http_get_ex(
        path, sess.peer_addr, timeout=timeout)
    if not body and not complete:
        return {"ok": False, "error": "dataplane timeout (no response)",
                "tool": tool}
    status, text = _parse_output(body)
    out = {
        "ok": 200 <= status < 300,
        "tool": tool,
        "complete": complete,
        "elapsed": round(elapsed, 1),
        "output": text,
    }
    if not out["ok"] and not text:
        out["error"] = f"device HTTP {status}"
    if spec.get("session"):
        out["session_hash"] = merged["hash"]
    return out


def stop_tool(sess, session_hash):
    """Stop a running session tool. Returns (ok, message)."""
    if not session_hash:
        return False, "no session hash"
    if not sess.dp or not sess.peer_addr:
        return False, "no dataplane session"
    path = "/command_stop?session_hash=" + urllib.parse.quote(session_hash)
    body, complete, _elapsed = sess.dp.http_get_ex(path, sess.peer_addr,
                                                 timeout=10.0)
    if not body:
        return False, "no response"
    _status, text = _parse_output(body)
    text = text.strip()
    return text.startswith("SUCCESS"), text


# ---------------------------------------------------------------- capture

_PCAP_MAGICS = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")


def _dechunk_bytes(data: bytes) -> bytes:
    """HTTP chunked body -> bytes (binary-safe)."""
    out = []
    rest = data
    while rest:
        line, _, rest = rest.partition(b"\r\n")
        try:
            n = int(line.strip(), 16)
        except ValueError:
            break
        if n == 0:
            break
        out.append(rest[:n])
        rest = rest[n:]
        if rest.startswith(b"\r\n"):
            rest = rest[2:]
    return b"".join(out) if out else data


def _deframe_data(data: bytes) -> bytes:
    """`DATA <n>\\n<n bytes>` frames -> concatenated payload (best effort)."""
    if not data.startswith(b"DATA "):
        return data
    out = []
    rest = data
    while rest.startswith(b"DATA "):
        line, _, rest = rest.partition(b"\n")
        try:
            n = int(line[5:].strip())
        except ValueError:
            return data
        if n == 0:
            return b"".join(out)
        out.append(rest[:n])
        rest = rest[n:]
        if rest.startswith(b"\r\n"):
            rest = rest[2:]
        elif rest.startswith(b"\n"):
            rest = rest[1:]
    return b"".join(out)


def _clamp(value, lo, hi, default):
    try:
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def capture_pcap(sess, args, captures_dir):
    """Run a pcap capture on the AP and store the stream as a .pcap file
    under captures_dir. Returns a result dict.

    Two engines:
    - "interface" (default): /tcpdump raw_pcap on a Linux interface —
      slow path only (broadcast/control; unicast flows are NSS-offloaded)
    - "air": /pcap_dump on the Click wireless_log pipeline (RADIOTAP) —
      the Dashboard capture path: mirrors ALL 802.11 frames from the
      selected client radios (the evhttpd handler opens log_switch,
      disables monrxfilter, and cleans up afterwards)
    """
    if not sess.dp or not sess.peer_addr:
        return {"ok": False, "error": "no dataplane session"}
    args = args or {}
    engine = str(args.get("engine", "interface"))
    count = _clamp(args.get("count"), 1, 5000, 100)
    duration = _clamp(args.get("duration"), 5, 600, 60)
    expr = str(args.get("expression", "")).strip()
    shash = secrets.token_hex(4)
    if engine == "air":
        radios = re.sub(r"[^0-9,]", "", str(args.get("radios", "1")))
        if not radios:
            radios = "1"
        # the handler opens monN_decap/log_switch for <radios>; the frames
        # are mirrored (radiotap) onto the Click ToHost device named
        # "wireless_log" — that is what tcpdump must listen on
        device = "wireless_log"
        path = (f"/pcap_dump?device={device}&radios={urllib.parse.quote(radios)}"
                f"&y=127&raw_pcap=1&c={count}"
                f"&timeout={duration}&session_hash={shash}")
        if args.get("tx"):
            # include TX frames: handler toggles wifiN tx_monitor and
            # arms the latency-capture path (restored by its cleanup)
            path += "&tx_capture=1"
        if expr:
            path += "&filter=" + urllib.parse.quote(expr, safe=" |()=!<>")
        timeout = duration + 30          # handler setup/teardown overhead
    else:
        device = re.sub(r"[^A-Za-z0-9_]", "", str(args.get("device", "apr1v1")))
        if not device:
            return {"ok": False, "error": "bad device"}
        path = (f"/tcpdump?device={device}&raw_pcap=1&c={count}"
                f"&timeout={duration}&session_hash={shash}")
        if expr:
            path += "&expression=" + urllib.parse.quote(expr, safe=" |()=!<>")
        timeout = duration + 20
    body, complete, elapsed = sess.dp.http_get_ex(
        path, sess.peer_addr, timeout=timeout)
    idx = body.find(b"\r\n\r\n")
    if idx < 0:
        return {"ok": False, "error": "no response from device"}
    head = body[:idx].decode("latin1", "replace")
    m = re.search(r"HTTP/1\.\d (\d+)", head)
    status = int(m.group(1)) if m else 0
    payload = body[idx + 4:]
    if "chunked" in head.lower():
        payload = _dechunk_bytes(payload)
    if not payload.startswith(_PCAP_MAGICS):
        payload = _deframe_data(payload)
    if not payload.startswith(_PCAP_MAGICS):
        preview = payload[:120].decode("utf-8", "replace")
        if status and not (200 <= status < 300):
            return {"ok": False,
                    "error": f"device HTTP {status}: {preview}"}
        return {"ok": False,
                "error": "stream is not pcap (empty capture?): " + preview}
    os.makedirs(captures_dir, exist_ok=True)
    tag = device if engine != "air" else f"air{radios.replace(',', '')}"
    fname = (time.strftime("%Y%m%d-%H%M%S", time.gmtime())
             + f"_{sess.mac.replace(':', '')}_{tag}.pcap")
    fpath = os.path.join(captures_dir, fname)
    with open(fpath, "wb") as fh:
        fh.write(payload)
    return {
        "ok": True,
        "file": fname,
        "size": len(payload),
        "elapsed": round(elapsed, 1),
        "complete": complete,
        "session_hash": shash,
    }
