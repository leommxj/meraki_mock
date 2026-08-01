#!/usr/bin/env python3
"""HTTP config channel + web UI. stdlib only.

Three access tiers:
- /config/node         : device channel, no login possible or required;
                         per-device policy decides 200 vs 404
- /login, /logout, /static/* : authentication endpoints and public assets
- / + /api/*           : web UI and JSON API, login required
                         (unless --no-auth)
"""

import html
import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlparse

import bootstrap
from configs import ConfigStore
from devices import norm_mac

MAX_REQUEST_BODY = 2 * 1024 * 1024


# --------------------------------------------------------------------- helpers

def _local_ip_towards(ip):
    """Local IP this host uses to reach `ip` (UDP connect trick)."""
    if not ip:
        return None
    import socket as _s
    try:
        s = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
        s.connect((ip, 80))
        local = s.getsockname()[0]
        s.close()
        return local
    except OSError:
        return None


def _static_path(rel):
    return os.path.join(os.path.dirname(__file__), "static", rel)


def _read_static(rel):
    try:
        with open(_static_path(rel), "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


# --------------------------------------------------------------------- handler

class Handler(BaseHTTPRequestHandler):
    server_version = "MerakiMock/2.0"
    protocol_version = "HTTP/1.1"

    # ----------------------------------------------------------- helpers

    def _ctx(self):
        return self.server.ctx

    def _send(self, code, body, ctype="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200, extra=None):
        self._send(code, json.dumps(obj), "application/json", extra)

    def _redirect(self, location, cookie=None):
        headers = {"Location": location}
        if cookie:
            headers["Set-Cookie"] = cookie
        self._send(303, "", extra=headers)

    def _require_auth(self, api_only):
        ctx = self._ctx()
        if ctx.auth is None:
            return True
        token = ctx.auth.token_from_cookie(self.headers.get("Cookie", ""))
        if token and ctx.auth.validate(token):
            return True
        # POST bodies have not been consumed yet. Closing the HTTP/1.1
        # connection prevents those bytes becoming a second request.
        self.close_connection = True
        if api_only:
            self.send_error(401, "Unauthorized")
            return False
        self._redirect("/login")
        return False

    def _authed(self):
        ctx = self._ctx()
        if ctx.auth is None:
            return True
        token = ctx.auth.token_from_cookie(self.headers.get("Cookie", ""))
        return bool(token and ctx.auth.validate(token))

    def _require_web_listener(self):
        if self._ctx().web_enabled:
            return True
        self.close_connection = True
        self._send(426, "HTTPS required for the web UI and API",
                   extra={"Connection": "close"})
        return False

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise ValueError("invalid Content-Length")
        if length < 0 or length > MAX_REQUEST_BODY:
            raise ValueError("request body is too large")
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("incomplete request body")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("request body must be UTF-8")

    def _read_json(self):
        raw = self._read_body()
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            raise ValueError("invalid JSON body")
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _read_json_or_error(self):
        try:
            return self._read_json()
        except ValueError as exc:
            self._json({"error": str(exc)}, code=400)
            return None

    # ----------------------------------------------------------- routing

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        if path == "/config/node":
            return self._serve_config(url)
        if not self._require_web_listener():
            return
        if path.startswith("/static/"):
            return self._serve_static(path[8:])
        if path == "/login":
            if self._authed():
                return self._redirect("/")
            return self._serve_login()
        seg = [s for s in path.split("/") if s]
        is_api = seg[:1] == ["api"]
        if not self._require_auth(is_api):
            return
        if path == "/":
            return self._serve_index()
        if path == "/bootstrap":
            return self._bootstrap_page({})
        if not is_api:
            return self._send(404, "not found")
        ctx = self._ctx()
        # /api/devices/<mac>/<name>
        if len(seg) >= 3 and seg[1] == "devices":
            mac = unquote(seg[2])
            name = "/".join(seg[3:])
            return self._device_get(mac, name, url)
        # /api/captures/<file>  (download)
        if len(seg) == 3 and seg[1] == "captures":
            return self._serve_capture_download(unquote(seg[2]))
        routes = {
            "devices": lambda: self._json(ctx.devices.list()),
            "config": lambda: self._json(ctx.configs.load()),
            "config/current": lambda: self._send(200, ctx.configs.raw()),
            "config/schema": self._serve_config_schema,
            "nextunnel": self._serve_nextunnel,
            "tunnel": self._serve_tunnel,
            "tunnel/http_get": lambda: self._tunnel_http_get(url),
            "events": lambda: self._serve_events(None),
            "tunnel_events": lambda: self._serve_tunnel_events(None),
            "clients": lambda: self._serve_clients(None),
            "wids": lambda: self._serve_wids(None),
            "radio_status": lambda: self._serve_radio_status(None),
            "wireless_health": lambda: self._serve_wireless_health(None),
            "rf_environment": lambda: self._serve_rf_env(None),
            "ble": lambda: self._serve_ble(None),
            "uplink": lambda: self._serve_uplink(None),
            "captures": lambda: self._serve_captures(),
            "server_info": lambda: self._json(ctx.server_info()),
        }
        name = "/".join(seg[1:])
        fn = routes.get(name)
        if fn:
            return fn()
        self._send(404, "not found")

    def _delete_capture(self, name):
        # path 校验：basename 去路径分量 + .pcap 后缀 + realpath 前缀检查
        name = os.path.basename(name)
        if not name.endswith(".pcap"):
            return self._json({"error": "invalid name"}, code=400)
        cdir = os.path.realpath(self._captures_dir())
        fpath = os.path.realpath(os.path.join(cdir, name))
        if fpath != os.path.join(cdir, name) or \
           not fpath.startswith(cdir + os.sep):
            return self._json({"error": "invalid name"}, code=400)
        try:
            os.remove(fpath)
        except FileNotFoundError:
            return self._json({"error": "not found"}, code=404)
        except OSError as exc:
            return self._json({"error": str(exc)}, code=500)
        self.log_message("capture deleted: %s", name)
        return self._json({"ok": True})

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path
        if not self._require_web_listener():
            return
        if path == "/login":
            return self._login()
        if path == "/logout":
            return self._logout()
        seg = [s for s in path.split("/") if s]
        is_api = seg[:1] == ["api"]
        if not is_api and path not in ("/bootstrap", "/bootstrap/download"):
            return self._send(404, "not found")
        if not self._require_auth(is_api):
            return
        if path == "/bootstrap":
            return self._bootstrap_render(download=False)
        if path == "/bootstrap/download":
            return self._bootstrap_render(download=True)
        ctx = self._ctx()
        if len(seg) >= 3 and seg[1] == "devices":
            mac = unquote(seg[2])
            name = "/".join(seg[3:])
            return self._device_post(mac, name)
        name = "/".join(seg[1:])
        if name in ("config", "config/preview", "config/raw"):
            data = self._read_json_or_error()
            if data is None:
                return
            try:
                if name == "config":
                    return self._json(ctx.configs.save(
                        data.get("form"), data.get("overrides"),
                        data.get("append")))
                if name == "config/preview":
                    text, warnings = ctx.configs.preview(
                        data.get("form"), data.get("overrides"),
                        data.get("append"))
                    return self._json({"text": text, "warnings": warnings})
                if "text" not in data or not isinstance(data["text"], str):
                    return self._json(
                        {"error": "text must be a string"}, code=400)
                return self._json(ctx.configs.save_raw(data["text"]))
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
        self._send(404, "not found")

    def do_DELETE(self):
        if not self._require_web_listener():
            return
        url = urlparse(self.path)
        seg = [s for s in url.path.split("/") if s]
        if seg[:1] != ["api"]:
            return self._send(404, "not found")
        if not self._require_auth(True):
            return
        if len(seg) == 3 and seg[1] == "captures":
            return self._delete_capture(unquote(seg[2]))
        if len(seg) == 3 and seg[1] == "devices":
            try:
                existed = self._ctx().devices.remove(unquote(seg[2]))
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
            return self._json({"ok": True, "existed": existed})
        if len(seg) == 4 and seg[1] == "devices" and seg[3] == "config":
            try:
                self._ctx().configs.delete_override(norm_mac(unquote(seg[2])))
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
            return self._json({"ok": True})
        self._send(404, "not found")

    # ----------------------------------------------------------- static

    def _serve_static(self, rel):
        root = os.path.realpath(_static_path(""))
        path = os.path.realpath(os.path.join(root, rel))
        try:
            inside_root = os.path.commonpath((root, path)) == root
        except ValueError:
            inside_root = False
        if not inside_root or not os.path.isfile(path):
            return self._send(404, "not found")
        ct = {
            ".css": "text/css",
            ".js": "application/javascript",
            ".html": "text/html",
        }.get(os.path.splitext(rel)[1], "text/plain")
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            return self._send(404, "not found")
        self._send(200, data, ct, {"Cache-Control": "no-store"})

    def _serve_index(self):
        text = _read_static("index.html")
        if text is None:
            return self._send(500, "index.html missing")
        self._send(200, text, "text/html", {"Cache-Control": "no-store"})

    def _serve_login(self):
        text = _read_static("login.html")
        if text is None:
            return self._send(500, "login.html missing")
        self._send(200, text.replace("__ERROR__", ""), "text/html")

    # ----------------------------------------------------------- auth

    def _login(self):
        ctx = self._ctx()
        if ctx.auth is None:
            return self._redirect("/")
        try:
            raw = self._read_body()
        except ValueError as exc:
            return self._send(400, str(exc))
        ip = self.client_address[0]
        if not ctx.limiter.allow(ip):
            wait = int(ctx.limiter.locked_for(ip)) + 1
            return self._send(429, f"too many failures, retry in {wait}s")
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0]
        is_json = (content_type.lower() == "application/json" or
                   raw.lstrip().startswith(("{", "[")))
        if is_json:
            try:
                data = json.loads(raw)
            except ValueError:
                return self._send(400, "invalid JSON login request")
            if not isinstance(data, dict):
                return self._send(400, "login request must be an object")
            username = data.get("username", "")
            password = data.get("password", "")
        else:
            params = dict(parse_qsl(raw))
            username = params.get("username", "")
            password = params.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str):
            return self._send(400, "username and password must be strings")
        if ctx.auth.check(username, password):
            ctx.limiter.record_success(ip)
            token = ctx.auth.create_session()
            secure = isinstance(self.connection, ssl.SSLSocket)
            return self._redirect(
                "/", cookie=ctx.auth.session_cookie(token, secure=secure))
        ctx.limiter.record_fail(ip)
        text = _read_static("login.html")
        if text is None:
            return self._send(500, "login.html missing")
        self._send(401, text.replace("__ERROR__",
                                     '<p class="err">Invalid credentials</p>'),
                   "text/html")

    def _logout(self):
        ctx = self._ctx()
        cookie = None
        if ctx.auth is not None:
            token = ctx.auth.token_from_cookie(self.headers.get("Cookie", ""))
            if token:
                ctx.auth.revoke(token)
            cookie = ctx.auth.clear_cookie()
        self._redirect("/login", cookie=cookie)

    # ------------------------------------------------------ scoped GETs

    def _device_get(self, mac, name, url):
        ctx = self._ctx()
        try:
            mac = norm_mac(mac)
        except ValueError as exc:
            return self._json({"error": str(exc)}, code=400)
        if name == "config":
            info = ctx.configs.load(mac)
            info["mac"] = mac
            info["has_override"] = ctx.configs.has_override(mac)
            info["text"] = ctx.configs.raw(mac).decode("utf-8", "replace")
            return self._json(info)
        if name == "events":
            return self._serve_events(mac)
        if name == "tunnel_events":
            return self._serve_tunnel_events(mac)
        if name == "clients":
            return self._serve_clients(mac)
        if name == "wids":
            return self._serve_wids(mac)
        if name == "radio_status":
            return self._serve_radio_status(mac)
        if name == "wireless_health":
            return self._serve_wireless_health(mac)
        if name == "rf_environment":
            return self._serve_rf_env(mac)
        if name == "ble":
            return self._serve_ble(mac)
        if name == "uplink":
            return self._serve_uplink(mac)
        if name == "nextunnel":
            sess = ctx.sessions.get(mac) if ctx.sessions else None
            return self._json({"enabled": ctx.sessions is not None,
                               "session": sess.status() if sess else None})
        if name == "msglog":
            return self._serve_msglog(mac)
        if name == "tunnel":
            sess = ctx.sessions.get(mac) if ctx.sessions else None
            if not sess or not sess.dp:
                return self._json({"enabled": False})
            s = sess.dp.status()
            s["enabled"] = True
            return self._json(s)
        self._send(404, "not found")

    def _device_post(self, mac, name):
        ctx = self._ctx()
        try:
            mac = norm_mac(mac)
        except ValueError as exc:
            return self._json({"error": str(exc)}, code=400)
        data = self._read_json_or_error()
        if data is None:
            return
        if name == "policy":
            try:
                d = ctx.devices.set_policy(
                    mac,
                    serve_config=data.get("serve_config"),
                    accept_nextunnel=data.get("accept_nextunnel"),
                    alias=data.get("alias"))
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
            self.log_message("policy %s serve=%s tunnel=%s alias=%r", mac,
                             d["serve_config"], d["accept_nextunnel"],
                             d["alias"])
            return self._json({"ok": True})
        if name == "livetools/run":
            sess = ctx.sessions.get(mac) if ctx.sessions else None
            if not sess or not sess.dp:
                return self._json({"error": "no dataplane session"},
                                  code=404)
            from handlers.livetools import run_tool
            device_ip = (ctx.devices.find(mac) or {}).get("ip", "")
            mock_ip = _local_ip_towards(device_ip) or \
                self.connection.getsockname()[0]
            result = run_tool(sess, str(data.get("tool", "")),
                              data.get("args"), mock_ip=mock_ip)
            return self._json(result)
        if name == "livetools/stop":
            sess = ctx.sessions.get(mac) if ctx.sessions else None
            if not sess or not sess.dp:
                return self._json({"error": "no dataplane session"},
                                  code=404)
            from handlers.livetools import stop_tool
            ok, msg = stop_tool(sess, str(data.get("session_hash", "")))
            return self._json({"ok": ok, "message": msg})
        if name == "livetools/capture":
            sess = ctx.sessions.get(mac) if ctx.sessions else None
            if not sess or not sess.dp:
                return self._json({"error": "no dataplane session"},
                                  code=404)
            from handlers.livetools import capture_pcap
            base = os.path.dirname(ctx.settings_dict.get("devices_db",
                                                         "data/devices.json"))
            result = capture_pcap(sess, data.get("args"),
                                  os.path.join(base, "captures"))
            return self._json(result)
        if name == "ip_allowlist":
            if "allow" not in data:
                return self._json({"error": "allow is required"}, code=400)
            try:
                entries = ctx.devices.set_ip_allowlist(mac, data["allow"])
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
            return self._json({"ok": True, "allow": entries})
        if name == "config":
            try:
                if not ctx.configs.has_override(mac):
                    ctx.configs.create_override(mac)
                return self._json(ctx.configs.save(
                    data.get("form"), data.get("overrides"),
                    data.get("append"), mac))
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
        if name == "config/preview":
            try:
                text, warnings = ctx.configs.preview(
                    data.get("form"), data.get("overrides"),
                    data.get("append"), mac)
            except ValueError as exc:
                return self._json({"error": str(exc)}, code=400)
            return self._json({"text": text, "warnings": warnings})
        if name == "config/raw":
            if "text" not in data or not isinstance(data["text"], str):
                return self._json({"error": "text must be a string"},
                                  code=400)
            return self._json(ctx.configs.save_raw(data["text"], mac))
        if name == "config/override":
            ctx.configs.create_override(mac)
            return self._json({"ok": True})
        if name == "msglog":
            return self._set_msglog(mac, data)
        self._send(404, "not found")

    # ------------------------------------------------------ API handlers

    def _serve_config_schema(self):
        ctx = self._ctx()
        radios = [{"id": i, "title": t}
                  for i, t, _w, _m in ConfigStore.RADIOS]
        vap_fields = [list(f) for f in ConfigStore.VAP_FIELDS
                      if not f[0].startswith("enabled_wifi")]
        fields = []
        for key, group, label, kind, choices, sub in ConfigStore.FIELDS:
            if kind == "choice":
                choices = [list(c) if isinstance(c, tuple) else c
                           for c in choices]
            elif kind == "bool":
                choices = [("true", "true"), ("false", "false")]
            d = {"key": key, "group": group, "label": label,
                 "kind": kind, "choices": choices, "sub": sub}
            if key in ConfigStore.MOCK_KEYS:
                d["mock"] = True
            fields.append(d)
        for key, group, label, kind, choices, sub in ConfigStore.RADIO_FIELDS:
            choices = [list(c) if isinstance(c, tuple) else c
                       for c in choices] if kind == "choice" else choices
            fields.append({"key": key, "group": group, "label": label,
                           "kind": kind, "choices": choices, "sub": sub})
        self._json({"radios": radios, "vap_fields": vap_fields,
                    "fields": fields, "groups": list(ConfigStore.GROUPS)})

    def _serve_config(self, url):
        ctx = self._ctx()
        params = dict(parse_qsl(url.query))
        try:
            mac = norm_mac(params.get("mac", ""))
        except ValueError:
            return self._send(404, "no config for this device\n")
        build = params.get("build", "")
        board = params.get("board", "")
        reason = params.get("reason", "")
        device = ctx.devices.record_fetch(
            self.client_address[0], {"mac": mac, "build": build,
                                     "board": board})
        policy = ctx.devices.get_policy(mac)
        ip_ok = ctx.devices.config_ip_allowed(mac, self.client_address[0])
        self.log_message(
            "config fetch mac=%s build=%s board=%s reason=%s serve=%s ip_ok=%s",
            mac, build, board, reason, policy["serve_config"], ip_ok)
        reject_headers = {}
        if ctx.backoff > 0:
            reject_headers["X-Backoff-For"] = str(ctx.backoff)
        if not ip_ok:
            ctx.devices.record_config_denied(mac)
            self.log_message("config fetch from %s rejected by ip_allowlist",
                             self.client_address[0])
            return self._send(
                404, "no config for this device\n", "text/plain",
                {**reject_headers, "X-Config-Fetch": "denied"})
        if not policy["serve_config"]:
            ctx.devices.record_config_denied(mac)
            return self._send(
                404, "no config for this device\n", "text/plain",
                {**reject_headers, "X-Config-Fetch": "disabled"})
        headers = {"Content-Type": "text/plain"}
        if device.get("config_etag"):
            headers["ETag"] = device["config_etag"]
        self._send(200, ctx.configs.raw(mac), "text/plain", headers)

    def _serve_nextunnel(self):
        ctx = self._ctx()
        out = {"enabled": ctx.sessions is not None,
               "sessions": ctx.sessions.status_all() if ctx.sessions else {}}
        self._json(out)

    def _serve_tunnel(self):
        ctx = self._ctx()
        if ctx.sessions is None:
            return self._json({"enabled": False})
        out = {"enabled": True}
        for mac, sess in ctx.sessions.status_all().items():
            if sess.get("dataplane"):
                out[mac] = sess["dataplane"]
        self._json(out)

    def _tunnel_http_get(self, url):
        ctx = self._ctx()
        if ctx.sessions is None:
            return self._json({"error": "dataplane not enabled"}, code=503)
        params = dict(parse_qsl(url.query))
        path = params.get("path", "/")
        try:
            port = int(params.get("port", 7749))
        except ValueError:
            return self._json({"error": "invalid port"}, code=400)
        mac = params.get("mac")
        if not mac:
            for s in ctx.sessions.active():
                mac = s.mac
                break
        sess = ctx.sessions.get(mac) if mac else None
        if not sess or not sess.dp:
            return self._json({"error": "no dataplane session"}, code=404)
        try:
            data = sess.dp.http_get(path, sess.peer_addr, port)
        except Exception as exc:
            return self._json({"error": str(exc)}, code=502)
        if data is None:
            return self._json({"error": "dataplane timeout (AP may not be reachable over overlay)"}, code=504)
        self._send(200, data, "text/plain")

    def _serve_events(self, mac):
        ctx = self._ctx()
        ev = []
        if ctx.eventlog:
            device = ctx.devices.find(mac) if mac else None
            src = (device or {}).get("ip", "")
            ev = ctx.eventlog.list(mac=mac, src=src)
        self._json(ev)

    def _serve_tunnel_events(self, mac):
        ctx = self._ctx()
        ev = []
        if ctx.tunnel_eventlog:
            ev = ctx.tunnel_eventlog.list(mac=mac)
        self._json(ev)

    def _serve_clients(self, mac):
        ctx = self._ctx()
        out = []
        if ctx.clients_tracker:
            out = ctx.clients_tracker.list(mac)
        self._json(out)

    def _serve_wids(self, mac):
        ctx = self._ctx()
        out = {}
        if ctx.wids_tracker:
            out = ctx.wids_tracker.list(mac)
        self._json(out)

    def _serve_radio_status(self, mac):
        ctx = self._ctx()
        rows = ctx.radio_status.list(mac) if ctx.radio_status else []
        # annotate each radio with the CONFIGURED power limit for contrast
        # with the driver's regulatory/board caps collected by the poller
        for row in rows:
            try:
                cfg = ctx.configs.load(row["ap"])["cfg"]
            except Exception:
                cfg = {}
            row["power_cfg_dbm"] = cfg.get(
                "tx_power_limit_wifi" + row["radio"][-1], "")
        self._json(rows)

    def _serve_wireless_health(self, mac):
        ctx = self._ctx()
        out = {"clients": [], "alerts": [], "clients_alerting": 0}
        if ctx.wireless_health:
            out = ctx.wireless_health.list(mac)
        self._json(out)

    def _serve_rf_env(self, mac):
        ctx = self._ctx()
        out = []
        if ctx.rf_env:
            out = ctx.rf_env.list(mac)
        self._json(out)

    def _serve_ble(self, mac):
        ctx = self._ctx()
        out = []
        if ctx.ble_tracker:
            out = ctx.ble_tracker.list(mac)
        self._json(out)

    def _serve_uplink(self, mac):
        ctx = self._ctx()
        out = []
        if ctx.uplink:
            out = ctx.uplink.list(mac)
        self._json(out)

    def _captures_dir(self):
        ctx = self._ctx()
        base = os.path.dirname(ctx.settings_dict.get("devices_db",
                                                     "data/devices.json"))
        return os.path.join(base, "captures")

    def _serve_captures(self):
        out = []
        cdir = self._captures_dir()
        try:
            for name in os.listdir(cdir):
                if not name.endswith(".pcap"):
                    continue
                st = os.stat(os.path.join(cdir, name))
                out.append({"name": name, "size": st.st_size,
                            "mtime": st.st_mtime})
        except OSError:
            pass
        out.sort(key=lambda f: f["mtime"], reverse=True)
        self._json(out)

    def _serve_capture_download(self, name):
        name = os.path.basename(name)
        if not name.endswith(".pcap"):
            return self._send(404, "not found")
        fpath = os.path.join(self._captures_dir(), name)
        try:
            with open(fpath, "rb") as fh:
                data = fh.read()
        except OSError:
            return self._send(404, "not found")
        self.send_response(200)
        self.send_header("Content-Type", "application/vnd.tcpdump.pcap")
        self.send_header("Content-Disposition",
                         f'attachment; filename="{name}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_msglog(self, mac):
        ctx = self._ctx()
        sess = ctx.sessions.get(mac) if ctx.sessions else None
        if not sess:
            return self._json({"available": False})
        st = sess.msglog_state()
        st["available"] = True
        return self._json(st)

    def _set_msglog(self, mac, data):
        ctx = self._ctx()
        sess = ctx.sessions.get(mac) if ctx.sessions else None
        if not sess:
            return self._json({"error": "no session for this device"},
                              code=404)
        enabled = data.get("enabled")
        if not isinstance(enabled, bool):
            return self._json({"error": "enabled must be a boolean"},
                              code=400)
        sess.set_msglog(enabled)
        self.log_message("msglog %s %s", mac, "on" if enabled else "off")
        return self._json({"ok": True, "enabled": enabled})

    # ----------------------------------------------------------- bootstrap

    def _bootstrap_page(self, errors=None, code=200):
        text = _read_static("bootstrap.html") or \
            "<html><body><h1>Bootstrap config.local</h1></body></html>"
        message = (errors or {}).get("error", "")
        content = f'<p class="err">{html.escape(message)}</p>' if message else ""
        self._send(code, text.replace("__CONTENT__", content), "text/html")

    def _bootstrap_render(self, download=False):
        try:
            raw = self._read_body()
        except ValueError as exc:
            return self._bootstrap_page({"error": str(exc)}, code=400)
        if self.headers.get("Content-Type", "").startswith("application/json"):
            try:
                data = json.loads(raw) if raw else {}
            except ValueError:
                return self._bootstrap_page(
                    {"error": "invalid JSON body"}, code=400)
            if not isinstance(data, dict):
                return self._bootstrap_page(
                    {"error": "JSON body must be an object"}, code=400)
        else:
            data = dict(parse_qsl(raw))
        ssh_key = str(data.get("ssh_key", "")).strip()
        try:
            text = bootstrap.render_config_local(ssh_pubkey=ssh_key)
        except ValueError as exc:
            return self._bootstrap_page({"error": str(exc)}, code=400)
        if download:
            return self._send(200, text, "text/plain",
                              {"Content-Disposition":
                               'attachment; filename="config.local"'})
        self._send(200, text, "text/plain")

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s %s\n" % (
            time.strftime("%H:%M:%S"), self.client_address[0], fmt % args))


# --------------------------------------------------------------------- context

class _Ctx:
    def __init__(self, **kw):
        self.__dict__.update(kw)

    def server_info(self):
        import settings as _settings
        info = {"settings": _settings.summary(self.settings_dict),
                "auth_enabled": self.auth is not None,
                "syslog_receiver": (self.syslog_receiver.status()
                                    if self.syslog_receiver else None),
                "inject_cert":
                    self.configs.load()["cfg"].get(
                        "inject_cert_enabled") == "true"}
        return info


# --------------------------------------------------------------------- factory

def make_http_server(bind, port, *, configs, devices, sessions=None,
                     auth=None, limiter=None, settings_dict=None,
                     backoff=0, web_enabled=True,
                     eventlog=None, clients_tracker=None,
                     wids_tracker=None, syslog_receiver=None,
                     tunnel_eventlog=None, radio_status=None,
                     wireless_health=None, rf_env=None,
                     ble_tracker=None, uplink=None):
    httpd = ThreadingHTTPServer((bind, port), Handler)
    httpd.ctx = _Ctx(
        configs=configs, devices=devices, sessions=sessions,
        auth=auth, limiter=limiter, settings_dict=settings_dict or {},
        backoff=backoff, web_enabled=web_enabled,
        eventlog=eventlog, clients_tracker=clients_tracker,
        wids_tracker=wids_tracker, syslog_receiver=syslog_receiver,
        tunnel_eventlog=tunnel_eventlog,
        radio_status=radio_status, wireless_health=wireless_health,
        rf_env=rf_env, ble_tracker=ble_tracker, uplink=uplink,
    )
    return httpd
