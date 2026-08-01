#!/usr/bin/env python3
"""Entry point for the Meraki cloud mock.

All runtime configuration lives in data/server.yaml (see settings.py); the
only CLI flags are --config-file and --no-auth. Components stay optional
and independent: config distribution, web UI and nextunnel telemetry
degrade gracefully without each other.
"""

import argparse
import os
import ssl
import sys
import threading
import time

from auth import AuthManager, LoginRateLimiter
from configs import ConfigStore
from devices import DeviceManager
from grpc_server import start_grpc_server, load_tls_credentials
from http_server import make_http_server
from sessions import SessionManager
import settings as settings_mod

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_FILE = os.path.join(HERE, "data", "server.yaml")


def _dplog(msg):
    sys.stderr.write(f"[{time.strftime('%H:%M:%S')}] dataplane: {msg}\n")


def main():
    p = argparse.ArgumentParser(
        description="Mock Meraki cloud (config + web + nextunnel)")
    p.add_argument("--config-file", default=DEFAULT_CONFIG_FILE,
                   help="path to server.yaml")
    p.add_argument("--no-auth", action="store_true",
                   help="disable web login (INSECURE, testing only)")
    args = p.parse_args()

    try:
        cfg = settings_mod.load(args.config_file,
                                allow_missing_auth=args.no_auth)
        if not os.path.isfile(cfg["served_config"]):
            raise settings_mod.SettingsError(
                f"{cfg['served_config']}: served config is missing; "
                f"copy and edit {cfg['served_config']}.example")
    except settings_mod.SettingsError as exc:
        sys.stderr.write(f"config error: {exc}\n")
        sys.exit(2)

    configs = ConfigStore(cfg["served_config"], cfg["configs_dir"])
    devices = DeviceManager(cfg["devices_db"])

    # -- auth -------------------------------------------------------------
    auth = None
    limiter = None
    if args.no_auth:
        sys.stderr.write("WARNING: web authentication DISABLED "
                         "(--no-auth)\n")
    else:
        a = cfg["auth"]
        auth = AuthManager(a["username"], password=a.get("password", ""),
                           password_hash=a.get("password_hash", ""))
        if a.get("password"):
            sys.stderr.write("note: plaintext password in config; hashed "
                             "in memory (consider password_hash)\n")
        limiter = LoginRateLimiter()

    # -- inject cert defaults (config-driven payload) ---------------------
    ca_path = cfg.get("ca_cert", "")
    if os.path.isfile(ca_path):
        with open(ca_path, "r", encoding="utf-8") as fh:
            ca_pem = fh.read()
        current = configs.load()["cfg"]
        if "inject_cert_cert" not in current:
            import base64 as _b64
            configs.save(form={
                "nextunnel_enabled": "true",
                "inject_cert_enabled": "true",
                "inject_cert_addr": cfg["nextunnel"]["advertise_addr"],
                "inject_cert_name": cfg["nextunnel"]["advertise_name"],
                "inject_cert_ipv6": cfg["nextunnel"]["overlay_addr"],
                "inject_cert_cert": _b64.b64encode(
                    ca_pem.encode("utf-8")).decode("ascii"),
            })

    # -- event logs --------------------------------------------------------
    eventlog = None
    tunnel_eventlog = None
    if cfg["events"]["enabled"]:
        try:
            from eventlog import EventLog
            eventlog = EventLog()
            tunnel_eventlog = EventLog()
        except Exception as exc:
            sys.stderr.write(f"WARNING: eventlog unavailable: {exc}\n")
            eventlog = tunnel_eventlog = None

    # -- nextunnel sessions -------------------------------------------------
    nt = cfg["nextunnel"]
    sessions = None
    if nt["enabled"] and nt["grpc_port"]:
        def udp_factory(mac):
            if tunnel_eventlog is None:
                return None
            return lambda src, sport, dport, payload, mac=mac: \
                tunnel_eventlog.feed_udp(mac, src, sport, dport, payload)

        sessions = SessionManager(
            backend_name=nt["advertise_name"],
            overlay_addr=nt["overlay_addr"],
            udp_handler_factory=udp_factory,
            log=_dplog,
            want_dataplane=nt["dataplane"],
        )

    # -- pollers ------------------------------------------------------------
    intervals = cfg["poll_intervals"]
    telemetry = None
    if sessions and nt["dataplane"] and tunnel_eventlog:
        try:
            from handlers.events import TelemetryPoller
            telemetry = TelemetryPoller(
                sessions, tunnel_eventlog, interval=intervals["telemetry"],
                log=_dplog)
            telemetry.start()
        except Exception as exc:
            sys.stderr.write(f"WARNING: telemetry poller unavailable: {exc}\n")

    clients_tracker = None
    if sessions and nt["dataplane"]:
        try:
            from handlers.clients import ClientsTracker
            clients_tracker = ClientsTracker(
                sessions, interval=intervals["clients"], log=_dplog)
            clients_tracker.start()
        except Exception as exc:
            sys.stderr.write(f"WARNING: clients tracker unavailable: {exc}\n")

    wids_tracker = None
    if sessions and nt["dataplane"]:
        try:
            from handlers.wids import WidsTracker
            wids_tracker = WidsTracker(
                sessions, interval=intervals["wids"], log=_dplog)
            wids_tracker.start()
        except Exception as exc:
            sys.stderr.write(f"WARNING: wids tracker unavailable: {exc}\n")

    def _start_poller(attr, cls_path, interval):
        """Optional poller: import, instantiate, start; warn-only on failure."""
        if not (sessions and nt["dataplane"]):
            return None
        try:
            import importlib
            mod_name, cls_name = cls_path.rsplit(".", 1)
            cls = getattr(importlib.import_module(mod_name), cls_name)
            poller = cls(sessions, interval=interval, log=_dplog)
            poller.start()
            return poller
        except Exception as exc:
            sys.stderr.write(f"WARNING: {attr} poller unavailable: {exc}\n")
            return None

    radio_status = _start_poller(
        "radio_status", "handlers.radio_status.RadioStatusPoller",
        intervals.get("radio_status", 30))
    wireless_health = _start_poller(
        "wireless_health", "handlers.wireless_health.WirelessHealthPoller",
        intervals.get("wireless_health", 30))
    rf_env = _start_poller(
        "rf_env", "handlers.rf_environment.RfEnvironmentPoller",
        intervals.get("rf_env", 60))
    ble_tracker = _start_poller(
        "ble", "handlers.ble.BleTracker", intervals.get("ble", 60))
    uplink = _start_poller(
        "uplink", "handlers.uplink.UplinkPoller", intervals.get("uplink", 60))

    syslog_receiver = None
    if eventlog and cfg["events"]["syslog_port"]:
        try:
            from events_server import SyslogReceiver
            syslog_receiver = SyslogReceiver(
                eventlog, devices=devices, bind=cfg["bind"],
                port=cfg["events"]["syslog_port"], log=_dplog)
            if not syslog_receiver.start():
                syslog_receiver = None
        except Exception as exc:
            sys.stderr.write(f"WARNING: syslog receiver unavailable: {exc}\n")
            syslog_receiver = None

    tcp_test_srv = None
    if cfg.get("tcp_test_port"):
        try:
            from tcp_test_server import TcpTestServer
            tcp_test_srv = TcpTestServer(port=cfg["tcp_test_port"],
                                         bind=cfg["bind"], log=_dplog)
            if not tcp_test_srv.start():
                tcp_test_srv = None
        except Exception as exc:
            sys.stderr.write(f"WARNING: tcp_test server unavailable: {exc}\n")
            tcp_test_srv = None

    # -- HTTP server(s): config channel (plain HTTP) + web UI (HTTP/TLS) -----
    http_kwargs = dict(
        configs=configs, devices=devices, sessions=sessions,
        auth=auth, limiter=limiter, settings_dict=cfg,
        backoff=cfg["backoff"],
        eventlog=eventlog, tunnel_eventlog=tunnel_eventlog,
        clients_tracker=clients_tracker,
        wids_tracker=wids_tracker, syslog_receiver=syslog_receiver,
        radio_status=radio_status, wireless_health=wireless_health,
        rf_env=rf_env, ble_tracker=ble_tracker, uplink=uplink,
    )
    plain_httpd = None
    if cfg["tls"]:
        # Keep plaintext only for the AP config channel. Credentials, session
        # cookies and authenticated APIs stay on the TLS listener.
        plain_httpd = make_http_server(
            cfg["bind"], cfg["http_port"], web_enabled=False, **http_kwargs)
        ui_httpd = make_http_server(cfg["bind"], cfg["https_port"],
                                    **http_kwargs)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg["cert"], cfg["key"])
        ui_httpd.socket = ctx.wrap_socket(ui_httpd.socket, server_side=True)
    else:
        ui_httpd = make_http_server(cfg["bind"], cfg["http_port"],
                                    **http_kwargs)

    # -- gRPC nextunnel server ----------------------------------------------
    grpc_server = None
    if sessions:
        creds = None
        if not nt["insecure"]:
            creds = load_tls_credentials(cfg["ca_cert"], cfg["cert"],
                                         cfg["key"])
        grpc_server = start_grpc_server(
            cfg["bind"], nt["grpc_port"], devices, sessions,
            credentials=creds)

    auth_s = 'OFF' if auth is None else 'on, user=' + auth.username
    print(f"config endpoint at http://{cfg['bind']}:{cfg['http_port']}"
          f"/config/node")
    if cfg["tls"]:
        print(f"web UI at https://{cfg['bind']}:{cfg['https_port']}/ "
              f"({auth_s}); plaintext port is config-only")
    else:
        print(f"web UI at http://{cfg['bind']}:{cfg['http_port']}/ ({auth_s})")
    if sessions:
        print(f"nextunnel gRPC on {cfg['bind']}:{nt['grpc_port']}")
        print(f"overlay dataplane: "
              f"{'enabled addr=' + nt['overlay_addr'] if nt['dataplane'] else 'disabled'}")
    print(f"eventlog: {'enabled' if eventlog else 'disabled'}")
    print(f"syslog receiver: "
          f"{'udp/' + str(cfg['events']['syslog_port']) if syslog_receiver else 'disabled'}")
    print(f"tcp_test server: "
          f"{'tcp/' + str(cfg['tcp_test_port']) if tcp_test_srv else 'disabled'}")
    print(f"wids tracker: {'enabled' if wids_tracker else 'disabled'}")
    print(f"clients tracker: {'enabled' if clients_tracker else 'disabled'}")
    if ca_path and os.path.isfile(ca_path):
        print("inject cert (mock CA) available: " + ca_path)
    try:
        if plain_httpd is not None:
            threading.Thread(target=plain_httpd.serve_forever,
                             daemon=True).start()
        ui_httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down")
    finally:
        for poller in (telemetry, clients_tracker, wids_tracker,
                       radio_status, wireless_health, rf_env,
                       ble_tracker, uplink):
            if poller:
                poller.stop()
        if syslog_receiver:
            syslog_receiver.stop()
        if tcp_test_srv:
            tcp_test_srv.stop()
        if grpc_server:
            grpc_server.stop(2)
        ui_httpd.shutdown()
        ui_httpd.server_close()
        if plain_httpd is not None:
            plain_httpd.shutdown()
            plain_httpd.server_close()


if __name__ == "__main__":
    main()
