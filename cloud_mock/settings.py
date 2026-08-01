#!/usr/bin/env python3
"""Server configuration file (data/server.yaml) loading/generation.

All cloud_mock runtime options live in a single YAML file so deployments
are reproducible and reviewable. Relative paths inside the file resolve
against the directory containing the file itself.

If the file is missing it is generated with default values and a random
web password (printed to stderr once, file mode 0600). If the file exists
but has no `auth` section, loading fails — authentication must be an
explicit choice (`--no-auth` bypasses this in server.py).
"""

import copy
import os
import secrets
import stat
import sys

import yaml


class SettingsError(Exception):
    pass


DEFAULTS = {
    "bind": "0.0.0.0",
    "http_port": 9999,
    "tls": False,
    "https_port": 8443,
    "cert": "certs/server.crt",
    "key": "certs/server.key",
    "ca_cert": "certs/mock-ca.crt",
    "served_config": "configs.d/served_config",
    "configs_dir": "configs.d",
    "devices_db": "devices.json",
    "backoff": 0,
    "auth": None,  # required: {"username": ..., "password"|"password_hash": ...}
    "nextunnel": {
        "enabled": True,
        "grpc_port": 50051,
        "insecure": False,
        "advertise_addr": "127.0.0.1:50051",
        "advertise_name": "nextunnel.mock.meraki.com",
        "overlay_addr": "fd0a:9b09:1f7:1::3",
        "dataplane": True,
    },
    "events": {
        "enabled": True,
        "syslog_port": 5514,
    },
    "tcp_test_port": 7752,
    "poll_intervals": {
        "telemetry": 30,
        "clients": 30,
        "wids": 60,
        "radio_status": 30,
        "wireless_health": 30,
        "rf_env": 60,
        "ble": 60,
        "uplink": 60,
    },
}

# Paths resolved relative to the config file directory.
_PATH_KEYS = ("cert", "key", "ca_cert", "served_config", "configs_dir",
              "devices_db")


def _template(password: str) -> str:
    return f"""# Meraki cloud_mock server configuration.
# Relative paths resolve against the directory containing this file.

bind: 0.0.0.0
http_port: 9999
tls: false                # true = serve Web/API only on https_port;
                          # http_port keeps only the AP config channel
https_port: 8443
cert: certs/server.crt
key: certs/server.key
ca_cert: certs/mock-ca.crt

served_config: configs.d/served_config  # default config returned to APs
configs_dir: configs.d         # per-device config overrides (<mac>/config)
devices_db: devices.json       # persisted device registry + policies
backoff: 0                     # X-Backoff-For header value in seconds

# Web UI / API login. Single user. Use EITHER password (plaintext, hashed
# in memory at startup) OR password_hash (pbkdf2$iter$salt_b64$hash_b64,
# see cloud_mock/auth.py hash_password).
auth:
  username: admin
  password: {password}

nextunnel:
  enabled: true
  grpc_port: 50051
  insecure: false          # true = gRPC without TLS (testing only)
  advertise_addr: 127.0.0.1:50051   # gRPC address advertised to APs
  advertise_name: nextunnel.mock.meraki.com  # must be in server cert SANs
  overlay_addr: fd0a:9b09:1f7:1::3
  dataplane: true          # userspace overlay IPv6 forwarding

events:
  enabled: true
  syslog_port: 5514        # UDP port for AP-pushed syslog (0 = disable)

# test_tcp_server-compatible throughput target (Live Tools tcp_test).
# The AP's test_tcp_client connects here; the mock blasts data with
# kernel zero-copy (sendfile). Optional: startup failures only log a
# warning. 0 = disable. Can also run standalone: python3 tcp_test_server.py
tcp_test_port: 7752

poll_intervals:
  telemetry: 30
  clients: 30
  wids: 60
  radio_status: 30
  wireless_health: 30
  rf_env: 60
  ble: 60
  uplink: 60
"""


def _deep_merge(base, override):
    """Return base updated with override (recursively for dicts)."""
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _ensure_sections(cfg):
    """Guard against null overrides for nested dict sections."""
    for section in ("nextunnel", "events", "poll_intervals"):
        if cfg.get(section) is None:
            cfg[section] = copy.deepcopy(DEFAULTS[section])


def _validate_keys(raw, path):
    unknown = sorted(set(raw) - set(DEFAULTS))
    if unknown:
        raise SettingsError(
            f"{path}: unknown setting(s): {', '.join(unknown)}")
    for section in ("nextunnel", "events", "poll_intervals"):
        value = raw.get(section)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise SettingsError(f"{path}: {section} must be a mapping")
        extra = sorted(set(value) - set(DEFAULTS[section]))
        if extra:
            raise SettingsError(
                f"{path}: unknown {section} setting(s): {', '.join(extra)}")
    auth = raw.get("auth")
    if auth is not None:
        if not isinstance(auth, dict):
            raise SettingsError(f"{path}: auth must be a mapping")
        extra = sorted(set(auth) - {"username", "password", "password_hash"})
        if extra:
            raise SettingsError(
                f"{path}: unknown auth setting(s): {', '.join(extra)}")


def _as_bool(value, label, path):
    if not isinstance(value, bool):
        raise SettingsError(f"{path}: {label} must be true or false")
    return value


def generate(path, log=sys.stderr):
    """Create a default config file with a random password. Returns dict."""
    password = secrets.token_urlsafe(9)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(_template(password))
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    log.write(f"generated {path} with a random web password: {password}\n")
    log.write("edit the file to change it (auth section)\n")
    return load(path)


def _resolve_paths(cfg, base_dir):
    for k in _PATH_KEYS:
        v = cfg.get(k)
        if isinstance(v, str) and v and not os.path.isabs(v):
            cfg[k] = os.path.normpath(os.path.join(base_dir, v))


def load(path, allow_missing_auth=False):
    """Load and validate the config file. Returns a settings dict.

    Raises SettingsError on structural problems or missing auth (unless
    allow_missing_auth, used together with --no-auth).
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except FileNotFoundError:
        return generate(path)
    except yaml.YAMLError as exc:
        raise SettingsError(f"{path}: invalid YAML: {exc}")
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise SettingsError(f"{path}: top level must be a mapping")
    _validate_keys(raw, path)

    cfg = _deep_merge(DEFAULTS, raw)
    _ensure_sections(cfg)
    base_dir = os.path.dirname(os.path.abspath(path))
    _resolve_paths(cfg, base_dir)

    # Light type validation on the values that would fail later anyway.
    try:
        cfg["http_port"] = int(cfg["http_port"])
        cfg["https_port"] = int(cfg["https_port"])
        cfg["backoff"] = int(cfg["backoff"])
        cfg["nextunnel"]["grpc_port"] = int(cfg["nextunnel"]["grpc_port"])
        cfg["events"]["syslog_port"] = int(cfg["events"]["syslog_port"])
        cfg["tcp_test_port"] = int(cfg["tcp_test_port"])
        for k in ("telemetry", "clients", "wids"):
            cfg["poll_intervals"][k] = float(cfg["poll_intervals"][k])
        cfg["tls"] = _as_bool(cfg["tls"], "tls", path)
        for k in ("enabled", "insecure", "dataplane"):
            cfg["nextunnel"][k] = _as_bool(
                cfg["nextunnel"][k], f"nextunnel.{k}", path)
        cfg["events"]["enabled"] = _as_bool(
            cfg["events"]["enabled"], "events.enabled", path)
    except (TypeError, ValueError, AttributeError) as exc:
        raise SettingsError(f"{path}: bad value: {exc}")

    for name, port in (
            ("http_port", cfg["http_port"]),
            ("https_port", cfg["https_port"]),
            ("nextunnel.grpc_port", cfg["nextunnel"]["grpc_port"]),
            ("events.syslog_port", cfg["events"]["syslog_port"])):
        if not 0 <= port <= 65535:
            raise SettingsError(f"{path}: {name} must be between 0 and 65535")
    if cfg["backoff"] < 0:
        raise SettingsError(f"{path}: backoff must be non-negative")
    for name, interval in cfg["poll_intervals"].items():
        if interval <= 0:
            raise SettingsError(
                f"{path}: poll_intervals.{name} must be positive")

    auth = cfg.get("auth")
    if not auth and not allow_missing_auth:
        raise SettingsError(
            f"{path}: no 'auth' section — configure a web login "
            "(username + password or password_hash), or run with --no-auth")
    if auth:
        if (not isinstance(auth, dict) or
                not isinstance(auth.get("username"), str) or
                not auth["username"]):
            raise SettingsError(f"{path}: auth.username is required")
        for name in ("password", "password_hash"):
            if name in auth and not isinstance(auth[name], str):
                raise SettingsError(f"{path}: auth.{name} must be a string")
        if not auth.get("password") and not auth.get("password_hash"):
            raise SettingsError(
                f"{path}: auth needs either password or password_hash")
    return cfg


def summary(cfg):
    """Settings view safe for display (no credentials)."""
    out = copy.deepcopy(cfg)
    if out.get("auth"):
        out["auth"] = {
            "username": out["auth"].get("username", ""),
            "password": "set" if out["auth"].get("password") else "",
            "password_hash": "set" if out["auth"].get("password_hash") else "",
        }
    return out
