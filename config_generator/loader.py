"""Load Mr56Config from YAML or JSON files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .schemas import (
    CloudBlockConfig,
    Mr56Config,
    RadioConfig,
    SshConfig,
    UplinkConfig,
    VapConfig,
)


def _load_raw(path: Path) -> Dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if path.suffix in (".yaml", ".yml"):
        try:
            import yaml
        except ImportError as exc:
            raise RuntimeError("PyYAML is required for YAML configs: run uv sync") from exc
        return yaml.safe_load(text)
    if path.suffix == ".json":
        return json.loads(text)
    # Try JSON first, then YAML as a fallback.
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise RuntimeError("PyYAML is required for YAML configs: run uv sync") from exc
        return yaml.safe_load(text)


def _mapping(data: Any, label: str) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a mapping")
    return dict(data)


def _reject_unknown(data: Dict[str, Any], allowed, label: str) -> None:
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ValueError(f"unknown {label} key(s): {', '.join(unknown)}")


def _boolean(data: Dict[str, Any], key: str, default: bool, label: str) -> bool:
    value = data.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{label}.{key} must be true or false")
    return value


def _build_uplink(data: Dict[str, Any]) -> UplinkConfig:
    data = _mapping(data, "uplink")
    _reject_unknown(data, {
        "dhcp", "ip", "netmask", "gateway", "dns1", "dns2", "hostname"
    }, "uplink")
    return UplinkConfig(
        dhcp=_boolean(data, "dhcp", True, "uplink"),
        ip=data.get("ip"),
        netmask=data.get("netmask"),
        gateway=data.get("gateway"),
        dns1=data.get("dns1"),
        dns2=data.get("dns2"),
        hostname=data.get("hostname", "mr56local"),
    )


def _build_ssh(data: Dict[str, Any]) -> SshConfig:
    data = _mapping(data, "ssh")
    _reject_unknown(data, {
        "public_key", "root_access_list", "serial_access"
    }, "ssh")
    if not data.get("public_key"):
        raise ValueError("ssh.public_key is required")
    return SshConfig(
        public_key=data["public_key"],
        root_access_list=data.get("root_access_list", "pi@mr56"),
        serial_access=_boolean(data, "serial_access", True, "ssh"),
    )


def _build_radio(data: Dict[str, Any]) -> RadioConfig:
    data = _mapping(data, "radio")
    _reject_unknown(data, {
        "channel", "width", "tx_power_dbm", "max_mode", "he_disabled"
    }, "radio")
    if "channel" not in data:
        raise ValueError("radio.channel is required")
    return RadioConfig(
        channel=data["channel"],
        width=data.get("width", 20),
        tx_power_dbm=data.get("tx_power_dbm", 20),
        max_mode=data.get("max_mode", 6),
        he_disabled=_boolean(data, "he_disabled", False, "radio"),
    )


def _build_vap(data: Dict[str, Any]) -> VapConfig:
    data = _mapping(data, "VAP")
    _reject_unknown(data, {
        "ssid", "passphrase", "hidden", "vlan_tagging",
        "wpa_wpa1_allowed", "no_nat", "lan_isolation", "enabled_wifi",
        "hostapd_options", "he_subfer_enabled", "he_mubfer_enabled",
        "he_ul_ofdma_enabled"
    }, "VAP")
    return VapConfig(
        ssid=data.get("ssid", "MR56-Debug"),
        passphrase=data.get("passphrase", "ChangeMe123!"),
        hidden=_boolean(data, "hidden", False, "VAP"),
        vlan_tagging=_boolean(data, "vlan_tagging", False, "VAP"),
        wpa_wpa1_allowed=_boolean(
            data, "wpa_wpa1_allowed", False, "VAP"),
        no_nat=_boolean(data, "no_nat", False, "VAP"),
        lan_isolation=_boolean(data, "lan_isolation", False, "VAP"),
        enabled_wifi=data.get("enabled_wifi", [0, 1]),
        hostapd_options=data.get("hostapd_options", []),
        he_subfer_enabled=_boolean(
            data, "he_subfer_enabled", False, "VAP"),
        he_mubfer_enabled=_boolean(
            data, "he_mubfer_enabled", False, "VAP"),
        he_ul_ofdma_enabled=_boolean(
            data, "he_ul_ofdma_enabled", False, "VAP"),
    )


def _build_cloud_block(data: Dict[str, Any]) -> CloudBlockConfig:
    data = _mapping(data, "cloud_block")
    _reject_unknown(data, {"dns_sinkhole", "block_ip"}, "cloud_block")
    return CloudBlockConfig(
        dns_sinkhole=data.get("dns_sinkhole", CloudBlockConfig().dns_sinkhole),
        block_ip=data.get("block_ip", "127.0.0.1"),
    )


def load(path: Path) -> Mr56Config:
    raw = _mapping(_load_raw(path), "top level")
    _reject_unknown(raw, {
        "ssh", "uplink", "radios", "vaps", "cloud_block", "country",
        "reg_domain", "claimed", "five_ghz_radio_enabled",
        "leave_config_local_alone", "anti_reboot", "clients_ip",
        "clients_mask", "clients_gateway_ip", "clients_broadcast"
    }, "top-level")
    if "ssh" not in raw:
        raise ValueError("ssh section is required")
    radio_data = raw.get("radios", [])
    vap_data = raw.get("vaps", [])
    if not isinstance(radio_data, list) or not isinstance(vap_data, list):
        raise ValueError("radios and vaps must be lists")
    return Mr56Config(
        ssh=_build_ssh(raw["ssh"]),
        uplink=_build_uplink(raw.get("uplink", {})),
        radios=[_build_radio(r) for r in radio_data],
        vaps=[_build_vap(v) for v in vap_data],
        cloud_block=_build_cloud_block(raw.get("cloud_block", {})),
        country=raw.get("country"),
        reg_domain=raw.get("reg_domain"),
        claimed=_boolean(raw, "claimed", True, "top-level"),
        five_ghz_radio_enabled=_boolean(
            raw, "five_ghz_radio_enabled", True, "top-level"),
        leave_config_local_alone=_boolean(
            raw, "leave_config_local_alone", True, "top-level"),
        anti_reboot=_boolean(raw, "anti_reboot", False, "top-level"),
        clients_ip=raw.get("clients_ip"),
        clients_mask=raw.get("clients_mask"),
        clients_gateway_ip=raw.get("clients_gateway_ip"),
        clients_broadcast=raw.get("clients_broadcast"),
    )
