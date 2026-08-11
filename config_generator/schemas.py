"""Dataclasses describing the desired MR56 runtime configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class SshConfig:
    """Serial + dropbear root access."""

    public_key: str
    root_access_list: str = "pi@mr56"
    serial_access: bool = True


@dataclass
class UplinkConfig:
    """Wired uplink: DHCP or static."""

    dhcp: bool = True
    ip: Optional[str] = None
    netmask: Optional[str] = None
    gateway: Optional[str] = None
    dns1: Optional[str] = None
    dns2: Optional[str] = None
    hostname: str = "mr56local"


@dataclass
class RadioConfig:
    """Per-radio RF settings -> default_channel_mon/channel_width_mon/
    tx_power_limit_wifi/max_mode_wifi{idx}."""

    channel: int
    width: int = 20  # 20/40/80/160 (160 = 5 GHz only)
    tx_power_dbm: int = 20
    max_mode: int = 6  # 1=a,2=b,3=g,4=n,5=ac,6=ax
    he_disabled: bool = False


@dataclass
class VapConfig:
    """One logical SSID / VAP."""

    ssid: str = "MR56-Debug"
    passphrase: str = "ChangeMe123!"
    hidden: bool = False
    vlan_tagging: bool = False
    wpa_wpa1_allowed: bool = False
    no_nat: bool = False
    lan_isolation: bool = False
    enabled_wifi: List[int] = field(default_factory=lambda: [0, 1])
    hostapd_options: List[str] = field(default_factory=list)
    he_subfer_enabled: bool = False
    he_mubfer_enabled: bool = False
    he_ul_ofdma_enabled: bool = False


@dataclass
class CloudBlockConfig:
    """Settings that prevent the AP from talking to Meraki cloud."""

    dns_sinkhole: List[str] = field(
        default_factory=lambda: [
            "config-2037.meraki.com",
            "config-s.meraki.com",
            "doh.meraki.com",
            "firmware.meraki.net",
            "firmware.meraki.com",
            "dashboard.meraki.com",
            "account.meraki.com",
            "ap.meraki.com",
            "setup.meraki.net",
            "setup.meraki.com",
            "my.meraki.net",
            "my.meraki.com",
            "gateway.meraki.net",
            "gateway.meraki.com",
            "gw.meraki.net",
            "gw.meraki.com",
            "mtunnel.meraki.com",
            "n1.meraki.com",
            "spn1000.meraki.com",
            # nextunnel server hostnames used by axe-29 firmware; if not
            # sinkholed, the AP will connect to the real Meraki cloud even
            # when config fetch is blocked.
            "cnn.nt.meraki.cn",
            "cnw.nt.meraki.cn",
            "cne.nt.meraki.cn",
            "cna.nt.meraki.cn",
        ]
    )
    block_ip: str = "127.0.0.1"


@dataclass
class Mr56Config:
    """Top-level configuration.

    claimed: must be True to enable radio1 (5 GHz); cloud stays blocked.
    country: 2-letter code, applied via `cfg80211tool wifi%d setCountry`.
    """

    ssh: SshConfig
    uplink: UplinkConfig
    radios: List[RadioConfig]
    vaps: List[VapConfig]
    cloud_block: CloudBlockConfig = field(default_factory=CloudBlockConfig)
    country: Optional[str] = None
    reg_domain: Optional[str] = None
    claimed: bool = True
    five_ghz_radio_enabled: bool = True
    leave_config_local_alone: bool = True
    # Suppress meraki_watchdog reboots via containerman injection that
    # creates /tmp/reboot_dangerous on every boot.
    anti_reboot: bool = False
    # NAT-mode client subnet. Only relevant when a VAP has no_nat=False
    # (AP runs DHCP + NAT). If unset, the firmware defaults to
    # 10.128.128.128/8 (AP/router/DNS = 10.128.128.128).
    # WARNING: clients_mask prefix length must be /8../16; anything else
    # (e.g. /24) fails check_config_dependencies and MerakiConfig::reset()
    # wipes the ENTIRE config (SSID falls back to open 'meraki').
    clients_ip: Optional[str] = None
    clients_mask: Optional[str] = None
    clients_gateway_ip: Optional[str] = None
    clients_broadcast: Optional[str] = None
