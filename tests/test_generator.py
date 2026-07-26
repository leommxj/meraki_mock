"""Unit tests for the config generator."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from config_generator import __main__ as generator_cli
from config_generator import generator, loader
from config_generator.schemas import (
    Mr56Config,
    RadioConfig,
    SshConfig,
    UplinkConfig,
    VapConfig,
)


class TestGenerator(unittest.TestCase):
    def test_static_uplink(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITEST test@mr56"),
            uplink=UplinkConfig(dhcp=False, ip="10.0.0.5", netmask="255.255.255.0", gateway="10.0.0.1"),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig()],
        )
        text = generator.render(cfg)
        self.assertIn("static_wired_ip_enabled true", text)
        self.assertIn("static_wired_ip 10.0.0.5", text)
        self.assertIn("static_wired_netmask 255.255.255.0", text)
        self.assertIn("static_wired_gateway 10.0.0.1", text)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.yaml"
            path.write_text(
                "ssh: {public_key: 'ssh-ed25519 TEST'}\nunknown_key: true\n",
                encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unknown top-level"):
                loader.load(path)
            path.write_text(
                "ssh: {public_key: 'ssh-ed25519 TEST', serial_access: 'false'}\n"
                "claimed: 'false'\n",
                encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "must be true or false"):
                loader.load(path)

    def test_dhcp_uplink(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(dhcp=True),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig()],
        )
        text = generator.render(cfg)
        self.assertIn("static_wired_ip_enabled false", text)
        self.assertNotIn("static_wired_ip ", text)

    def test_default_debug_ap_uses_dhcp_uplink_and_client_nat(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST test@mr56"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig()],
        )
        text = generator.render(cfg)
        self.assertEqual(cfg.vaps[0].ssid, "MR56-Debug")
        self.assertFalse(cfg.vaps[0].no_nat)
        for required in (
                "serial_access_enabled true",
                "more_keys ssh-ed25519 TEST test@mr56",
                "static_wired_ip_enabled false",
                "disable_wired_dhcpd true",
                "vap0:no_nat_enabled false",
                "firewall_host_ssh false",
                "firewall_inet_ssh false"):
            self.assertIn(required, text)

    def test_cli_default_profile_is_debug_nat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "config.local"
            pubkey = Path(tmp) / "id.pub"
            pubkey.write_text(
                "ssh-ed25519 OVERRIDE debug-admin@lab\n", encoding="utf-8")
            self.assertEqual(generator_cli.main([
                "-o", str(output),
                "--ssh-public-key-file", str(pubkey),
            ]), 0)
            text = output.read_text(encoding="utf-8")
        self.assertIn("more_keys ssh-ed25519 OVERRIDE debug-admin@lab", text)
        self.assertIn("root_access_list debug-admin@lab", text)
        self.assertIn("vap0:local_ssid mr56test", text)
        self.assertIn("vap0:no_nat_enabled false", text)
        self.assertIn("static_wired_ip_enabled false", text)

    def test_hostapd_extra_json(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig(hostapd_options=["ieee80211n=1", "ht_capab=[HT40+]"])],
        )
        text = generator.render(cfg)
        self.assertIn('vap0:hostapd_extra_config_json {"options":["ieee80211n=1","ht_capab=[HT40+]"]}', text)

    def test_no_clients_keys(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig()],
        )
        text = generator.render(cfg)
        key_lines = [l for l in text.splitlines() if not l.startswith("#")]
        self.assertFalse(any(l.startswith("clients_") for l in key_lines))

    def test_no_secondary_channel_injection(self) -> None:
        # HT40/VHT80 is native via channel_width_mon; no hostapd injection.
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6, width=40)],
            vaps=[VapConfig(hostapd_options=["ieee80211n=1", "ht_capab=[HT40+]"])],
        )
        text = generator.render(cfg)
        self.assertNotIn("secondary_channel", text)

    def test_claimed_and_5ghz_flags(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6), RadioConfig(channel=36, max_mode=5)],
            vaps=[VapConfig()],
            claimed=True,
            five_ghz_radio_enabled=True,
        )
        text = generator.render(cfg)
        self.assertIn("claimed true", text)
        self.assertIn("five_ghz_radio_enabled true", text)

    def test_country_and_reg_domain(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6)],
            vaps=[VapConfig()],
            country="US",
            reg_domain="FCC",
        )
        text = generator.render(cfg)
        self.assertIn("country US", text)
        self.assertIn("reg_domain FCC", text)

    def test_validate_warns_unclaimed_dual_radio(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=6), RadioConfig(channel=36, max_mode=5)],
            vaps=[VapConfig()],
            claimed=False,
        )
        warnings = generator.validate(cfg)
        self.assertTrue(any("claimed=false" in w for w in warnings))

    def test_nat_mode_generates_client_subnet(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=36)],
            vaps=[VapConfig(no_nat=False)],
            clients_ip="10.128.128.128",
            clients_mask="255.0.0.0",
            clients_gateway_ip="10.128.128.126",
            clients_broadcast="10.255.255.255",
        )
        text = generator.render(cfg)
        self.assertIn("vap0:no_nat_enabled false", text)
        self.assertIn("clients_ip 10.128.128.128", text)
        self.assertIn("clients_mask 255.0.0.0", text)
        self.assertIn("clients_gateway_ip 10.128.128.126", text)
        self.assertIn("clients_broadcast 10.255.255.255", text)
        self.assertEqual(generator.validate(cfg), [])

    def test_nat_default_subnet_emits_no_clients_keys(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=36)],
            vaps=[VapConfig(no_nat=False)],
        )
        text = generator.render(cfg)
        self.assertIn("vap0:no_nat_enabled false", text)
        self.assertNotIn("clients_ip ", text)
        self.assertIn("firmware default 10.128.128.128/8", text)

    def test_validate_warns_on_bad_clients_mask(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=36)],
            vaps=[VapConfig(no_nat=False)],
            clients_ip="192.168.99.0",
            clients_mask="255.255.255.0",  # /24 -> MerakiConfig::reset()
        )
        warnings = generator.validate(cfg)
        self.assertTrue(any("clients_mask" in w for w in warnings))
        with self.assertRaisesRegex(ValueError, "clients_mask"):
            generator.render(cfg)

    def test_render_rejects_partial_client_subnet(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=36)],
            vaps=[VapConfig()],
            clients_ip="10.128.128.128",
        )
        with self.assertRaisesRegex(ValueError, "must be set together"):
            generator.render(cfg)

    def test_validate_no_width80_warning_with_ac(self) -> None:
        cfg = Mr56Config(
            ssh=SshConfig(public_key="ssh-ed25519 TEST"),
            uplink=UplinkConfig(),
            radios=[RadioConfig(channel=36, width=80, max_mode=5)],
            vaps=[VapConfig()],
        )
        warnings = generator.validate(cfg)
        self.assertFalse(any("VHT80" in w for w in warnings))


if __name__ == "__main__":
    unittest.main()
