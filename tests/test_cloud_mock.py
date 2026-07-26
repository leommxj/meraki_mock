#!/usr/bin/env python3
import http.client
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "cloud_mock"))

import auth as auth_mod  # noqa: E402
import bootstrap as bootstrap_mod  # noqa: E402
import clients as clients_mod  # noqa: E402
import configs as configs_mod  # noqa: E402
import deploy as deploy_mod  # noqa: E402
import devices as devices_mod  # noqa: E402
import grpc_server as grpc_server_mod  # noqa: E402
import payloads as payloads_mod  # noqa: E402
import settings as settings_mod  # noqa: E402
import sessions as sessions_mod  # noqa: E402
import wids as wids_mod  # noqa: E402
from http_server import make_http_server  # noqa: E402


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_generate_creates_file(self):
        path = os.path.join(self.dir, "nested", "server.yaml")
        cfg = settings_mod.load(path)
        self.assertTrue(os.path.isfile(path))
        self.assertEqual(cfg["auth"]["username"], "admin")
        self.assertEqual(cfg["served_config"],
                         os.path.join(self.dir, "nested", "configs.d",
                                      "served_config"))

    def test_missing_auth_rejected(self):
        path = os.path.join(self.dir, "s.yaml")
        with open(path, "w") as fh:
            fh.write("http_port: 9999\n")
        with self.assertRaises(settings_mod.SettingsError):
            settings_mod.load(path)
        cfg = settings_mod.load(path, allow_missing_auth=True)
        self.assertIsNone(cfg["auth"])

    def test_summary_hides_password(self):
        path = os.path.join(self.dir, "s.yaml")
        with open(path, "w") as fh:
            fh.write("auth: {username: u, password: s3cr3t}\n")
        cfg = settings_mod.load(path)
        summ = settings_mod.summary(cfg)
        self.assertNotIn("s3cr3t", json.dumps(summ))
        with open(path, "w") as fh:
            fh.write('tls: "false"\nauth: {username: u, password: p}\n')
        with self.assertRaises(settings_mod.SettingsError):
            settings_mod.load(path)
        with open(path, "w") as fh:
            fh.write("boot_persistence: {enabled: true}\n"
                     "auth: {username: u, password: p}\n")
        with self.assertRaises(settings_mod.SettingsError):
            settings_mod.load(path)
        with open(path, "w") as fh:
            fh.write("auth: {username: [], password: p}\n")
        with self.assertRaises(settings_mod.SettingsError):
            settings_mod.load(path)


class AuthTest(unittest.TestCase):
    def test_hash_verify_roundtrip(self):
        h = auth_mod.hash_password("hunter2")
        self.assertTrue(auth_mod.verify_password("hunter2", h))
        self.assertFalse(auth_mod.verify_password("hunter3", h))
        mgr = auth_mod.AuthManager("u", password="hunter2")
        cookie = mgr.session_cookie("token")
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn(f"Max-Age={auth_mod.SESSION_TTL}", cookie)
        self.assertIn("; Secure", mgr.session_cookie("token", secure=True))
        self.assertEqual(mgr.token_from_cookie("x=1; mock_session=abc"), "abc")

    def test_rate_limiter(self):
        lim = auth_mod.LoginRateLimiter(max_fails=3, lock_seconds=30)
        for _ in range(3):
            self.assertTrue(lim.allow("1.2.3.4"))
            lim.record_fail("1.2.3.4")
        self.assertFalse(lim.allow("1.2.3.4"))
        lim.record_success("1.2.3.4")
        self.assertTrue(lim.allow("1.2.3.4"))


class DevicesTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "devices.json")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def _mgr(self):
        return devices_mod.DeviceManager(self.db)

    def test_default_policy(self):
        mgr = self._mgr()
        mac = "98:18:88:FE:8C:F2"
        pol = mgr.get_policy(mac)
        self.assertFalse(pol["serve_config"])
        self.assertTrue(pol["accept_nextunnel"])
        self.assertFalse(mgr.list()[0]["online"])
        mgr.record_nextunnel_connect(mac, ip="192.168.222.110")
        listed = mgr.list()[0]
        self.assertTrue(listed["online"])
        self.assertNotIn("_last_activity_at", listed)
        mgr.record_nextunnel_disconnect(mac)
        self.assertTrue(mgr.list()[0]["online"])
        self.assertEqual(mgr.ip_to_mac("192.168.222.110"),
                         "98:18:88:fe:8c:f2")
        self.assertEqual(devices_mod.norm_mac("9818.88FE.8CF2"),
                         "98:18:88:fe:8c:f2")
        with self.assertRaises(ValueError):
            devices_mod.norm_mac("..")
        with self.assertRaises(ValueError):
            devices_mod.norm_mac("aa:bb")

    def test_policy_persisted(self):
        mgr = self._mgr()
        mgr.set_policy("aa:bb:cc:dd:ee:ff", serve_config=True, alias="x")
        self.assertEqual(os.stat(self.db).st_mode & 0o777, 0o600)
        mgr2 = self._mgr()
        self.assertEqual(mgr2.get("aa:bb:cc:dd:ee:ff")["alias"], "x")
        with self.assertRaises(ValueError):
            mgr2.set_policy("aa:bb:cc:dd:ee:ff", serve_config="false")

    def test_ip_allowlist_and_persistence(self):
        mgr = self._mgr()
        mac = "aa:bb:cc:dd:ee:ff"
        mgr.set_ip_allowlist(mac, ["10.0.0.0/8"])
        self.assertTrue(mgr.config_ip_allowed(mac, "10.1.1.1"))
        self.assertFalse(mgr.config_ip_allowed(mac, "1.2.3.4"))
        with self.assertRaises(ValueError):
            mgr.set_ip_allowlist(mac, ["bad"])
        mgr2 = self._mgr()
        self.assertEqual(mgr2.get(mac)["ip_allowlist"], ["10.0.0.0/8"])

    def test_remove(self):
        mgr = self._mgr()
        mac = "aa:bb:cc:dd:ee:ff"
        mgr.set_policy(mac, serve_config=True)
        self.assertTrue(mgr.remove(mac))
        self.assertFalse(mgr.remove(mac))


class ConfigsTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.global_path = os.path.join(self.dir, "served_config")
        with open(self.global_path, "w") as fh:
            fh.write("country US\nvap0:local_ssid lab\n")
        self.store = configs_mod.ConfigStore(
            self.global_path, os.path.join(self.dir, "configs.d"))
        self.mac = "aa:bb:cc:dd:ee:ff"

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_global_load_and_save(self):
        d = self.store.load()
        self.assertEqual(d["cfg"]["country"], "US")
        self.store.save({"vap0:local_ssid": "lab2"})
        self.assertEqual(os.stat(self.global_path).st_mode & 0o777, 0o600)
        self.assertNotIn("claimed ", self.store.raw().decode())

    def test_blocked_keys_rejected(self):
        bad = (
            "clients_ip 10.0.0.1",
            "clients_mask 255.255.255.0",
            "claimed false",
            "serial_access_enabled false",
            "more_keys ssh-ed25519 X y@z",
            "root_access_list y@z",
            "firewall_host_ssh true",
            "firewall_inet_ssh true",
            "leave_config_local_alone false",
            "eng_only_safe_config_fallback_enabled false")
        for line in bad:
            with self.assertRaisesRegex(ValueError, "blocked"):
                self.store.save_raw(f"valid_config true\n{line}\n")
            with self.assertRaisesRegex(ValueError, "blocked"):
                self.store.save(append=line)
            with self.assertRaisesRegex(ValueError, "blocked"):
                self.store.preview(append=line)
        # legitimate content still saves
        self.store.save_raw("valid_config true\ncountry US\n")
        self.assertEqual(self.store.load()["cfg"]["country"], "US")

    def test_override_lifecycle(self):
        self.assertFalse(self.store.has_override(self.mac))
        self.store.create_override(self.mac)
        self.assertTrue(self.store.has_override(self.mac))
        override = os.path.join(self.dir, "configs.d", self.mac, "config")
        self.assertEqual(os.stat(override).st_mode & 0o777, 0o600)
        self.store.save_raw("country CA\n", self.mac)
        self.assertEqual(self.store.load(self.mac)["cfg"]["country"], "CA")
        self.store.delete_override(self.mac)
        self.assertEqual(self.store.load(self.mac)["cfg"]["country"], "US")

    def test_payload_invariants(self):
        import base64
        cert = "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----"
        b64 = base64.b64encode(cert.encode()).decode()
        # nextunnel on + inject CA on -> payload with CA
        self.store.save(form={
            "nextunnel_enabled": "true",
            "inject_cert_enabled": "true",
            "inject_cert_addr": "1.1.1.1:50051",
            "inject_cert_name": "nt.mock",
            "inject_cert_ipv6": "fd00::1",
            "inject_cert_cert": b64,
        })
        text = self.store.raw().decode()
        self.assertNotIn("nextunnel_server_addresses 127.0.0.1:443", text)
        self.assertIn(configs_mod.PAYLOAD_BEGIN, text)
        self.assertIn("base64 -d", text)  # CA injection present
        # nextunnel on + inject CA off -> payload without CA
        self.store.save(form={"inject_cert_enabled": "false"})
        text = self.store.raw().decode()
        self.assertIn(configs_mod.PAYLOAD_BEGIN, text)
        self.assertNotIn("base64 -d", text)  # no CA injection
        # nextunnel on + no stored cert still steers without CA injection
        self.store.save(form={"inject_cert_cert": ""})
        text = self.store.raw().decode()
        self.assertIn(configs_mod.PAYLOAD_BEGIN, text)
        self.assertIn("echo 1.1.1.1:50051", text)
        # nextunnel off -> sinkhole
        self.store.save(form={"nextunnel_enabled": "false"})
        text = self.store.raw().decode()
        self.assertIn("nextunnel_server_addresses 127.0.0.1:443", text)

    def test_layered_roundtrip(self):
        r = self.store.save(
            {"vap0:local_ssid": "lab", "country": "US"},
            overrides="vap0:fbt_adaptive true\nvalid_config",
            append="# my note\nntp_enabled true\ncountry CA\n")
        self.assertIn("country", r["warnings"])
        text = self.store.raw().decode()
        self.assertIn(configs_mod.BASE_BEGIN, text)
        self.assertIn("vap0:fbt_adaptive true", text)
        d = self.store.load()
        self.assertEqual(d["cfg"]["vap0:fbt_adaptive"], "true")
        self.assertEqual(d["overrides"], "vap0:fbt_adaptive true\nvalid_config")
        self.assertEqual(d["append"], "# my note\nntp_enabled true\ncountry CA")

    def test_dynamic_vaps(self):
        self.store.save({"vap0:local_ssid": "a", "vap2:local_ssid": "c"})
        cfg = self.store.load()["cfg"]
        self.assertEqual(cfg["vap2:local_ssid"], "c")
        self.assertEqual(cfg["vap2:wpa_psk_enabled"], "true")
        self.store.save({"vap2:local_ssid": "c"})
        self.assertFalse(any(k.startswith("vap0:") for k in self.store.load()["cfg"]))
        self.store.save({configs_mod.ConfigStore.VAP_INDICES_KEY: []})
        self.assertFalse(any(k.startswith("vap") for k in self.store.load()["cfg"]))

        self.store.save({"vap0:local_ssid": "unchanged"})
        before = self.store.raw()
        for marker in ([-1], ["invalid"], [1.5], [True], "0"):
            with self.subTest(marker=marker):
                with self.assertRaises(ValueError):
                    self.store.save({
                        configs_mod.ConfigStore.VAP_INDICES_KEY: marker})
                self.assertEqual(self.store.raw(), before)


class WidsParseTest(unittest.TestCase):
    HDR = ("            bssid rssi band chan_s chanw wmode auth  enc "
           "nid_hash           ssid is_mesh is_txbssid\n")

    def test_ssid_with_spaces(self):
        rows = wids_mod._parse_table(
            self.HDR +
            "10:47:E7:5A:66:28   17    5  36/80    80    ax  psk wpa2 "
            "      -2 My Home WiFi   false       true\n")
        self.assertEqual(rows[0]["ssid"], "My Home WiFi")

    def test_hidden_ssid_row(self):
        # Hidden SSID: column is empty -> row has one fewer token; ssid must
        # come out "" and trailing fields stay aligned (no ssid="false").
        rows = wids_mod._parse_table(
            self.HDR +
            "CA:98:28:FB:18:DD   17    5  40/80    80    ax  psk "
            "wpa2,wpa1       -2                     false       true\n")
        self.assertEqual(rows[0]["ssid"], "")
        self.assertEqual(rows[0]["is_mesh"], "false")
        self.assertEqual(rows[0]["is_txbssid"], "true")
        self.assertEqual(rows[0]["nid_hash"], "-2")

    def test_junk_lines_skipped(self):
        # Stray terminal-chunk line ("0") from chunked HTTP bodies must not
        # become a bogus row.
        rows = wids_mod._parse_table(
            self.HDR +
            "0\n" +
            "10:47:E7:5A:66:28   17    5  36/80    80    ax  psk wpa2 "
            "      -2 My Net   false       true\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ssid"], "My Net")

    def test_empty(self):
        self.assertEqual(wids_mod._parse_table(""), [])


class ClientsParseTest(unittest.TestCase):
    def test_merge_assoc_is_authoritative(self):
        assoc = ("<assoc_list>\n <e mac='78:2B:46:D3:24:8A' vap='1' "
                 "band='5' chan='36' assoc_time='9' completed_auth='true'/>"
                 "\n</assoc_list>")
        rssi = ("mac band channel radio is_legitimate num_record count "
                "first_rssi first_record latest_rssi latest_record\n"
                "78:2B:46:D3:24:8A    5      48     2          true     "
                "      1     1         40   10.000000          41      0.5\n")

        class FakeDp:
            def http_get(self, path, peer, timeout=15):
                return assoc.encode() if "association" in path else rssi.encode()

        class FakeSess:
            mac = "aa:bb:cc:dd:ee:ff"
            dp = FakeDp()
            peer_addr = "fd0a::1"

        t = clients_mod.ClientsTracker(None)
        t.poll_device(FakeSess())
        c = t.list("aa:bb:cc:dd:ee:ff")[0]
        self.assertEqual((c["chan"], c["band"]), ("36", "5"))


class SessionsTest(unittest.TestCase):
    def test_lifecycle(self):
        mgr = sessions_mod.SessionManager("nt.mock", "fd0a::3", want_dataplane=False)
        s = mgr.get_or_create("aa:bb:cc:dd:ee:ff")
        self.assertTrue(s.connected)
        mgr.mark_disconnected("aa:bb:cc:dd:ee:ff")
        self.assertFalse(mgr.status_all()["aa:bb:cc:dd:ee:ff"]["connected"])

        devices = devices_mod.DeviceManager()
        devices.set_policy("aa:bb:cc:dd:ee:ff", accept_nextunnel=False)
        servicer = grpc_server_mod.NextunnelServicer(devices, mgr)

        class Context:
            def auth_context(self):
                return {"x509_common_name": [b"aa:bb:cc:dd:ee:ff"]}

            def invocation_metadata(self):
                return []

            def peer(self):
                return "ipv4:127.0.0.1:1234"

            def abort(self, code, message):
                raise RuntimeError(f"aborted: {code}: {message}")

        with self.assertRaisesRegex(RuntimeError, "PERMISSION_DENIED"):
            list(servicer._route_stream("Route", iter(()), Context()))
        gossip_req = grpc_server_mod.nextunnel_pb2.GossipReq()
        for method in (servicer.Gossip, servicer.NewGossipStream):
            with self.subTest(method=method.__name__):
                with self.assertRaisesRegex(RuntimeError, "PERMISSION_DENIED"):
                    list(method(gossip_req, Context()))

        class BadContext(Context):
            def auth_context(self):
                return {"x509_common_name": [b"not-a-mac"]}

        with self.assertRaisesRegex(RuntimeError, "INVALID_ARGUMENT"):
            list(servicer._route_stream("Route", iter(()), BadContext()))

    def test_msglog(self):
        mgr = sessions_mod.SessionManager("nt.mock", "fd0a::3", want_dataplane=False)
        s = mgr.get_or_create("aa:bb:cc:dd:ee:ff")
        s.set_msglog(True)
        s.log_msg("in", "x")
        self.assertEqual(len(s.msglog_state()["messages"]), 1)
        for i in range(320):
            s.log_msg("in", "x", str(i))
        self.assertEqual(len(s.msglog_state()["messages"]), 300)


class PayloadsTest(unittest.TestCase):
    def test_params(self):
        lines = payloads_mod.make_inject_cert_lines(
            "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----",
            "10.0.0.1:50051", "nt.mock", "fd00::9")
        text = "\n".join(lines)
        self.assertIn("echo 10.0.0.1:50051", text)
        self.assertIn("nextunnel_backend_ipv6 fd00::9", text)


class BootstrapTest(unittest.TestCase):
    PUBKEY = "ssh-ed25519 AAAATEST test@mock"

    @staticmethod
    def active_keys(text):
        return {
            line.split(None, 1)[0]
            for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }

    def test_render_injects_access_and_policy(self):
        text = bootstrap_mod.render_config_local(ssh_pubkey=self.PUBKEY)
        self.assertIn("more_keys ssh-ed25519 AAAATEST test@mock", text)
        self.assertIn("root_access_list test@mock", text)
        for required in (
                "leave_config_local_alone true",
                "valid_config true",
                "claimed true",
                "serial_access_enabled true",
                "static_wired_ip_enabled false",
                "disable_wired_dhcpd true",
                "direct_443_endpoints_enabled true",
                "blocked_meraki_ip 127.0.0.1",
                "firmware_hostname_port 127.0.0.1:80",
                "firewall_host_ssh false",
                "firewall_inet_ssh false"):
            self.assertIn(required, text)
        # The policy layer carries no mock addresses and no cosmetic keys
        # (match line starts only; the words also appear in comments).
        lines = text.splitlines()
        for absent in (
                "secure_config_url", "secure_config_direct_443_url",
                "secure_config_direct_443_hostname", "secure_config_server_ip",
                "dhcp_hostname"):
            self.assertFalse(
                any(line.startswith(absent + " ") for line in lines), absent)

    def test_missing_ssh_key(self):
        with self.assertRaisesRegex(ValueError, "SSH public key"):
            bootstrap_mod.render_config_local()

    def test_template_has_no_wireless_or_nextunnel_ownership(self):
        with open(bootstrap_mod.TEMPLATE, encoding="utf-8") as fh:
            template = fh.read()
        keys = self.active_keys(template)
        forbidden_prefixes = (
            "vap", "country", "five_ghz_", "default_channel_",
            "channel_width_", "is_auto_channel_", "auto_channel_",
            "tx_power_", "max_mode_", "ax_he_", "site_survey_",
            "gw_local_channel_", "gateway_only", "srcr_", "nextunnel_",
            "secure_config_", "ntp_enabled", "dhcp_hostname")
        self.assertFalse(sorted(
            key for key in keys if key.startswith(forbidden_prefixes)))
        for domain in (
                "cnn.nt.meraki.cn", "cnw.nt.meraki.cn",
                "cne.nt.meraki.cn", "cna.nt.meraki.cn"):
            self.assertIn(domain, template)

    def test_served_config_owns_addresses_and_wireless(self):
        served_path = os.path.join(
            os.path.dirname(bootstrap_mod.TEMPLATE), "data", "configs.d",
            "served_config.example")
        with open(served_path, encoding="utf-8") as fh:
            served = fh.read()
        keys = self.active_keys(served)
        # Mock transport addresses live in the served config, not config.local.
        for key in (
                "secure_config_url", "secure_config_direct_443_url",
                "secure_config_direct_443_hostname", "secure_config_server_ip",
                "direct_443_endpoints_enabled", "mtunnel_http_enabled",
                "config_over_mtunnel", "blocked_meraki_ip", "dns_a_records",
                "ntp_enabled"):
            self.assertIn(key, keys)
        # Access-lock / lifecycle keys must never be servable.
        for key in (
                "claimed", "serial_access_enabled", "more_keys",
                "root_access_list", "firewall_host_ssh", "firewall_inet_ssh",
                "leave_config_local_alone"):
            self.assertNotIn(key, keys)
        self.assertIn("vap0:local_ssid meraki-mock-24g", served)
        self.assertIn("secure_config_server_ip 192.168.222.218", served)
        self.assertEqual(served.count("wpa_psk_passphrase changeme123"), 2)
        self.assertIn("gw_local_channel_assignment false", served)
        self.assertIn("nextunnel_server_addresses ", served)

    def test_cli_requires_and_injects_public_key_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            pubkey = os.path.join(tmp, "id.pub")
            output = os.path.join(tmp, "config.local")
            with open(pubkey, "w", encoding="utf-8") as fh:
                fh.write(self.PUBKEY + "\n")
            self.assertEqual(bootstrap_mod.main([
                "--ssh-public-key-file", pubkey,
                "--output", output,
            ]), 0)
            with open(output, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("more_keys ssh-ed25519 AAAATEST test@mock", text)


class DeployTest(unittest.TestCase):
    def assert_parse_fails(self, argv):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                deploy_mod.parse_args(argv)

    def test_cli_requires_explicit_transport_and_keys(self):
        for argv in (
                [],
                ["--ap", "192.0.2.2", "--pubkey", "id.pub"],
                ["--serial", "/dev/ttyACM0"],
                ["--serial", "/dev/ttyACM0", "--pubkey", "id.pub",
                 "--key", "id"],
                ["--serial", "/dev/ttyACM0", "--pubkey", "id.pub",
                 "--tunnel"],
                ["--ap", "192.0.2.2", "--key", "id", "--pubkey",
                 "id.pub", "--grpc-port", "50051"],
                ["--ap", "192.0.2.2", "--key", "id", "--pubkey",
                 "id.pub", "--tunnel", "--grpc-port", "65536"]):
            with self.subTest(argv=argv):
                self.assert_parse_fails(argv)

        ssh = deploy_mod.parse_args([
            "--ap", "192.0.2.2", "--key", "id", "--pubkey", "id.pub",
            "--served-config", "served_config"])
        self.assertEqual((ssh.ap, ssh.key, ssh.pubkey),
                         ("192.0.2.2", "id", "id.pub"))
        self.assertEqual(ssh.served_config, "served_config")

        serial = deploy_mod.parse_args([
            "--serial", "/dev/ttyACM0", "--pubkey", "id.pub"])
        self.assertEqual(serial.serial, "/dev/ttyACM0")
        self.assertIsNone(serial.served_config)

    def test_build_files_does_not_rewrite_served_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            pubkey = os.path.join(tmp, "id.pub")
            served = os.path.join(tmp, "served_config")
            with open(pubkey, "w") as fh:
                fh.write("ssh-ed25519 AAAATEST test@mock\n")
            with open(served, "wb") as fh:
                fh.write(b"secure_config_server_ip 192.0.2.44\n")
            files = deploy_mod.build_files(pubkey, served)
        self.assertEqual(files[1], (
            "/storage/config",
            b"secure_config_server_ip 192.0.2.44\n",
            "config"))

    def test_lock_line_guard(self):
        good = "claimed true\nserial_access_enabled true\nmore_keys ssh-x\n" \
               "root_access_list x\nfirewall_host_ssh false\n" \
               "firewall_inet_ssh false\nleave_config_local_alone true\n" \
               "valid_config true\n"
        deploy_mod.require_lock_lines(good)
        for missing in deploy_mod.REQUIRED_LOCK_LINES:
            bad = "\n".join(line for line in good.splitlines()
                            if not line.startswith(missing))
            with self.assertRaisesRegex(deploy_mod.DeployError, "missing"):
                deploy_mod.require_lock_lines(bad)

    def test_plan_is_atomic_and_verified(self):
        plan = deploy_mod.plan_push(
            "QUJD", "/storage/config.pushnew", "/storage/config")
        text = "\n".join(plan)
        # upload goes to a temp file, never the live path
        self.assertIn("base64 -d /tmp/.push.b64 > /storage/config.pushnew",
                      text)
        # tmp hash before install; live-path hash after the atomic mv
        self.assertLess(text.index("sha256sum /storage/config.pushnew"),
                        text.index("mv /storage/config.pushnew"))
        self.assertEqual(plan[-1], "sha256sum /storage/config")
        # backup + atomic move + sync
        self.assertIn("cp /storage/config /storage/config.pushbak", text)
        self.assertIn("mv /storage/config.pushnew /storage/config && sync",
                      text)
        # echo chunks are single-quoted, base64 safe
        self.assertIn("echo 'QUJD' >> /tmp/.push.b64", text)


class HttpIntegrationTest(unittest.TestCase):
    MAC = "aa:bb:cc:dd:ee:ff"

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.global_path = os.path.join(cls.dir, "served_config")
        with open(cls.global_path, "w") as fh:
            fh.write("country US\nvap0:local_ssid lab\n")
        cls.configs = configs_mod.ConfigStore(
            cls.global_path, os.path.join(cls.dir, "configs.d"))
        cls.devices = devices_mod.DeviceManager(
            os.path.join(cls.dir, "devices.json"))
        cls.auth = auth_mod.AuthManager("admin", password="pw")
        cls.limiter = auth_mod.LoginRateLimiter()
        cls.httpd = make_http_server(
            "127.0.0.1", 0,
            configs=cls.configs, devices=cls.devices, sessions=None,
            auth=cls.auth, limiter=cls.limiter,
            settings_dict={"tls": False})
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def request(self, method, path, body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        if raw is not None:
            data = raw
        elif body is not None:
            data = json.dumps(body)
            headers = dict(headers or {}, **{"content-type": "application/json"})
        else:
            data = None
        conn.request(method, path, body=data, headers=headers or {})
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        return resp.status, dict(resp.getheaders()), payload

    def setUp(self):
        self.limiter.record_success("127.0.0.1")

    def login(self):
        status, headers, _ = self.request(
            "POST", "/login",
            raw="username=admin&password=pw",
            headers={"content-type": "application/x-www-form-urlencoded"})
        return headers.get("Set-Cookie", "")

    def test_ui_requires_login(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/login")

    def test_login_flow_and_lockout(self):
        for raw in ('{"username": [], "password": "pw"}', "{bad"):
            status, _, _ = self.request(
                "POST", "/login", raw=raw,
                headers={"content-type": "application/json"})
            self.assertEqual(status, 400)
        status, _, _ = self.request("POST", "/login", raw="username=admin&password=bad",
                                 headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 401)
        cookie = self.login()
        self.assertIn("mock_session=", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertIn(f"Max-Age={auth_mod.SESSION_TTL}", cookie)
        self.assertNotIn("; Secure", cookie)
        status, _, _ = self.request("GET", "/api/devices", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        _, logout_headers, _ = self.request(
            "POST", "/logout", headers={"Cookie": cookie})
        self.assertIn("Max-Age=0", logout_headers.get("Set-Cookie", ""))
        self.assertEqual(self.request("GET", "/api/devices", headers={"Cookie": cookie})[0], 401)
        for _ in range(5):
            self.request("POST", "/login", raw="username=admin&password=bad",
                         headers={"content-type": "application/x-www-form-urlencoded"})
        status, _, _ = self.request("POST", "/login", raw="username=admin&password=pw",
                                      headers={"content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 429)

    def test_ip_allowlist_gates_config_node(self):
        mac = "11:22:33:44:55:66"
        q = "/config/node?mac=%s" % mac
        cookie = self.login()
        try:
            self.httpd.ctx.backoff = 17
            status, headers, _ = self.request("GET", q)
            self.assertEqual(status, 404)
            self.assertEqual(headers.get("X-Backoff-For"), "17")
            self.httpd.ctx.backoff = 0
            self.request("POST", f"/api/devices/{mac}/policy", body={"serve_config": True},
                         headers={"Cookie": cookie})
            self.assertEqual(self.request("GET", q)[0], 200)
            self.request("POST", f"/api/devices/{mac}/ip_allowlist", body={"allow": ["10.255.255.1"]},
                         headers={"Cookie": cookie})
            self.assertEqual(self.request("GET", q)[0], 404)
            self.request("POST", f"/api/devices/{mac}/ip_allowlist", body={"allow": ["127.0.0.0/8"]},
                         headers={"Cookie": cookie})
            self.assertEqual(self.request("GET", q)[0], 200)
        finally:
            self.httpd.ctx.backoff = 0
            self.devices.set_ip_allowlist(mac, [])

    def test_device_config_override(self):
        cookie = self.login()
        self.request("POST", f"/api/devices/{self.MAC}/policy", body={"serve_config": True},
                     headers={"Cookie": cookie})
        status, _, body = self.request("GET", f"/api/devices/{self.MAC}/config",
                                       headers={"Cookie": cookie})
        self.assertFalse(json.loads(body)["has_override"])
        self.request("POST", f"/api/devices/{self.MAC}/config/raw", body={"text": "country DE\n"},
                     headers={"Cookie": cookie})
        status, _, body = self.request("GET", f"/api/devices/{self.MAC}/config",
                                       headers={"Cookie": cookie})
        self.assertTrue(json.loads(body)["has_override"])
        _, _, body = self.request("GET", "/config/node?mac=%s" % self.MAC)
        self.assertIn(b"country DE", body)

        self.request("DELETE", f"/api/devices/{self.MAC}/config", headers={"Cookie": cookie})
        self.assertFalse(json.loads(self.request("GET", f"/api/devices/{self.MAC}/config",
                                                  headers={"Cookie": cookie})[2])["has_override"])

    def test_config_form_and_persistence(self):
        cookie = self.login()
        before = self.configs.raw()
        status, _, _ = self.request(
            "POST", "/api/config/raw", raw="{bad",
            headers={"Cookie": cookie, "content-type": "application/json"})
        self.assertEqual(status, 400)
        self.assertEqual(self.configs.raw(), before)
        status, _, _ = self.request(
            "POST", "/api/config/raw", body={}, headers={"Cookie": cookie})
        self.assertEqual(status, 400)
        self.assertEqual(self.configs.raw(), before)
        invalid_layers = (
            {"form": []}, {"overrides": []}, {"append": {}},
            {"form": {"country": False}},
            {"form": {"not_a_config_field": "value"}},
        )
        for endpoint in ("/api/config", "/api/config/preview"):
            for payload in invalid_layers:
                with self.subTest(endpoint=endpoint, payload=payload):
                    status, _, _ = self.request(
                        "POST", endpoint, body=payload,
                        headers={"Cookie": cookie})
                    self.assertEqual(status, 400)
                    self.assertEqual(self.configs.raw(), before)
        self.request("POST", "/api/config",
                     body={"form": {"event_log_syslog_servers": "10.1.2.3 5514", "wips_enabled": "true",
                                    "ntp_enabled": "true", "five_ghz_radio_enabled": "true"},
                           "overrides": "", "append": ""}, headers={"Cookie": cookie})
        cfg = json.loads(self.request("GET", "/api/config", headers={"Cookie": cookie})[2])["cfg"]
        self.assertEqual(cfg["event_log_syslog_servers"], "10.1.2.3 5514")
        self.assertEqual(cfg["ntp_enabled"], "true")
        self.assertEqual(cfg["five_ghz_radio_enabled"], "true")
        cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        status, _, body = self.request(
            "POST", "/api/config",
            body={"form": {"nextunnel_enabled": "true",
                           "inject_cert_enabled": "true",
                           "inject_cert_addr": "10.0.0.1:50051",
                           "inject_cert_name": "nt.mock",
                           "inject_cert_ipv6": "fd00::1",
                           "inject_cert_cert": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUIKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQ=="},
                  "overrides": "", "append": ""}, headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        cfg = json.loads(self.request("GET", "/api/config", headers={"Cookie": cookie})[2])["cfg"]
        self.assertEqual(cfg["inject_cert_enabled"], "true")

    def test_bootstrap_page(self):
        cookie = self.login()
        status, _, body = self.request("GET", "/bootstrap", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertNotIn(b"__CONTENT__", body)
        status, _, body = self.request(
            "POST", "/bootstrap",
            raw="ssh_key=ssh-ed25519+AAAATEST+test%40mock",
            headers={"Cookie": cookie, "content-type": "application/x-www-form-urlencoded"})
        self.assertEqual(status, 200)
        self.assertIn(b"claimed true", body)
        self.assertIn(b"more_keys ssh-ed25519 AAAATEST test@mock", body)
        self.assertNotIn(b"secure_config_url", body)
        status, _, body = self.request(
            "POST", "/bootstrap", body={}, headers={"Cookie": cookie})
        self.assertEqual(status, 400)
        self.assertIn(b"SSH public key", body)

    def test_plain_listener(self):
        # TLS off: plain listener still serves full app
        status, headers, _ = self.request("GET", "/")
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/login")
        cookie = self.login()
        status, _, body = self.request("GET", "/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertNotIn(b'x-init="init()"', body)
        self.assertIn(b"Online / Registered / Total", body)
        self.assertEqual(body.count(b'x-text="cfgStatus"'), 1)
        self.assertLess(body.index(b'x-text="cfgStatus"'),
                        body.index(b'<form id="config"'))
        status, static_headers, app_js = self.request("GET", "/static/app.js")
        self.assertEqual(status, 200)
        self.assertEqual(static_headers.get("Cache-Control"), "no-store")
        self.assertIn(b"queueRefresh", app_js)
        self.assertIn(b"configScope !== scope", app_js)
        self.assertEqual(self.request("GET", "/static//etc/passwd")[0], 404)

        class EmptyEventLog:
            def list(self, **_kwargs):
                return []

        unknown = "66:55:44:33:22:11"
        known_before = {d["mac"] for d in self.devices.list()}
        self.httpd.ctx.eventlog = EmptyEventLog()
        try:
            status, _, payload = self.request(
                "GET", f"/api/devices/{unknown}/events",
                headers={"Cookie": cookie})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(payload), [])
            self.assertEqual(
                {d["mac"] for d in self.devices.list()}, known_before)
        finally:
            self.httpd.ctx.eventlog = None

        tls_plain = make_http_server(
            "127.0.0.1", 0, configs=self.configs, devices=self.devices,
            auth=self.auth, limiter=self.limiter,
            settings_dict={"tls": True}, web_enabled=False)
        tls_thread = threading.Thread(
            target=tls_plain.serve_forever, daemon=True)
        tls_thread.start()
        old_port = self.port
        self.port = tls_plain.server_address[1]
        try:
            self.assertEqual(self.request("GET", "/")[0], 426)
            self.assertEqual(self.request("GET", "/static/app.js")[0], 426)
            self.assertEqual(self.request(
                "POST", "/login", raw="username=admin&password=pw",
                headers={"content-type":
                         "application/x-www-form-urlencoded"})[0], 426)
            tls_mac = "00:11:22:33:44:55"
            self.devices.set_policy(tls_mac, serve_config=True)
            self.assertEqual(self.request(
                "GET", f"/config/node?mac={tls_mac}")[0], 200)
        finally:
            self.port = old_port
            tls_plain.shutdown()
            tls_plain.server_close()


if __name__ == "__main__":
    unittest.main()
