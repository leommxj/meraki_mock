# MR56 patch configuration examples

The patcher always replaces `config.local` and `config` together. It never
adds, removes, or rewrites any setting inside them.

`ssh_hotspot/` is a paired cloud-independent, wired-uplink example:

- `config.local` keeps recovery access enabled: serial console, SSH public
  key, root authorization, `claimed true`, both SSH firewall gates open, and
  all known real-cloud config/firmware/tunnel paths pinned to loopback.
- `config` enables a WPA2 NAT hotspot on 2.4 GHz and 5 GHz and uses DHCP on
  the wired uplink.

The MR56 must have a physical Ethernet carrier and obtain a valid wired DHCP
lease. Live testing and reverse engineering show that `brain` otherwise stays
in its `scanwait` loop; the configured SSID, wireless DHCP/NAT, and normal SSH
operation must not be expected without the wired link. `claimed true` and a
static wired IP do not bypass the carrier check.

The SSH example contains the previously verified `pi@mr56` public key. Its
matching private key is still required when connecting. The example SSID is
`MR56-Lab` and its WPA2 password is `changeme123`; change either value when
the lab environment requires it.

`serial_shell/config.local` is the original minimal two-line example. It only
preserves `config.local` and enables the serial console; it does not enable
SSH, open the SSH firewall, set `claimed true`, or configure a hotspot. The
patcher still requires it to be supplied together with a deliberate `config`,
normally the one extracted from the same device.

The SSH + hotspot example deliberately:

- keeps `claimed true`; an unclaimed MR56 does not reliably start the 5 GHz
  radio and may enter real-cloud setup behavior;
- sets `firewall_host_ssh false` and `firewall_inet_ssh false`; `true` blocks
  inbound SSH on the Click host/NAT paths;
- sets `leave_config_local_alone true`, preventing `config_updater` from
  pruning the recovery settings;
- omits all `clients_*` keys, using the firmware NAT default. In particular,
  do not add a `/24` `clients_mask`, which causes this firmware to reset the
  whole configuration;
- avoids raw `ieee80211ac`, `vht_*`, and `he_*` hostapd overrides that have
  caused hostapd failures and watchdog reboots.

For the SSH + hotspot example, copy both files into the `patch_inputs/`
directory produced by the extractor. Keep the three identity/boot files from
that same device:

```sh
cp utils/examples/mr56_patch/ssh_hotspot/config.local /path/to/patch_inputs/config.local
cp utils/examples/mr56_patch/ssh_hotspot/config /path/to/patch_inputs/config
```

Directory mode expects one directory containing all of these exact files:

```text
config.local
config
unique_config_secret
BOOT_COUNT
BOOT_COUNT.reserve
```

Then patch the complete directory, or pass the two files explicitly. Never
copy identity files between APs.
