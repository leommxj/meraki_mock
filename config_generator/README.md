# MR56 config.local generator

Generates `/storage/config.local` for offline MR56 operation: SSH root,
bridge or NAT VAPs, DHCP/static uplink, dual-band RF tuning (up to
2.4 GHz HE40 + 5 GHz HE160), cloud fully blocked.

## Usage

```bash
# Default debug profile: wired DHCP uplink + wireless DHCP/NAT.
python3 -m config_generator \
  --ssh-public-key-file ../workspace_keys/mr56_ssh.pub \
  -o /tmp/config.local

# Or select any fully controlled profile.
python3 -m config_generator \
  -c config_generator/examples/mr56_bridge_split.yaml \
  --ssh-public-key-file ../workspace_keys/mr56_ssh.pub \
  -o /tmp/config.local

cat /tmp/config.local | ssh -i workspace_keys/mr56_ssh root@192.168.222.110 \
  'cat > /storage/config.local && sync && reboot -f'
```

## Examples

| File | Mode | SSID | Use case |
|------|------|------|----------|
| `mr56_minimal.yaml` | NAT | `mr56test` (both bands) | Default first bring-up/debug profile; wired DHCP uplink plus AP DHCP/NAT |
| `mr56_bridge_unified.yaml` | bridge | `mr56test` (both bands) | High performance, one SSID; clients pick the band |
| `mr56_bridge_split.yaml` | bridge | `mr56test_24g` + `mr56test` | High performance, separate SSIDs per band (verified live) |
| `mr56_nat_unified.yaml` | NAT | `mr56test-nat` (both bands) | AP serves client DHCP + NAT; wired carrier and a valid uplink IP remain required |

All profiles require a physical `wired0` carrier and a valid DHCP or static
uplink state. Without carrier, `brain` stays in `scanwait`; the configured
SSID and client DHCP/NAT do not enter normal gateway operation. Neither
`claimed: true` nor a static wired IP bypasses this physical-link check.

## Bridge vs NAT (both verified against the Click data plane)

- **Bridge (`no_nat: true`)**: clients get DHCP from the upstream network,
  same broadcast domain as wired. Verified in Click:
  `client_ip_table/vaps` shows `nat false`; client DHCP is forwarded
  through `dhcp_tracker` to `wired0`; the AP's own DHCPServerHash is
  bypassed. There is no Linux `br0` — bridging is done by the Click
  kernel graph with proxy ARP/NDP.
- **NAT (`no_nat: false`)**: the AP serves DHCP itself via the Click
  `DHCPServerHash` element and NATs client traffic through its wired IP.
  This client-side DHCP behavior still depends on `brain` first reaching
  gateway mode through a valid wired uplink. Default client subnet is
  **10.128.128.0/8** (AP/router/DNS =
  10.128.128.128). To customize, set `clients_ip` / `clients_mask`
  (optionally `clients_gateway_ip` / `clients_broadcast`).

> **WARNING**: `clients_mask` prefix MUST be `/8`–`/16` (e.g. `255.0.0.0`
> or `255.255.0.0`). A `/24` mask fails `check_config_dependencies` and
> triggers `MerakiConfig::reset()`, wiping the entire config (SSID falls
> back to open `meraki`). The generator rejects this mask and refuses to render.

## Verified on axe-29

| Feature | How |
|---------|-----|
| 2.4 GHz 11ax HE40 | `width: 40` + `max_mode: 6` → `11GHE40PLUS` (ch 1/11 only; ch 6 falls back to 20 MHz) |
| 5 GHz 11ax HE160 | `width: 160` + `max_mode: 6` → `11AHE160` |
| 5 GHz auto-start | `claimed: true` (cloud stays blocked) |
| TX power | `tx_power_dbm` 0-30; effective ~23 dBm (2.4G) / ~26 dBm (5G) — driver/board capped |
| Static channel | needs `is_auto_channel_monN false`, `auto_channel_monN false`, `gw_local_channel_assignment false` (emitted automatically) |
| Country | `country: US` → driver-level `setCountry` |
| WPA2-only | `wpa_wpa1_allowed: false` → `wpa=2`, `wpa_pairwise=CCMP` |

## YAML keys

| Key | Maps to | Notes |
|-----|---------|-------|
| `radios[N].channel` | `default_channel_monN` | |
| `radios[N].width` | `channel_width_monN` | 2.4G: 20/40; 5G: 20/40/80/160 |
| `radios[N].tx_power_dbm` | `tx_power_limit_wifiN` | 0-30 |
| `radios[N].max_mode` | `max_mode_wifiN` | 1=a..5=ac, 6=ax |
| `country` | `country` | 2-letter code |
| `claimed` | `claimed` | must be `true` for 5 GHz |
| `vaps[N].no_nat` | `vapN:no_nat_enabled` | `true`=bridge, `false`=AP DHCP+NAT |
| `vaps[N].enabled_wifi` | `vapN:enabled_wifiX` | restrict VAP to radios, e.g. `[0]` = 2.4 GHz only |
| `vaps[N].hostapd_options` | `vapN:hostapd_extra_config_json` | raw lines; rarely needed |
| `clients_ip/mask/gateway_ip/broadcast` | `clients_*` | NAT subnet override; mask /8–/16 only |

## Do not

- Set a `/24` `clients_mask` — triggers `MerakiConfig::reset()`.
- Inject `ieee80211ac`/`vht_*`/`he_*` hostapd options — binary rejects them,
  watchdog reboots.
- Set `claimed: false` with dual-band configs — kills the 5 GHz radio.
