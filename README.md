# Meraki Mock

Local-only toolkit for Meraki MR56 offline operation.

## Layout

```
meraki_mock/
├── config_generator/   # Generate /storage/config.local from a YAML/JSON spec
├── cloud_mock/         # Local Meraki cloud mock (config + web + nextunnel)
├── utils/              # Offline MR56 dump maintenance tools
└── tests/              # Unit tests
```

## Part 1: config generator

```bash
python3 -m config_generator \
  -c config_generator/examples/mr56_bridge_split.yaml -o /tmp/config.local
```

Examples: `mr56_minimal` (debug bring-up), `mr56_bridge_unified` /
`mr56_bridge_split` (bridge mode, unified / per-band SSIDs),
`mr56_nat_unified` (AP serves DHCP + NAT). See
`config_generator/README.md` for details.

Verified on-device (axe-29): dual-band AP from config alone — 2.4 GHz
HE40 and 5 GHz HE160, pure WPA2-CCMP, country `US`, cloud fully blocked.
Key enabler for 5 GHz: `claimed: true` (cloud stays sinkholed).

## Utilities

`utils/extract_meraki_firmware.py` is the single extraction entry point for
MR56 full flash dumps and standalone MR42/MR56 firmware payloads.

`utils/mr56_patch_storage_configlocal.py` patches `/storage/config.local` and
`/storage/config` inside offline MR56 Qualcomm NANDC raw or main-only dumps.
It supports the sparse `storage` layout found in real dumps by preserving the
old volume as `storage.bak` and creating a small replacement volume. See `utils/README.md`
for dependencies, safety checks and usage.

## Part 2: cloud mock

Everything is configured in `cloud_mock/data/server.yaml` (generated with a
random web password on first run):

```bash
cd cloud_mock
python3 server.py
```

Then open `http://<host>:9999/` and log in. Multiple APs are supported:
each device is observe-only until you enable config serving for it in the
Devices panel.

Typical direct-LAN setup (mock host reachable from the APs), in
`data/server.yaml`:

```yaml
nextunnel:
  advertise_addr: 192.168.222.218:50051
```

Verified end-to-end, **reboot-persistent**: `config_updater` fetched
`/config/node` over plain HTTP from the mock, replaced `/storage/config`,
and brain reloaded — SSID and RF now driven by
`cloud_mock/data/configs.d/served_config`.
No TLS/CA is needed for the config channel because
`secure_config_url http://...` is accepted by the device. Ownership:
`config.local` is a static policy layer (serial/SSH/key/firewall, `claimed`,
fetch-path shaping, real-cloud blackholes — no addresses); `/storage/config`
(the served config) owns the mock address and everything dynamic.

The nextunnel gRPC channel requires TLS because the AP hard-codes
`grpc::TlsCredentials`. Since the device is locked, the mock CA must be
appended to `/etc/ssl/meraki-ca.crt` after each boot. The Config page's
**Nextunnel / Inject Cert** controls generate a reboot-persistent
`nextunnel_server_addresses $(...)` payload in the served config. Nextunnel
steering and CA injection are separate switches. The mock server never SSHes
into an AP; boot persistence is entirely config-driven.

See `cloud_mock/README.md` for protocol notes, deployment paths, and the
full `data/server.yaml` reference.

## Dependencies

The repository uses one uv project and one `.venv` for the config generator,
cloud mock, extractor, and patcher:

```bash
uv sync
```

Offline firmware tools also require the system packages listed in
`utils/README.md`.

## Tests

```bash
python3 -m unittest discover -v tests/
```
