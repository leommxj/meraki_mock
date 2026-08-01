# Meraki cloud mock (Part 2)

Standalone mock of the Meraki cloud for the MR56 axe-29. No code shared
with `config_generator/` — the only common ground is the Meraki key=value
config format.

Scope: config channel, web UI, and optional gRPC nextunnel control plane.
Legacy UDP mtunnel, lists, MQTT (`snakecharmer`), secure_fetch and firmware
upgrade are out of scope.

**Multi-device**: any number of APs can connect. Each is tracked by MAC
with its own policy (serve config? accept tunnel?), optional config
override, and independent nextunnel session + telemetry. Unknown devices
are *observe-only* by default: their tunnel and telemetry are accepted,
but `/config/node` returns 404 until you enable them in the UI.

**Authentication**: the web UI and JSON API require a login (single user,
credentials in `data/server.yaml`). `/config/node` stays unauthenticated —
the AP cannot log in — and is gated by the per-device policy instead.

## Quick start

Install the repository's single uv environment:

```sh
cd meraki_mock
uv sync
```

Run the mock:

```sh
cd cloud_mock
python3 server.py
```

On first run this generates `data/server.yaml` with a random web password
(printed to the console once). Create the ignored served config explicitly,
then edit any lab-specific values before serving a real AP:

```sh
cp data/configs.d/served_config.example data/configs.d/served_config
```

The
only CLI flags are:

| Flag | Description |
|------|-------------|
| `--config-file PATH` | use a different config file (default `./data/server.yaml`) |
| `--no-auth` | disable web login (INSECURE, testing only) |

Open `http://<host>:9999/` and log in (default user `admin`).

### Background service example

A minimal systemd user-service template is provided at
`meraki-mock.service`; it is not installed or enabled automatically.

## Configuration (data/server.yaml)

All runtime options live in one YAML file; relative paths resolve against
the file's directory. Annotated default:

```yaml
bind: 0.0.0.0
http_port: 9999
tls: false                # true = Web UI/API only on https_port
https_port: 8443          # http_port still serves /config/node for the AP
cert: certs/server.crt
key: certs/server.key
ca_cert: certs/mock-ca.crt

served_config: configs.d/served_config  # default config returned to APs
configs_dir: configs.d         # per-device overrides (<mac>/config)
devices_db: devices.json       # persisted device registry + policies
backoff: 0                     # X-Backoff-For header value in seconds

auth:
  username: admin
  password: password           # or password_hash: pbkdf2$iter$salt$hash

nextunnel:
  enabled: true
  grpc_port: 50051
  insecure: false              # true = gRPC without TLS (testing only)
  advertise_addr: 127.0.0.1:50051
  advertise_name: nextunnel.mock.meraki.com
  overlay_addr: fd0a:9b09:1f7:1::3
  dataplane: true

events:
  enabled: true
  syslog_port: 5514            # UDP port for AP-pushed syslog (0 = off)

poll_intervals: {telemetry: 30, clients: 30, wids: 60}
```

`password` (plaintext) is hashed in memory at startup; to store only a
hash, generate one:

```sh
python3 -c "from auth import hash_password; print(hash_password('secret'))"
```

A typical **direct-LAN** deployment sets
`nextunnel.advertise_addr` to `<mock-ip>:50051` and points each AP's
`secure_config_url` at `http://<mock-ip>:9999/config/node?`. On first
startup, the CA and these Nextunnel defaults initialize the mock-only
controls in Default config; after that, edit them in the Config page's
**Nextunnel / Inject Cert** block.

## Multi-device operation

The Devices panel lists every AP that ever fetched config or opened a
tunnel. Per device you can set:

- **alias** — free-form name, shown everywhere.
- **serve config** — off: `/config/node` returns 404 (the AP keeps its
  current config and retries later). On: the AP receives its config.
- **accept tunnel** — off: nextunnel streams from this MAC are rejected
  (`PERMISSION_DENIED`) and no telemetry is collected.

New devices default to observe-only (`serve config` off, `accept tunnel`
on). Policies persist in `data/devices.json`.

Each device can have a **config override**
(`data/configs.d/<mac>/config`).
The permanently visible sidebar selects Default config or one device.
Applying to a device without an override creates one from Default config;
deleting it restores Default inheritance. The same sidebar scopes
Nextunnel, dataplane, WIDS, clients and events to one AP or all APs.

### Layered config file

The served config file is self-describing — every UI-editable layer is
readable straight from the file via marker comments (no sidecar state):

```text
# BEGIN-base-BEGIN        managed keys (defaults + form), overrides
...                       already applied — these are the served values
# END-base-END
# BEGIN-override-BEGIN    user overrides as COMMENTS (inert on the AP):
# vap0:fbt_adaptive true  "key value" sets, a bare "key" removes from base
# END-override-END
# BEGIN-append-BEGIN      everything below is served verbatim
...
```

Rules: overrides always win over form/default values; an emptied form
field removes that key; the AP keeps the FIRST occurrence of a key, so
append lines duplicating a base key never take effect (the UI flags
them). Native fields declared in `ConfigStore.FIELDS` map directly to AP
keys. Mock-only Nextunnel/Inject Cert fields are persisted as inert
`# @mock` comments and expanded only in generated output. VAP sections
are dynamic and may all be removed. A hand-written file without markers
is read as "active key/value lines → base, free text → append" and
normalized into the marked layout on the next save. The editable preview
also supports deliberate full-text changes.

## Config channel (HTTP)

`config_updater` fetches:

```text
GET /config/node?cfg_ver=9&mac=<mac>&build=<build>&arch=arm64
    &board=axe&use_ssl_auth=1&reason=<reason>
```

Recommended: **plain HTTP**. Because `/etc/ssl/meraki-ca.crt` is rebuilt
from NAND on every boot, a TLS mock would need the CA re-appended after
reboot. HTTP avoids that entirely; `secure_config_url` accepts `http://`.

The mock URL (`secure_config_url`, the `secure_config_direct_443_*` keys and
`secure_config_server_ip`) lives in the **served config**
(`data/configs.d/served_config`), not in `config.local` — so the mock address
can be changed by editing `/storage/config` over SSH (one line), after which the next fetch
persists it automatically.

## Bootstrap the AP

`config.local` is an **address-independent policy layer**: serial + SSH
access lock (public key injected, firewall opened), `claimed true` (without
it the AP enters unclaimed setup mode and homes to the real Meraki cloud),
fetch-path shaping and real-cloud/firmware blackholes. `config.local` wins
over `/storage/config` for duplicate keys and
`leave_config_local_alone true` prevents `config_updater` from even pruning
it — so cloud can never disable serial/SSH access.

Easiest: open `http://<host>:9999/bootstrap` in the web UI, paste the SSH
public key, then preview or download `config.local`. The public key is
required so bootstrap cannot accidentally remove root recovery access; the
private key always stays on the workstation.

CLI equivalent — one tool, `deploy.py`. It always requires an explicit
transport and public-key path. SSH additionally requires the AP address and
private-key path; serial needs neither. `--served-config` is optional and,
when given, is pushed byte-for-byte as `/storage/config`. No address is
inferred or rewritten:

```sh
python3 deploy.py \
  --ap 192.168.222.110 \
  --key /path/to/private-key \
  --pubkey data/keys/mr56_ssh.pub \
  --served-config data/configs.d/served_config

python3 deploy.py \
  --serial /dev/ttyACM0 \
  --pubkey data/keys/mr56_ssh.pub \
  --served-config data/configs.d/served_config
```

Omit `--served-config` to push only `config.local`. Add `--no-reboot` to
leave the AP running after the verified push. SSH mode can add `--tunnel`;
the served config must already contain the tunnel-facing addresses.

Every push (SSH or serial) writes to a remote temp file, verifies by
read-back/sha256, then atomically `mv`s into place keeping the previous file
as `<path>.pushbak`. On any mismatch the AP is not rebooted and the live
config is untouched. The rendered `config.local` is also checked for the
access lock (serial, SSH key, firewall, claimed) before anything is sent.

Remember to flip the device's **serve config** switch in the UI — new
devices start observe-only.

## nextunnel gRPC

The AP's control/status plane is gRPC service `nextunnel.Nextunnel` with
methods `Chat`, `NewGossipStream`, `Route`, `Gossip`. On axe-29 the client
only ever opens `Route`. Every Route stream binds to a per-device session
(keyed by the MAC learned from `msg.src`); the mock keeps streams open,
logs metadata (`meraki_build`, `meraki_board`, `boot_*`,
`mtunnel-gateway-state`, ...) and exchanges overlay IPv6 packets.

Requirements:

- `grpcio` and `protobuf` installed.
- A server certificate signed by `data/certs/mock-ca.crt` (run
  `make_certs.sh`).
  Its SAN list must contain the name used as `nextunnel_backend_name`
  (default `nextunnel.mock.meraki.com`, already covered).
- The mock CA appended to the AP's `/etc/ssl/meraki-ca.crt` after each boot.
- `nextunnel_backend_name` set in the served config. The client verifies
  the server cert with `X509_check_host` against `--backend-name`
  (`SetSslTargetNameOverride` uses the same value), and `brain` always
  appends `--backend-name ` even when the key is absent (an empty value
  makes the shell swallow the next token and breaks the check). The boot
  payload therefore always emits `nextunnel_backend_name`/`_ipv6` lines.

### Automatic CA append (config-based boot persistence)

The Config page's **Nextunnel / Inject Cert** block controls this behavior:

- **Use mock cloud nextunnel** chooses between the generated mock steering
  payload and the local sinkhole configuration.
- **Inject CA on boot** controls only whether that payload appends the mock
  CA; Nextunnel can still be steered to a mock whose CA is already present.

When enabled, the mock emits a `nextunnel_server_addresses $(...)` value.
`brain` evaluates the command substitution before starting Nextunnel, so
it can append the CA and then return the real gRPC address. Mock control
values remain inert `# @mock` comments; only recognized AP keys are active.
This works through NAT and is reboot-persistent because `/storage/config`
survives reboots and brain reapplies it. If required steering values are
missing, rendering keeps the sinkhole active and reports a warning.

The AP's `/storage/config.local` must not pin `nextunnel_*` keys because
local config wins over served config for those keys.

### Direct LAN mode (no SSH forward)

When the mock host is directly reachable from the AP, point the AP's
`secure_config_url` at `http://<mock-ip>:9999/config/node?` and set
`nextunnel.advertise_addr` to `<mock-ip>:50051`; no SSH forward is needed.
The forwarded mode (`127.0.0.1:7734` / `127.0.0.1:50051`) only exists for
setups where the AP can only be reached through an SSH tunnel.

Operational note: the AP may recycle the Route stream (close and
immediately reopen it) whenever its gateway state flaps — visible as
periodic disconnect/connect pairs. The underlying gRPC channel stays up
and `/tmp/nextunnel_state` keeps reporting `nextunnel1 up`, so this is
benign.

## Overlay dataplane & telemetry

With the gRPC server enabled, the mock runs a per-device userspace
overlay dataplane (`dataplane.py`, no kernel TUN needed):

- Route teaching: the mock periodically sends ICMPv6 echo from
  `overlay_addr` (default `fd0a:9b09:1f7:1::3`, inside the AP's
  `fd0a:9b09:1f7:1::/64` tunnel prefix) so the AP learns a route to the
  mock backend. Echo replies validate the path both ways.
- evhttpd over tunnel: a minimal TCP client rides the Route stream, so
  the mock can issue real HTTP requests to the AP's evhttpd
  (`/api/tunnel/http_get?path=<evhttpd-URI>&port=7749&mac=<ap-mac>`).
- Event telemetry (`telemetry.py`): polls each AP's Click `event_log`
  through the tunnel every 30 s and stores new events in the ring buffer
  (`eventlog.py`, MAC-tagged), shown at `/api/tunnel_events` and in the web UI.
- Pushed syslog events (`events_server.py`): UDP receiver (default
  port 5514) for AP-pushed streams. When the served config sets
  `event_log_syslog_servers <ip> <port>` and/or
  `airmarshal_events_syslog_servers <ip> <port>` (note: space-separated
  "ip port" pairs, NOT `ip:port`), the AP's Click SyslogSource elements
  push event_log / airmarshal events straight to the mock — no tunnel
  needed. Source IPs are mapped to device MACs where known.
  **Destinations alone are not enough**: the AP only forwards event
  types listed in `event_log_syslog_events` (`type facility severity`
  triplets); without that key nothing is ever sent (verified on axe-29:
  `syslog_event_log/count` stays 0). The mock ships a cloud-authentic
  list (plus a few debug-useful types: state_change, channel_changed,
  config_change, ssh_login, radio_reset, failsafe_mode), auto-filled into
  the served config whenever `event_log_syslog_servers` is set (and removed
  with it).
- WIDS tracker (`wids.py`): periodically pulls each AP's WIDS tables
  (`proberesp_tracker` rogue AP candidates, `probereq_tracker` probing
  devices, `promisc_client_tracker` unassociated clients). The syslog
  server addresses, `wips_enabled` (detection) and `wips_contain_enabled`
  are plain config keys, edited in the Config tab's sysbase/Misc groups;
  keep containment `false` — deauthing neighbors must always be a
  conscious choice.

### Device-data pollers (`handlers/` package)

All tunnel-based device-state pollers live in `cloud_mock/handlers/`,
built on a shared `BasePoller` (`base.py`: polling loop, per-device
error isolation, `_click()`/`_read()` fetch helpers). The device-side
paths consumed are declared once in `handlers/__init__.py` (`CLICK` /
`PROC` / `SYS`), verified on the MR56. Current pollers:

- `events.py` — event_log via tunnel (see above)
- `clients.py` — current wireless clients (+ assoc bw estimate)
- `wids.py` — WIDS trackers (see above)
- `radio_status.py` — actual per-radio channel/width/utilization/txstats/
  DFS-NOL/power caps (`/api/radio_status`; configured power merged at the
  API layer)
- `wireless_health.py` — post-association stage timing (ARP/DHCP/DNS)
  and active client alerts (`/api/wireless_health`)
- `rf_environment.py` — per-channel utilization table + neighbor BSS
  scan results (`/api/rf_environment`)
- `ble.py` — BLE ibeacon/eddystone tables (`/api/ble`)
- `uplink.py` — wired0 link speed/duplex + LLDP/CDP PoE negotiation
  (`/api/uplink`)

All of the above also have per-device variants under
`/api/devices/<mac>/<name>`. The web UI shows them in the Wireless tab
(uplink appears in the expanded device row on the Devices tab).

Nextunnel and pushed Syslog are optional. Tunnel-based telemetry, clients
and WIDS polling run only when Nextunnel sessions/dataplanes are available;
config distribution and the web UI continue without them.

### evhttpd endpoint surface (Dashboard live tools)

Every Dashboard-style device endpoint is reachable through the tunnel via
`/api/tunnel/http_get?mac=<ap>&path=<evhttpd URI>` (device port 7749).
Groups verified live on the MR56:

- state: `/click_read?handler=<clickfs path>` (nested paths ok),
  `/read_file?file=`, `/cat`, `/df`, `/top`, `/grep`, `/tail`, `/md5sum`,
  `/sha1sum`
- live tools: `/ping`, `/fping`, `/hping`, `/arping`, `/traceroute`,
  `/click_mtr`, `/dns_lookup?dns_server=&domain=`, `/netcat`, `/tcp_test`
  (throughput client), `/curl?url=`, `/tcpdump?device=&c=&session_hash=`
  (slow path only — QCA NSS offload hides unicast flows),
  `/pcap_dump?radios=&y=127&raw_pcap=1` (real 802.11 frames incl. data,
  mirrored via the Click wireless_log pipeline onto the `wireless_log`
  ToHost device; the mock's `/livetools/capture` API saves these to
  `data/captures/`), sessions stopped via `/command_stop?session_hash=<h>`,
  `/snmpwalk?host=`, `/eapol_test`, `/birdc`. The mock wraps these in a
  Live Tools UI (Nextunnel tab) via `handlers/livetools.py`; the overlay
  TCP pool demuxes by source port so long streams never starve pollers.
  `tcp_test_server.py` is a standalone-capable test_tcp_server clone
  (kernel zero-copy sendfile; `tcp_test_port` in server.yaml, 0 =
  disable, `python3 tcp_test_server.py --port 7752` runs anywhere) so
  `tcp_test` can target the mock itself for real AP <-> mock figures
- wireless: `/ap_sensor?bssid=`, `/tams`, `/object_detections`
  (`/phy_test` returns 400 on MR56)
- do not call: `/wipe_disk`, `/baykok` (signed commands), `/custom_dns`,
  `/snakecmd`, `/test_mdio`

The full probed list with sample outputs is in
`../../docs/mr56_device_notes.md` ("Cloud-facing service surface").

## HTTPS mode

Set `tls: true` to serve the web UI and API only over TLS on `https_port`
(8443), using `cert`/`key` above (the same pair the gRPC server uses).
The plain-HTTP listener on `http_port` keeps only `/config/node`, which the
AP's `config_updater` needs; all other routes return `426 HTTPS Required`.
Session cookies are therefore always `Secure` in TLS mode.

The cert is self-signed, so browsers warn once; import
`data/certs/mock-ca.crt` as a trusted CA to silence it. The shipped cert's
SANs do not include your LAN IP — regenerate with
`EXTRA_SAN=IP:<your-ip> ./make_certs.sh` if that matters (regenerating
also re-creates the CA, which must then be re-pushed to every AP). Existing
certificates are protected from accidental overwrite; set `FORCE=1` only for
an intentional CA rotation.

## Web UI / API

Open `http://<host>:9999/` and log in. Session cookies are HttpOnly +
SameSite=Lax with a 12 h sliding expiry; login failures lock the source
IP for 60 s after 5 tries.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/` | dashboard (login required) |
| GET/POST | `/login` | login page / authenticate |
| POST | `/logout` | end session |
| GET/POST | `/bootstrap` | first-time config.local generator (login required) |
| POST | `/bootstrap/download` | same, as file download |
| GET | `/api/devices` | device list incl. policies |
| POST | `/api/devices/<mac>/policy` | add device / set serve_config / accept_nextunnel / alias |
| DELETE | `/api/devices/<mac>` | remove device from the registry |
| POST | `/api/devices/<mac>/ip_allowlist` | set per-device config source-IP allowlist |
| GET | `/api/devices/<mac>/config` | effective config layers + override state |
| POST | `/api/devices/<mac>/config` | save layers `{form, overrides, append}` (creates override) |
| POST | `/api/devices/<mac>/config/preview` | render would-be device config `{text, warnings}` |
| POST | `/api/devices/<mac>/config/raw` | write device config text verbatim |
| POST | `/api/devices/<mac>/config/override` | create override from Default config |
| DELETE | `/api/devices/<mac>/config` | delete override (inherit Default config) |
| GET | `/api/devices/<mac>/events` | pushed Syslog events for one device |
| GET | `/api/devices/<mac>/tunnel_events` | tunnel-polled events for one device |
| GET | `/api/devices/<mac>/clients` | clients for one device |
| GET | `/api/devices/<mac>/wids` | WIDS tables for one device |
| GET | `/api/devices/<mac>/nextunnel` | session status for one device |
| GET | `/api/devices/<mac>/tunnel` | dataplane stats for one device |
| GET | `/api/devices/<mac>/msglog` | Route message capture state |
| POST | `/api/devices/<mac>/msglog` | toggle message capture |
| GET | `/api/config` | Default config layers `{cfg, overrides, append}` |
| POST | `/api/config` | save Default layers `{form, overrides, append}` |
| POST | `/api/config/preview` | render would-be Default config `{text, warnings}` |
| GET | `/api/config/current` | raw Default config text |
| GET | `/api/config/schema` | Config form schema and radio definitions |
| POST | `/api/config/raw` | write Default config text verbatim |
| GET | `/api/tunnel` | all dataplane stats |
| GET | `/api/tunnel/http_get?path=<URI>&port=7749&mac=<m>` | HTTP GET to an AP's evhttpd through the tunnel |
| GET | `/api/events` | all pushed Syslog events |
| GET | `/api/tunnel_events` | all tunnel-polled events |
| GET | `/api/clients` | clients across all APs |
| GET | `/api/wids` | WIDS tables across all APs |
| GET | `/api/nextunnel` | all nextunnel sessions |
| GET | `/api/server_info` | effective settings (credentials hidden) |
| GET | `/config/node` | AP config fetch endpoint (no login) |

The UI refreshes every 5 s. Overview's **Online** count includes APs with
an active Nextunnel session or control-plane activity in the last 5 minutes;
**Registered** means `serve_config` is enabled.

## Files

| File | Purpose |
|------|---------|
| `server.py` | entry point |
| `settings.py` | `data/server.yaml` loading/generation/validation |
| `auth.py` | PBKDF2 password hashes, sessions, login rate limiting |
| `bootstrap.py` | first-time config.local generator |
| `devices.py` | device registry + per-device policy & IP allowlist (persisted) |
| `configs.py` | thread-safe config store (Default + per-device overrides) |
| `sessions.py` | per-device nextunnel sessions |
| `http_server.py` | stdlib HTTP config + web UI |
| `grpc_server.py` | optional gRPC nextunnel server |
| `dataplane.py` | userspace overlay IPv6 dataplane |
| `telemetry.py` | event_log poller |
| `clients.py` | wireless client tracker |
| `wids.py` | WIDS tracker |
| `eventlog.py` | event ring buffer |
| `events_server.py` | UDP syslog receiver |
| `payloads.py` | Nextunnel steering / optional CA payload generator |
| `proto/nextunnel.proto` | reconstructed protobuf |
| `proto/nextunnel_pb2*.py` | generated Python bindings |
| `make_certs.sh` | mock CA + server cert |
| `data/server.yaml` | local runtime configuration (generated, ignored) |
| `data/devices.json` | persisted device policies (generated, ignored) |
| `data/configs.d/served_config.example` | tracked, sanitized Default config template |
| `data/configs.d/served_config` | local Default config returned to APs (ignored) |
| `data/configs.d/<mac>/config` | per-device config overrides (generated, ignored) |
| `data/certs/` | local mock CA and server certificate/key (ignored) |
| `data/keys/mr56_ssh.pub` | local public key used by `deploy.py` (ignored) |
| `data/logs/` | optional local log files (ignored) |
| `bootstrap.config.local` | static policy layer template (no addresses) |
| `deploy.py` | one-command AP deploy: render + verified push (SSH/serial) + reboot |

## Notes

- `wireless_mqtt_config` is not implemented; it is only used by the BLE
  sensor gateway `snakecharmer`, which does not run on the MR56 AP.
- The web UI is served over plain HTTP by default — fine on a trusted lab
  LAN; set `tls: true` if the login password could be sniffed.

## Security considerations

This mock is a **lab tool**. Run it only on a controlled network. Known
gaps versus the real Meraki cloud:

- **`/config/node` is unauthenticated.** It cannot use the web login
  (the AP fetches it machine-to-machine), and the only "identity" is the
  self-reported `mac=` query parameter. A MAC address is not a secret —
  it appears in beacon frames (BSSID), ARP tables and on the device
  label. Anyone on the LAN who knows a registered AP's MAC can fetch its
  full config, which contains the WiFi passphrase and the nextunnel
  payload (mock CA, server addresses). Unknown MACs get 404
  (observe-only default), but that is obscurity, not authentication.
- **The plain-HTTP config channel has no server authentication either.**
  The AP does not verify who served the config on this channel (no TLS,
  no signing), so a same-L2 attacker (ARP spoofing etc.) could feed the
  AP a malicious config. The real cloud uses HTTPS + mutual TLS with the
  device SUDI certificate (private key burned into the TAM) — the mock
  cannot replicate that without terminating mTLS itself.
- The gRPC nextunnel channel *is* TLS (server cert pinned via the
  boot-payload CA), but client-device certificates are not verified.

Mitigations available here:

- **Per-device config IP allowlist** (recommended): restrict a device's
  `/config/node` fetches to its known source IPs. Editable per device in
  the web UI's Devices table (comma separated, CIDR ok; empty = allow
  all) and persisted in `data/devices.json`. Fetches from other IPs still get
  recorded in the device list; copy its current IP into the expanded
  device row's allowlist. Blocked fetches are logged.
- Keep `tls: true` on untrusted segments so the web login password and
  session cookie are not sniffable.
- Treat `data/server.yaml`, `data/devices.json` and the served configs as
  sensitive files (they hold the web password and WiFi passphrase).
