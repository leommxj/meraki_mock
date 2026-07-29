# Utilities

Standalone maintenance tools that do not belong to the config generator or
the running cloud mock.

## Unified firmware extractor

`extract_meraki_firmware.py` is the only supported extraction entry point:

- `flash` automates MR56 Qualcomm NANDC raw/main depaging, UBI volume export,
  `/storage`, FIT/rootfs/DTB, diagnostic initramfs, BCH4/CRC analysis, and
  device-specific patch-input preparation.
- `images` extracts standalone MR42/MR56 FIT images, storage UBIFS payloads,
  and diagnostic payloads.

Use the repository's single uv environment. From `meraki_mock/`:

```sh
sudo apt-get update
sudo apt-get install -y build-essential swig python3-dev \
  mtd-utils device-tree-compiler libfdt-dev cpio xz-utils gzip
uv sync
```

```sh
uv run python utils/extract_meraki_firmware.py flash \
  /path/to/mr56-raw-1.bin /path/to/mr56-raw-2.bin \
  --output-root /path/to/extracted

uv run python utils/extract_meraki_firmware.py images \
  --fit-only --fit-input /path/to/part.safe \
  --fit-label part.safe --out /path/to/extracted-fit
```

## MR56 storage config patcher

`mr56_patch_storage_configlocal.py` is the canonical and only supported MR56
flash patch entry point. It patches both `/storage/config.local` and
`/storage/config`, and accepts either a Qualcomm NANDC BCH4 raw dump
(`0x10800000` bytes) or a main-only dump (`0x10000000` bytes).

Real MR56 `storage` volumes are sparse. The patcher extracts the original
device files, renames the old volume to `storage.bak`, and creates a minimal
replacement `storage` on unused PEBs. With raw input, unchanged pages and
their OOB/ECC bytes are copied byte-for-byte; only modified pages are BCH4
encoded again. The input file is never modified in place.

Python packages come from the same `uv sync`. The patch command additionally
uses the system `mkfs.ubifs` binary from `mtd-utils`.

Examples:

```sh
uv run python utils/mr56_patch_storage_configlocal.py check \
  --input /path/to/mr56-dump.bin

uv run python utils/mr56_patch_storage_configlocal.py patch \
  --input /path/to/mr56-dump.bin \
  --output /path/to/new-mr56-dump.patched.raw.bin \
  --config-local /path/to/config.local \
  --config /path/to/config
```

The patcher never adds, removes, or normalizes configuration lines. File mode
requires both files and writes their exact bytes. The identity and boot-count
files are taken from the input dump.

A paired SSH + dual-band NAT hotspot example is in
`utils/examples/mr56_patch/ssh_hotspot/`. Copy and edit both files before
passing them as `--config-local` and `--config`. It uses the previously
verified `pi@mr56` public key and the WPA2 password `changeme123`, keeps
`claimed true`, opens both SSH firewall gates, and avoids the known `/24`
client-mask and raw hostapd-option failure modes. A physical wired carrier
and valid uplink DHCP state are still required for `brain` to leave
`scanwait` and operate the hotspot normally. The original minimal two-line
serial example is kept as
`utils/examples/mr56_patch/serial_shell/config.local`; it must still be paired
with a deliberate `config` file.

Alternatively, directory mode requires a complete five-file bundle:

```sh
uv run python utils/mr56_patch_storage_configlocal.py patch \
  --input /path/to/mr56-dump.bin \
  --output /path/to/new-mr56-dump.patched.raw.bin \
  --patch-input-dir /path/to/patch_inputs
```

Directory mode cannot be combined with the two file options. Examples live in
`utils/examples/mr56_patch/`. Never copy `unique_config_secret` from another AP.

Run with `--help` or `<command> --help` for the full option list. The input
image is never modified in place, and existing outputs require an explicit
`--overwrite`.
