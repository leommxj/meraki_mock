# Utilities

Standalone maintenance tools that do not belong to the config generator or
the running cloud mock.

## MR56 storage config.local patcher

`mr56_patch_storage_configlocal.py` patches `/storage/config.local` in an
offline MR56 NAND main-area dump, a dump with interleaved OOB data, or a UBI
partition image.

The tool deliberately accepts only a complete, linear `storage` UBI volume
mapping. It rejects sparse or incomplete mappings, including the currently
known real MR56 dump, rather than producing an unsafe image.

Requirements:

- Python package `ubi_reader` (imported as `ubireader`)
- `mkfs.ubifs` from `mtd-utils` when using the `patch` command

Examples:

```sh
python3 utils/mr56_patch_storage_configlocal.py check \
  --input /path/to/mr56-dump.bin

python3 utils/mr56_patch_storage_configlocal.py patch \
  --input /path/to/mr56-dump.bin \
  --output /path/to/mr56-dump.patched.bin \
  --work-dir /path/to/patch-work
```

Run with `--help` or `<command> --help` for the full option list. The input
image is never modified in place.
