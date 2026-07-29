#!/usr/bin/env python3
"""Canonical Meraki firmware and flash extraction utility.

The ``flash`` command automates MR56 Qualcomm NANDC dump extraction and
integrity analysis.  The ``images`` command extracts MR42/MR56 FIT images,
storage UBIFS payloads, and diagnostic initramfs payloads.  Input images are
always read-only.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import lzma
import os
import re
import shlex
import shutil
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any


UV_PROJECT = Path(__file__).resolve().parents[1]
PATCH_SCRIPT = UV_PROJECT / "utils" / "mr56_patch_storage_configlocal.py"

NAND_MAIN_SIZE = 0x10000000
NAND_RAW_SIZE = 0x10800000
UBI_OFFSET = 0x01280000
UBI_SIZE = 0x0ED80000
PEB_SIZE = 0x20000
LEB_SIZE = 126976
VID_HDR_OFFSET = 2048
UBI_EC_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"
DEFAULT_FIT_INPUTS = [Path("dump_ubi0_1_part.safe"), Path("dump_ubi0_2_part.old")]
DEFAULT_DIAGNOSTIC_INPUT = Path("dump_ubi0_0_diagnostic1")
DEFAULT_STORAGE_INPUT = Path("dump_ubi0_3_storage")

INSTALL_HINT = """Missing extraction dependencies. On Ubuntu, install them with:

  sudo apt-get update
  sudo apt-get install -y build-essential swig python3-dev \\
    mtd-utils device-tree-compiler libfdt-dev cpio xz-utils gzip
  cd meraki_mock
  uv sync

Then run this script with: uv run python utils/extract_meraki_firmware.py
"""


class ExtractionError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def clean_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.@-]+", "_", value)


def find_command(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    venv_sibling = Path(sys.executable).parent / name
    if venv_sibling.is_file() and os.access(venv_sibling, os.X_OK):
        return str(venv_sibling)
    return None


def run_logged(cmd: list[str], log_path: Path, cwd: Path | None = None) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print("+", shlex.join(cmd))
    with log_path.open("w") as log:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            text=True,
            stdout=log,
            stderr=subprocess.STDOUT,
            check=False,
        )
    if proc.returncode != 0:
        tail = log_path.read_text(errors="replace")[-6000:]
        raise ExtractionError(
            f"command failed with exit {proc.returncode}: {shlex.join(cmd)}\n"
            f"log: {log_path}\n{tail}"
        )


def require_dependencies(skip_firmware: bool, skip_ecc: bool) -> None:
    missing: list[str] = []
    for command in ["ubireader_display_info", "ubireader_extract_images", "ubireader_extract_files"]:
        if find_command(command) is None:
            missing.append(command)

    modules = ["ubireader"]
    if not skip_firmware:
        modules.append("libfdt")
        for command in ["cpio", "xz", "gzip"]:
            if find_command(command) is None:
                missing.append(command)
    if not skip_ecc:
        modules.append("bchlib")

    for module in modules:
        if importlib.util.find_spec(module) is None:
            missing.append(f"python:{module}")

    source_files = [PATCH_SCRIPT]
    for source in source_files:
        if not source.is_file():
            missing.append(str(source))

    if missing:
        raise ExtractionError(INSTALL_HINT + "\nMissing: " + ", ".join(sorted(set(missing))))


def safe_reset_case(case_dir: Path, allowed_parent: Path, force: bool) -> None:
    if not case_dir.exists():
        return
    if not force:
        raise ExtractionError(f"output already exists: {case_dir}; choose another --output-root or use --force")

    resolved = case_dir.resolve()
    parent = allowed_parent.resolve()
    if resolved.parent != parent or resolved == parent or len(resolved.parts) < 4:
        raise ExtractionError(f"refusing to remove unsafe output path: {resolved}")
    shutil.rmtree(resolved)


def load_patch_module():
    module_name = "mr56_patch_storage_configlocal_for_extraction"
    spec = importlib.util.spec_from_file_location(module_name, PATCH_SCRIPT)
    if spec is None or spec.loader is None:
        raise ExtractionError(f"cannot import patch helper: {PATCH_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def patch_readiness(main_path: Path) -> dict[str, Any]:
    helper = load_patch_module()
    main = helper.read_main(main_path)
    return helper.inspect_main(main)


def find_volume_files(volume_root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for path in sorted(volume_root.rglob("*_vol-*.ubifs")):
        match = re.search(r"_vol-(.+)\.ubifs$", path.name)
        if match:
            found[match.group(1)] = path
    return found


def prepare_patch_inputs(storage_root: Path, output: Path) -> dict[str, Any]:
    output.mkdir(parents=True, exist_ok=True)
    required = ["config", "config.local", "unique_config_secret", "BOOT_COUNT", "BOOT_COUNT.reserve"]
    missing = [name for name in required if not (storage_root / name).is_file()]
    if missing:
        raise ExtractionError(f"extracted storage is missing patch seed files: {', '.join(missing)}")

    for name in required:
        shutil.copy2(storage_root / name, output / name)

    (output / "README.txt").write_text(
        "Exact device-specific patch inputs extracted from /storage.\n"
        "The patcher never modifies config.local or config automatically.\n"
        "Edit those two files explicitly before running the suggested command.\n"
        "Never copy unique_config_secret or BOOT_COUNT files from another device.\n"
    )
    return {
        "config_local_size": (storage_root / "config.local").stat().st_size,
        "config_size": (storage_root / "config").stat().st_size,
        "unique_config_secret_sha256": sha256_file(storage_root / "unique_config_secret"),
    }


def read_firmware_identity(firmware_root: Path, label: str) -> dict[str, str]:
    root = firmware_root / "fit" / clean_name(label) / "ramdisk_root"
    result: dict[str, str] = {}
    for name in ("MERAKI_BUILD", "MERAKI_BOARD", "MERAKI_ARCH"):
        path = root / name
        if path.is_file():
            result[name] = path.read_text(errors="replace").strip()
    return result


def summarize_ecc(report_path: Path) -> dict[str, Any]:
    report = json.loads(report_path.read_text())
    if "summary" in report:
        summary = report["summary"]
        return {
            "status": report["status"],
            "static_crc_error_count": summary["static_crc_errors"],
            "uncorrectable_pages": summary["uncorrectable_pages"],
            "correctable_pages": summary["correctable_pages"],
            "clean_part_safe_mismatches": summary["clean_part_safe_mismatch_bytes"],
            "report": str(report_path),
        }
    static_crc_count = sum(len(items) for items in report["static_crc_errors"].values())
    uncorrectable = sum(len(item["uncorrectable_pages"]) for item in report["bch_scan"].values())
    correctable = sum(len(item["correctable_pages"]) for item in report["bch_scan"].values())
    clean_compare = report.get("part_safe_clean_compare")
    clean_mismatches = None if clean_compare is None else len(clean_compare["mismatches"])
    return {
        "status": "ok"
        if static_crc_count == 0 and uncorrectable == 0 and correctable == 0 and clean_mismatches in (None, 0)
        else "warning",
        "static_crc_error_count": static_crc_count,
        "uncorrectable_pages": uncorrectable,
        "correctable_pages": correctable,
        "clean_part_safe_mismatches": clean_mismatches,
        "report": str(report_path),
    }


def write_summary_text(report: dict[str, Any], output: Path) -> None:
    patch = report["patch_readiness"]
    safe_identity = report.get("firmware", {}).get("part.safe", {})
    ecc = report.get("ecc", {})
    lines = [
        f"input={report['input']}",
        f"input_kind={report['input_kind']}",
        f"input_sha256={report['input_sha256']}",
        f"main_image={report['main_image']}",
        f"main_sha256={report['main_sha256']}",
        f"firmware_build={safe_identity.get('MERAKI_BUILD', 'not extracted')}",
        f"firmware_board={safe_identity.get('MERAKI_BOARD', 'not extracted')}",
        f"firmware_arch={safe_identity.get('MERAKI_ARCH', 'not extracted')}",
        "volumes=" + ",".join(f"{item['id']}:{item['name']}" for item in patch["volumes"]),
        f"storage_is_sparse={str(patch['storage_is_sparse']).lower()}",
        f"static_boot_volumes_clean={str(patch['static_boot_volumes_clean']).lower()}",
        f"ecc_status={ecc.get('status', 'skipped')}",
        f"suggested_new_storage_vol_id={patch['suggested_new_storage_vol_id']}",
        f"clone_storage_patch_geometry_ready={str(patch['clone_storage_patch_geometry_ready']).lower()}",
        f"storage_root={report['storage_root']}",
        f"patch_inputs={report['patch_inputs_dir']}",
        f"patch_command_file={report.get('patch_command_file', '')}",
    ]
    output.write_text("\n".join(lines) + "\n")


def run_process(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
    resolved = find_command(cmd[0])
    if resolved:
        cmd = [resolved, *cmd[1:]]
    print("+", shlex.join(cmd))
    return subprocess.run(cmd, check=False, **kwargs)


def cstr(prop: Any) -> str:
    return bytes(prop).split(b"\0", 1)[0].decode("utf-8", "replace")


def u32(prop: Any) -> int:
    return int.from_bytes(bytes(prop)[:4], "big")


def prop_cstr(fdt: Any, offset: int, name: str, default: str = "") -> str:
    if not fdt.hasprop(offset, name):
        return default
    return cstr(fdt.getprop(offset, name))


def fdt_subnodes(fdt: Any, path: str, libfdt: Any):
    parent = fdt.path_offset(path)
    try:
        offset = fdt.first_subnode(parent)
    except libfdt.FdtException:
        return
    while True:
        yield offset
        try:
            offset = fdt.next_subnode(offset)
        except libfdt.FdtException:
            break


def extract_cpio(cpio_path: Path, root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    with cpio_path.open("rb") as src:
        proc = run_process(
            ["cpio", "-idmu", "--quiet"],
            cwd=root,
            stdin=src,
            stderr=subprocess.PIPE,
            text=True,
        )
    if proc.returncode not in (0, 2):
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise ExtractionError(f"cpio failed for {cpio_path}: rc={proc.returncode}")
    if proc.returncode == 2:
        print(f"  cpio extracted {cpio_path} with non-fatal device-node warnings")


def image_extension(image_type: str, data: bytes) -> str:
    if image_type == "kernel":
        return "bin"
    if image_type == "flat_dt":
        return "dtb"
    if image_type == "ramdisk":
        if data.startswith(b"\xfd7zXZ\x00"):
            return "xz"
        if data.startswith(b"\x1f\x8b\x08"):
            return "gz"
        if data.startswith((b"070701", b"070702")):
            return "cpio"
        return "lzma"
    return "bin"


def extract_ramdisk(ramdisk_path: Path, root: Path) -> None:
    cpio_path = ramdisk_path.with_suffix(".cpio")
    if ramdisk_path.suffix == ".cpio":
        cpio_path = ramdisk_path
    elif ramdisk_path.suffix == ".gz":
        with cpio_path.open("wb") as dst:
            proc = run_process(["gzip", "-cd", str(ramdisk_path)], stdout=dst)
        if proc.returncode != 0:
            raise ExtractionError(f"gzip failed for {ramdisk_path}: rc={proc.returncode}")
    else:
        with cpio_path.open("wb") as dst:
            proc = run_process(["xz", "-dc", str(ramdisk_path)], stdout=dst)
        if proc.returncode != 0:
            raise ExtractionError(f"xz failed for {ramdisk_path}: rc={proc.returncode}")
    extract_cpio(cpio_path, root)


def looks_like_newc_at(data: bytes, offset: int) -> bool:
    header = data[offset : offset + 110]
    if len(header) < 110 or header[:6] not in (b"070701", b"070702"):
        return False
    hex_part = header[6:]
    if any(char not in b"0123456789abcdefABCDEF" for char in hex_part):
        return False
    fields = [int(hex_part[index : index + 8], 16) for index in range(0, len(hex_part), 8)]
    mode, filesize, namesize = fields[1], fields[6], fields[11]
    if not 2 <= namesize <= 1024:
        return False
    name_end = offset + 110 + namesize
    if name_end > len(data) or data[name_end - 1] != 0:
        return False
    name = data[offset + 110 : name_end - 1]
    if not name or any(char < 0x20 or char == 0x7F for char in name):
        return False
    if filesize > len(data) or (mode == 0 and name != b"TRAILER!!!"):
        return False
    return True


def read_fdt_blob(source: Path) -> tuple[bytes, int]:
    data = source.read_bytes()
    magic = b"\xd0\x0d\xfe\xed"
    offset = 0
    if not data.startswith(magic):
        offset = data.find(magic, 0, min(len(data), 4096))
        if offset < 0:
            return data, 0
    if len(data) >= offset + 8:
        total_size = int.from_bytes(data[offset + 4 : offset + 8], "big")
        if 0 < total_size <= len(data) - offset:
            return data[offset : offset + total_size], offset
    return data[offset:], offset


def extract_fit_images(
    fit_inputs: list[Path], output_root: Path, fit_labels: list[str] | None = None
) -> None:
    try:
        import libfdt
    except Exception as exc:
        raise ExtractionError(f"pylibfdt is required for FIT extraction: {exc}") from exc

    manifest = [
        "source\tnode\ttype\tcompression\tarch\tos\tsize\tsha1\texpected_sha1\tverify\tdescription\tload\tentry\tpath"
    ]
    labels = fit_labels or []
    for index, source in enumerate(fit_inputs):
        blob, fdt_offset = read_fdt_blob(source)
        fdt = libfdt.FdtRo(blob)
        label = labels[index] if index < len(labels) else source.name
        output = output_root / "fit" / clean_name(label)
        shutil.rmtree(output, ignore_errors=True)
        output.mkdir(parents=True, exist_ok=True)

        root = fdt.path_offset("/")
        offset_note = f", fdt_offset=0x{fdt_offset:x}" if fdt_offset else ""
        print(
            f"{source}: {cstr(fdt.getprop(root, 'description'))}, "
            f"build={cstr(fdt.getprop(root, 'meraki-build'))}{offset_note}"
        )
        ramdisk_path: Path | None = None
        for node_offset in fdt_subnodes(fdt, "/images", libfdt):
            name = fdt.get_name(node_offset)
            data = bytes(fdt.getprop(node_offset, "data"))
            image_type = prop_cstr(fdt, node_offset, "type")
            compression = prop_cstr(fdt, node_offset, "compression")
            arch = prop_cstr(fdt, node_offset, "arch")
            os_name = prop_cstr(fdt, node_offset, "os")
            description = prop_cstr(fdt, node_offset, "description")
            load = u32(fdt.getprop(node_offset, "load")) if fdt.hasprop(node_offset, "load") else 0
            entry = u32(fdt.getprop(node_offset, "entry")) if fdt.hasprop(node_offset, "entry") else 0
            expected = ""
            try:
                hash_offset = fdt.subnode_offset(node_offset, "hash@1")
                expected = bytes(fdt.getprop(hash_offset, "value")).hex()
            except Exception:
                pass
            sha1 = hashlib.sha1(data).hexdigest()
            verified = "ok" if expected == sha1 else "mismatch" if expected else "nohash"
            path = output / f"{clean_name(name)}.{image_extension(image_type, data)}"
            path.write_bytes(data)
            if image_type == "ramdisk" and ramdisk_path is None:
                ramdisk_path = path
            print(f"  {name}: {image_type}/{compression}, {len(data)} bytes, sha1 {verified}")
            manifest.append(
                "\t".join(
                    [
                        source.name,
                        name,
                        image_type,
                        compression,
                        arch,
                        os_name,
                        str(len(data)),
                        sha1,
                        expected,
                        verified,
                        description,
                        f"0x{load:08x}",
                        f"0x{entry:08x}",
                        str(path),
                    ]
                )
            )
        if ramdisk_path is None:
            raise ExtractionError(f"no ramdisk image found in {source}")
        extract_ramdisk(ramdisk_path, output / "ramdisk_root")
        if find_command("dtc"):
            for dtb in output.glob("*.dtb"):
                run_process(
                    ["dtc", "-I", "dtb", "-O", "dts", str(dtb), "-o", str(dtb.with_suffix(".dts"))],
                    stderr=subprocess.DEVNULL,
                )
    (output_root / "fit_manifest.tsv").write_text("\n".join(manifest) + "\n")


def find_latest_valid_master(image: Path) -> tuple[Any, ...]:
    try:
        from ubireader.ubifs import nodes
        from ubireader.ubifs.defines import (
            UBIFS_COMMON_HDR_SZ,
            UBIFS_IDX_NODE,
            UBIFS_MST_NODE,
            UBIFS_MST_NODE_SZ,
        )
    except Exception as exc:
        raise ExtractionError(f"ubi_reader is required for UBIFS extraction: {exc}") from exc
    data = image.read_bytes()
    candidates = []
    for offset in range(LEB_SIZE, min(len(data), 3 * LEB_SIZE), 8):
        if data[offset : offset + 4] != b"\x31\x18\x10\x06":
            continue
        common_header = nodes.common_hdr(data[offset : offset + UBIFS_COMMON_HDR_SZ])
        if common_header.node_type != UBIFS_MST_NODE or common_header.len < UBIFS_COMMON_HDR_SZ + UBIFS_MST_NODE_SZ:
            continue
        try:
            master = nodes.mst_node(
                data[offset + UBIFS_COMMON_HDR_SZ : offset + common_header.len],
                offset + UBIFS_COMMON_HDR_SZ,
            )
        except Exception:
            continue
        root_address = master.root_lnum * LEB_SIZE + master.root_offs
        if not 0 <= root_address <= len(data) - UBIFS_COMMON_HDR_SZ:
            continue
        if data[root_address : root_address + 4] != b"\x31\x18\x10\x06":
            continue
        root_header = nodes.common_hdr(data[root_address : root_address + UBIFS_COMMON_HDR_SZ])
        if root_header.node_type == UBIFS_IDX_NODE and root_header.len == master.root_len:
            candidates.append((master.cmt_no, common_header.sqnum, offset, master))
    if not candidates:
        raise ExtractionError("no UBIFS master node with a valid root index found")
    return max(candidates, key=lambda item: (item[0], item[1], item[2]))


def extract_storage_payload(storage: Path, output_root: Path) -> None:
    try:
        from ubireader import settings
        from ubireader.ubi_io import ubi_file
        from ubireader.ubifs import output, ubifs
    except Exception as exc:
        raise ExtractionError(f"ubi_reader is required for UBIFS extraction: {exc}") from exc
    output_dir = output_root / "storage" / "ubifs_root_commit_latest_valid"
    shutil.rmtree(output_dir, ignore_errors=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    commit, sequence, offset, master = find_latest_valid_master(storage)
    print(
        f"{storage}: using master commit={commit}, sqnum={sequence}, "
        f"offset=0x{offset:x}, root={master.root_lnum}:0x{master.root_offs:x}"
    )
    settings.logging_on = False
    settings.logging_on_verbose = False
    settings.warn_only_block_read_errors = True
    settings.use_dummy_devices = True
    settings.use_dummy_socket_file = True
    ubi = ubi_file(str(storage), LEB_SIZE)
    filesystem = ubifs(ubi)
    filesystem._mst_nodes[0] = master
    output.extract_files(filesystem, str(output_dir), perms=False)


def find_real_cpio_bytes(data: bytes) -> int:
    start = 0
    while True:
        offset = data.find(b"070701", start)
        if offset < 0:
            raise ExtractionError("no newc cpio signature found in diagnostic payload")
        if looks_like_newc_at(data, offset):
            return offset
        start = offset + 1


def find_compressed_cpio(data: bytes) -> tuple[Any, ...] | None:
    candidates = []
    for codec, magic in [("gzip", b"\x1f\x8b\x08"), ("xz", b"\xfd7zXZ\x00")]:
        start = 0
        while True:
            stream_offset = data.find(magic, start)
            if stream_offset < 0:
                break
            start = stream_offset + 1
            try:
                if codec == "gzip":
                    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    decoded = decoder.decompress(data[stream_offset:]) + decoder.flush()
                else:
                    decoded = lzma.LZMADecompressor(format=lzma.FORMAT_XZ).decompress(
                        data[stream_offset:]
                    )
                cpio_offset = find_real_cpio_bytes(decoded)
            except Exception:
                continue
            candidates.append((len(decoded) - cpio_offset, codec, stream_offset, cpio_offset, decoded))
    return max(candidates, key=lambda item: item[0]) if candidates else None


def extract_diagnostic(diagnostic: Path, output_root: Path) -> None:
    output_dir = output_root / "diagnostic1"
    shutil.rmtree(output_dir, ignore_errors=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    image = diagnostic.read_bytes()
    gzip_offset = image.find(b"\x1f\x8b\x08")
    if gzip_offset < 0:
        raise ExtractionError("no gzip stream found in diagnostic zImage")
    piggy = output_dir / "piggy.gz"
    piggy.write_bytes(image[gzip_offset:])
    payload_path = output_dir / "zimage_payload"
    with payload_path.open("wb") as destination:
        proc = run_process(["gzip", "-cd", str(piggy)], stdout=destination, stderr=subprocess.DEVNULL)
    if proc.returncode not in (0, 2):
        raise ExtractionError(f"gzip failed for diagnostic payload: rc={proc.returncode}")
    payload = payload_path.read_bytes()
    print(f"{diagnostic}: gzip stream at 0x{gzip_offset:x}, payload {len(payload)} bytes")
    source_note = "uncompressed kernel payload"
    try:
        cpio_offset = find_real_cpio_bytes(payload)
        cpio_data = payload[cpio_offset:]
    except ExtractionError:
        embedded = find_compressed_cpio(payload)
        if embedded is None:
            (output_dir / "README.txt").write_text(
                "The outer diagnostic gzip was extracted, but no valid newc initramfs was found.\n"
            )
            print(f"{diagnostic}: no extractable newc initramfs; kept {payload_path}")
            return
        _, codec, stream_offset, cpio_offset, decoded = embedded
        cpio_data = decoded[cpio_offset:]
        source_note = f"embedded {codec} stream at kernel offset 0x{stream_offset:x}"
    initramfs = output_dir / "initramfs.cpio"
    initramfs.write_bytes(cpio_data)
    print(f"{diagnostic}: initramfs from {source_note}, decoded offset 0x{cpio_offset:x}")
    extract_cpio(initramfs, output_dir / "initramfs_root")


def extract_image_payloads(
    fit_inputs: list[Path],
    output_root: Path,
    fit_labels: list[str] | None,
    storage_input: Path | None,
    diagnostic_input: Path | None,
) -> None:
    output_root.mkdir(parents=True, exist_ok=True)
    extract_fit_images(fit_inputs, output_root, fit_labels)
    if storage_input is not None:
        extract_storage_payload(storage_input, output_root)
    if diagnostic_input is not None:
        extract_diagnostic(diagnostic_input, output_root)


def extract_one(input_path: Path, case_dir: Path, args: argparse.Namespace) -> dict[str, Any]:
    input_path = input_path.resolve()
    logs = case_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)

    input_size = input_path.stat().st_size
    if input_size == NAND_RAW_SIZE:
        input_kind = "qcom-nandc-bch4-raw"
        raw_path: Path | None = input_path
        main_path = case_dir / f"{input_path.name}.qcom_main.bin"
        run_logged(
            [
                sys.executable,
                str(PATCH_SCRIPT),
                "depage",
                "--input",
                str(input_path),
                "--output",
                str(main_path),
            ],
            logs / "depage_qcom_raw.log",
        )
    elif input_size == NAND_MAIN_SIZE:
        input_kind = "main-only"
        raw_path = None
        main_path = input_path
        with main_path.open("rb") as src:
            src.seek(UBI_OFFSET)
            if src.read(4) != UBI_EC_MAGIC:
                raise ExtractionError(f"main image has no UBI EC magic at 0x{UBI_OFFSET:x}: {main_path}")
    else:
        raise ExtractionError(
            f"unsupported input size 0x{input_size:x}; expected raw 0x{NAND_RAW_SIZE:x} or main 0x{NAND_MAIN_SIZE:x}"
        )

    run_logged(
        [
            find_command("ubireader_display_info") or "ubireader_display_info",
            "-p",
            str(PEB_SIZE),
            "-s",
            str(UBI_OFFSET),
            str(main_path),
        ],
        logs / "ubireader_display_info.txt",
    )

    volume_root = case_dir / "volumes"
    run_logged(
        [
            find_command("ubireader_extract_images") or "ubireader_extract_images",
            "-p",
            str(PEB_SIZE),
            "-s",
            str(UBI_OFFSET),
            "-o",
            str(volume_root),
            str(main_path),
        ],
        logs / "ubireader_extract_images.log",
    )
    volumes = find_volume_files(volume_root)
    required_volumes = ["diagnostic1", "storage", "part.old", "part.safe", "ART"]
    missing_volumes = [name for name in required_volumes if name not in volumes]
    if missing_volumes:
        raise ExtractionError(f"missing expected MR56 UBI volumes: {', '.join(missing_volumes)}")

    storage_root = case_dir / "storage_root"
    run_logged(
        [
            find_command("ubireader_extract_files") or "ubireader_extract_files",
            "-e",
            str(LEB_SIZE),
            "-o",
            str(storage_root),
            str(volumes["storage"]),
        ],
        logs / "ubireader_extract_storage.log",
    )

    firmware_root = case_dir / "firmware"
    if not args.skip_firmware:
        firmware_log = logs / "extract_firmware.log"
        with firmware_log.open("w") as log:
            with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                extract_image_payloads(
                    [volumes["part.safe"], volumes["part.old"]],
                    firmware_root,
                    ["part.safe", "part.old"],
                    None,
                    volumes["diagnostic1"],
                )

    ecc_summary: dict[str, Any] = {"status": "skipped", "reason": "--skip-ecc"}
    if not args.skip_ecc:
        if raw_path is None:
            ecc_summary = {"status": "skipped", "reason": "main-only input has no raw BCH/OOB bytes"}
        else:
            ecc_report = logs / "ecc_report.json"
            helper = load_patch_module()
            ecc_data = helper.scan_static_ecc(
                raw_path,
                main_path.read_bytes(),
                args.reference_part_safe.resolve() if args.reference_part_safe else None,
            )
            ecc_report.write_text(json.dumps(ecc_data, indent=2, ensure_ascii=False) + "\n")
            (logs / "ecc_scan.log").write_text(
                f"status={ecc_data['status']}\nsummary={json.dumps(ecc_data['summary'], ensure_ascii=False)}\n"
            )
            ecc_summary = summarize_ecc(ecc_report)

    patch_info = patch_readiness(main_path)
    patch_inputs = case_dir / "patch_inputs"
    patch_seed = prepare_patch_inputs(storage_root, patch_inputs)

    volume_info = {
        name: {
            "path": str(path),
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
        }
        for name, path in sorted(volumes.items())
    }

    firmware_identity: dict[str, Any] = {}
    if not args.skip_firmware:
        for label in ("part.safe", "part.old"):
            firmware_identity[label] = read_firmware_identity(firmware_root, label)

    patch_command_file = case_dir / "patch_command.txt"
    patch_command = None
    suggested_id = patch_info["suggested_new_storage_vol_id"]
    if raw_path is not None and suggested_id is not None:
        patch_command = [
            "uv",
            "run",
            "--project",
            str(UV_PROJECT),
            "python",
            str(PATCH_SCRIPT),
            "patch",
            "--input",
            str(raw_path),
            "--output",
            str(case_dir / f"{input_path.name}.patched.raw.bin"),
            "--output-main",
            str(case_dir / f"{input_path.name}.patched.main.bin"),
            "--work-dir",
            str(case_dir / "patch_work"),
            "--patch-input-dir",
            str(patch_inputs),
            "--new-storage-vol-id",
            str(suggested_id),
        ]
        patch_command_file.write_text(
            "# Edit patch_inputs/config.local and patch_inputs/config before running.\n"
            "# The patcher writes both files exactly as provided.\n"
            + shlex.join(patch_command)
            + "\n"
        )

    report: dict[str, Any] = {
        "status": "ok",
        "input": str(input_path),
        "input_kind": input_kind,
        "input_size": input_size,
        "input_sha256": sha256_file(input_path),
        "main_image": str(main_path),
        "main_sha256": sha256_file(main_path),
        "geometry": {
            "raw_size": NAND_RAW_SIZE,
            "main_size": NAND_MAIN_SIZE,
            "ubi_offset": UBI_OFFSET,
            "ubi_size": UBI_SIZE,
            "peb_size": PEB_SIZE,
            "leb_size": LEB_SIZE,
        },
        "volume_images": volume_info,
        "storage_root": str(storage_root),
        "firmware_root": None if args.skip_firmware else str(firmware_root),
        "firmware": firmware_identity,
        "ecc": ecc_summary,
        "patch_readiness": patch_info,
        "patch_inputs_dir": str(patch_inputs),
        "patch_seed": patch_seed,
        "patch_command": patch_command,
        "patch_command_file": str(patch_command_file) if patch_command else None,
    }
    (case_dir / "extraction_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    write_summary_text(report, case_dir / "extraction_summary.txt")
    return report


def add_flash_parser(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "flash", help="extract and analyze one or more MR56 Qualcomm NANDC dumps"
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        type=Path,
        help="raw 0x10800000-byte dump or main-only 0x10000000-byte image",
    )
    parser.add_argument(
        "--output-root",
        type=Path,
        help="put one subdirectory per input here; default is INPUT.BIN.extracted beside each input",
    )
    parser.add_argument("--reference-part-safe", type=Path, help="optional known-clean part.safe payload for byte comparison")
    parser.add_argument("--skip-ecc", action="store_true", help="skip BCH4 and static-volume CRC scanning")
    parser.add_argument("--skip-firmware", action="store_true", help="skip FIT/rootfs/device-tree and diagnostic extraction")
    parser.add_argument("--force", action="store_true", help="replace only the exact per-input extraction directory")
    parser.set_defaults(func=run_flash)


def add_images_parser(subparsers: Any) -> None:
    parser = subparsers.add_parser(
        "images", help="extract MR42/MR56 FIT, storage UBIFS, and diagnostic payloads"
    )
    parser.add_argument("--out", type=Path, default=Path("extracted"), help="output directory")
    parser.add_argument(
        "--fit-input",
        type=Path,
        action="append",
        dest="fit_inputs",
        help="FIT/DTB image to extract; may be repeated",
    )
    parser.add_argument(
        "--fit-label",
        action="append",
        dest="fit_labels",
        help="output label corresponding to --fit-input; may be repeated",
    )
    parser.add_argument(
        "--diagnostic-input",
        type=Path,
        default=DEFAULT_DIAGNOSTIC_INPUT,
        help="diagnostic static-volume payload",
    )
    parser.add_argument(
        "--storage-input",
        type=Path,
        default=DEFAULT_STORAGE_INPUT,
        help="storage UBIFS payload",
    )
    parser.add_argument("--fit-only", action="store_true", help="extract only FIT images")
    parser.add_argument("--skip-storage", action="store_true", help="do not extract storage UBIFS")
    parser.add_argument("--skip-diagnostic", action="store_true", help="do not extract diagnostic image")
    parser.set_defaults(func=run_images)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract Meraki MR42/MR56 firmware images and MR56 flash dumps."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_flash_parser(subparsers)
    add_images_parser(subparsers)
    return parser


def run_flash(args: argparse.Namespace) -> int:
    try:
        require_dependencies(args.skip_firmware, args.skip_ecc)
    except ExtractionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    failures = 0
    for input_arg in args.inputs:
        input_path = input_arg.resolve()
        case_dir: Path | None = None
        try:
            if not input_path.is_file():
                raise ExtractionError(f"input not found: {input_path}")
            if args.output_root:
                allowed_parent = args.output_root.resolve()
                case_dir = allowed_parent / clean_name(input_path.stem)
            else:
                allowed_parent = input_path.parent
                case_dir = allowed_parent / f"{clean_name(input_path.name)}.extracted"
            allowed_parent.mkdir(parents=True, exist_ok=True)
            safe_reset_case(case_dir, allowed_parent, args.force)
            case_dir.mkdir(parents=True)

            print(f"\n==> Extracting {input_path} -> {case_dir}")
            report = extract_one(input_path, case_dir, args)
            print(f"done: {case_dir}")
            print(f"firmware: {report.get('firmware', {}).get('part.safe', {}).get('MERAKI_BUILD', 'not extracted')}")
            print(f"suggested patch volume ID: {report['patch_readiness']['suggested_new_storage_vol_id']}")
        except Exception as exc:
            failures += 1
            print(f"error extracting {input_path}: {exc}", file=sys.stderr)
            if case_dir is not None and case_dir.exists():
                (case_dir / "extraction_error.txt").write_text(str(exc) + "\n")

    return 1 if failures else 0


def run_images(args: argparse.Namespace) -> int:
    fit_inputs = args.fit_inputs or DEFAULT_FIT_INPUTS
    storage_input = None if args.fit_only or args.skip_storage else args.storage_input
    diagnostic_input = None if args.fit_only or args.skip_diagnostic else args.diagnostic_input
    required = [*fit_inputs]
    if storage_input is not None:
        required.append(storage_input)
    if diagnostic_input is not None:
        required.append(diagnostic_input)
    missing = [path for path in required if not path.is_file()]
    if missing:
        print("missing input files: " + ", ".join(map(str, missing)), file=sys.stderr)
        return 1

    missing_dependencies = []
    for module in ["libfdt"] + (["ubireader"] if storage_input is not None else []):
        if importlib.util.find_spec(module) is None:
            missing_dependencies.append(f"python:{module}")
    for command in ["cpio", "xz", "gzip"]:
        if find_command(command) is None:
            missing_dependencies.append(command)
    if missing_dependencies:
        print(
            INSTALL_HINT + "\nMissing: " + ", ".join(sorted(set(missing_dependencies))),
            file=sys.stderr,
        )
        return 1

    try:
        extract_image_payloads(
            fit_inputs,
            args.out,
            args.fit_labels,
            storage_input,
            diagnostic_input,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"done: {args.out}")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
