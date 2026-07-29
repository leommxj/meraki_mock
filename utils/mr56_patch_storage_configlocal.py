#!/usr/bin/env python3
"""Safely patch /storage/config.local and /storage/config in an MR56 NAND image.

This is the canonical MR56 patch entry point.  It understands the Qualcomm
NANDC BCH4 raw-page layout used by IPQ807x, supports sparse dynamic storage
volumes, and preserves the original storage volume as ``storage.bak`` while
creating a small replacement ``storage`` volume on free PEBs.

The input is never modified in place.  For raw input, unchanged raw pages are
copied byte-for-byte so their original OOB/ECC remains intact; only changed
pages are encoded again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import struct
import subprocess
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


NAND_MAIN_SIZE = 0x10000000
NAND_RAW_QCOM_SIZE = 0x10800000
MAIN_PAGE_SIZE = 2048
RAW_PAGE_SIZE = 2112
UBI_OFFSET = 0x01280000
UBI_SIZE = 0x0ED80000
PEB_SIZE = 0x20000
LEB_SIZE = 126976
MIN_IO_SIZE = 2048
VID_HDR_OFFSET = 2048
DATA_OFFSET = 4096
UBI_EC_MAGIC = b"UBI#"
UBI_VID_MAGIC = b"UBI!"
UBI_LAYOUT_VOL_ID = 0x7FFFEFFF
VOL_TYPE_DYNAMIC = 1
VOL_TYPE_STATIC = 2
QCOM_CHUNK_DATA_SIZE = 516
QCOM_CHUNK_RAW_SIZE = 528
QCOM_BBM_POS = MAIN_PAGE_SIZE % QCOM_CHUNK_RAW_SIZE
FIXED_FILE_TIME = 946684800
FIXED_UBIFS_UUID = hashlib.sha256(b"mr56-simple-storage-ubifs").digest()[:16]
PATCH_SEED_FILES = [
    "config.local",
    "config",
    "unique_config_secret",
    "BOOT_COUNT",
    "BOOT_COUNT.reserve",
]


class PatchError(RuntimeError):
    pass


@dataclass
class VidBlock:
    peb: int
    vol_id: int
    lnum: int
    vol_type: int
    data_size: int
    used_ebs: int
    data_crc: int
    sqnum: int
    copy_flag: int
    compat: int
    ec: int
    data: bytes


@dataclass
class VolRecord:
    vol_id: int
    name: str
    reserved_pebs: int
    vol_type: int
    alignment: int
    data_pad: int
    flags: int
    blocks: List[VidBlock] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_distinct_paths(named_paths: Dict[str, Optional[Path]]) -> None:
    """Refuse path aliases that could overwrite an input or another output."""
    resolved: Dict[Path, str] = {}
    for label, path in named_paths.items():
        if path is None:
            continue
        candidate = path.expanduser().resolve()
        if candidate in resolved:
            raise PatchError(
                f"{label} resolves to the same path as {resolved[candidate]}: {candidate}"
            )
        if candidate.exists():
            for previous, previous_label in resolved.items():
                if previous.exists() and os.path.samefile(candidate, previous):
                    raise PatchError(
                        f"{label} is the same file as {previous_label}: {candidate}"
                    )
        resolved[candidate] = label


def refuse_existing_outputs(named_paths: Dict[str, Optional[Path]], overwrite: bool) -> None:
    if overwrite:
        return
    existing = [f"{label}: {path.expanduser().resolve()}" for label, path in named_paths.items() if path and path.exists()]
    if existing:
        raise PatchError("output already exists; choose a new path or use --overwrite:\n" + "\n".join(existing))


def find_command(name: str) -> Optional[str]:
    found = shutil.which(name)
    if found:
        return found
    venv_sibling = Path(sys.executable).parent / name
    if venv_sibling.is_file() and os.access(venv_sibling, os.X_OK):
        return str(venv_sibling)
    return None


def run(cmd: List[str]) -> str:
    proc = subprocess.run(
        cmd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if proc.returncode != 0:
        raise PatchError(f"command failed: {' '.join(map(str, cmd))}\n{proc.stdout}")
    return proc.stdout


def ubi_crc(data: bytes) -> int:
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def depage_qcom_raw_page(raw_page: bytes) -> bytes:
    if len(raw_page) != RAW_PAGE_SIZE:
        raise PatchError(f"raw page must be {RAW_PAGE_SIZE} bytes, got {len(raw_page)}")
    main = bytearray()
    for chunk_off in range(0, RAW_PAGE_SIZE, QCOM_CHUNK_RAW_SIZE):
        chunk = raw_page[chunk_off : chunk_off + QCOM_CHUNK_RAW_SIZE]
        main += chunk[:QCOM_BBM_POS]
        main += chunk[
            QCOM_BBM_POS + 1 : QCOM_BBM_POS + 1 + (QCOM_CHUNK_DATA_SIZE - QCOM_BBM_POS)
        ]
    return bytes(main[:MAIN_PAGE_SIZE])


def depage_qcom_raw(path: Path) -> bytes:
    if path.stat().st_size != NAND_RAW_QCOM_SIZE:
        raise PatchError(
            f"raw qcom input must be 0x{NAND_RAW_QCOM_SIZE:x} bytes, got 0x{path.stat().st_size:x}"
        )
    main = bytearray(NAND_MAIN_SIZE)
    with path.open("rb") as src:
        for page_idx in range(NAND_MAIN_SIZE // MAIN_PAGE_SIZE):
            raw_page = src.read(RAW_PAGE_SIZE)
            if len(raw_page) != RAW_PAGE_SIZE:
                raise PatchError(f"short raw read at page {page_idx}")
            off = page_idx * MAIN_PAGE_SIZE
            main[off : off + MAIN_PAGE_SIZE] = depage_qcom_raw_page(raw_page)
    return bytes(main)


def encode_qcom_page(main_page: bytes) -> bytes:
    if len(main_page) != MAIN_PAGE_SIZE:
        raise PatchError(f"main page must be {MAIN_PAGE_SIZE} bytes, got {len(main_page)}")
    if main_page == b"\xff" * MAIN_PAGE_SIZE:
        return b"\xff" * RAW_PAGE_SIZE
    try:
        from qcom_nandc_pagify import EccType, Page
    except Exception as exc:
        raise PatchError(f"qcom_nandc_pagify is required for raw output: {exc}") from exc
    page = Page(page_size=MAIN_PAGE_SIZE, oob_size=64, ecc=EccType.BCH4)
    encoded = page.program(main_page)
    return bytes(encoded)


def detect_image_kind(path: Path, explicit: str) -> str:
    if explicit != "auto":
        return explicit
    size = path.stat().st_size
    if size == NAND_RAW_QCOM_SIZE:
        return "raw-qcom"
    if size == NAND_MAIN_SIZE:
        return "main"
    raise PatchError(
        f"cannot detect image kind from size 0x{size:x}; expected raw 0x{NAND_RAW_QCOM_SIZE:x} "
        f"or main 0x{NAND_MAIN_SIZE:x}"
    )


def read_input_main(path: Path, kind: str) -> bytes:
    main = depage_qcom_raw(path) if kind == "raw-qcom" else path.read_bytes()
    if len(main) != NAND_MAIN_SIZE:
        raise PatchError(f"main image must be 0x{NAND_MAIN_SIZE:x} bytes, got 0x{len(main):x}")
    if main[UBI_OFFSET : UBI_OFFSET + 4] != UBI_EC_MAGIC:
        raise PatchError(f"UBI EC magic not found at 0x{UBI_OFFSET:x}; check Qualcomm NAND layout")
    return main


def read_main(path: Path) -> bytes:
    """Compatibility helper used by extraction tooling."""
    return read_input_main(path, "main")


def parse_vid_blocks(ubi_bytes: bytes) -> Dict[int, List[VidBlock]]:
    by_volume: Dict[int, List[VidBlock]] = {}
    for peb in range(len(ubi_bytes) // PEB_SIZE):
        block = ubi_bytes[peb * PEB_SIZE : (peb + 1) * PEB_SIZE]
        if block[:4] != UBI_EC_MAGIC:
            continue
        vid = block[VID_HDR_OFFSET : VID_HDR_OFFSET + 64]
        if vid[:4] != UBI_VID_MAGIC:
            continue
        if ubi_crc(vid[:60]) != struct.unpack(">I", vid[60:64])[0]:
            raise PatchError(f"bad VID CRC at UBI PEB {peb}")
        item = VidBlock(
            peb=peb,
            vol_type=vid[5],
            copy_flag=vid[6],
            compat=vid[7],
            vol_id=struct.unpack(">I", vid[8:12])[0],
            lnum=struct.unpack(">I", vid[12:16])[0],
            data_size=struct.unpack(">I", vid[20:24])[0],
            used_ebs=struct.unpack(">I", vid[24:28])[0],
            data_crc=struct.unpack(">I", vid[32:36])[0],
            sqnum=struct.unpack(">Q", vid[40:48])[0],
            ec=struct.unpack(">Q", block[8:16])[0],
            data=block[DATA_OFFSET : DATA_OFFSET + LEB_SIZE],
        )
        by_volume.setdefault(item.vol_id, []).append(item)
    for blocks in by_volume.values():
        blocks.sort(key=lambda item: (item.lnum, item.sqnum))
    return by_volume


def parse_volume_table(by_volume: Dict[int, List[VidBlock]]) -> Dict[int, VolRecord]:
    layout_blocks = by_volume.get(UBI_LAYOUT_VOL_ID)
    if not layout_blocks:
        raise PatchError("UBI layout volume not found")
    latest_layout = max(layout_blocks, key=lambda item: item.sqnum)
    table = latest_layout.data[: latest_layout.data_size]
    records: Dict[int, VolRecord] = {}
    for index in range(128):
        raw_record = table[index * 172 : (index + 1) * 172]
        if len(raw_record) < 172:
            break
        stored_crc = struct.unpack(">I", raw_record[168:172])[0]
        if stored_crc == 0xFFFFFFFF:
            continue
        if ubi_crc(raw_record[:168]) != stored_crc:
            if raw_record[:16] != b"\xff" * 16:
                raise PatchError(f"bad volume table CRC at record {index}")
            continue
        name_len = struct.unpack(">H", raw_record[14:16])[0]
        name = raw_record[16 : 16 + name_len].decode("utf-8", "replace")
        if not name:
            continue
        reserved_pebs, alignment, data_pad = struct.unpack(">III", raw_record[:12])
        records[index] = VolRecord(
            index,
            name,
            reserved_pebs,
            raw_record[12],
            alignment,
            data_pad,
            raw_record[144],
            by_volume.get(index, []),
        )
    return records


def validate_expected(records: Dict[int, VolRecord]) -> None:
    expected = {
        0: ("diagnostic1", VOL_TYPE_STATIC, 154),
        1: ("storage", VOL_TYPE_DYNAMIC, 133),
        2: ("part.old", VOL_TYPE_STATIC, 162),
        3: ("part.safe", VOL_TYPE_STATIC, 227),
        4: ("ART", VOL_TYPE_DYNAMIC, 5),
    }
    for volume_id, wanted in expected.items():
        record = records.get(volume_id)
        got = None if record is None else (record.name, record.vol_type, record.reserved_pebs)
        if got != wanted:
            raise PatchError(f"volume {volume_id} mismatch: got {got}, expected {wanted}")


def latest_blocks(record: VolRecord) -> Dict[int, VidBlock]:
    latest: Dict[int, VidBlock] = {}
    for block in record.blocks:
        if block.lnum not in latest or block.sqnum > latest[block.lnum].sqnum:
            latest[block.lnum] = block
    return latest


def static_crc_errors(record: VolRecord) -> List[str]:
    errors = []
    for block in latest_blocks(record).values():
        calculated = ubi_crc(block.data[: block.data_size])
        if calculated != block.data_crc:
            errors.append(
                f"{record.name}: LEB {block.lnum} PEB {block.peb} "
                f"stored=0x{block.data_crc:08x} calc=0x{calculated:08x}"
            )
    return errors


def inspect_main(main: bytes) -> dict[str, Any]:
    ubi = main[UBI_OFFSET : UBI_OFFSET + UBI_SIZE]
    by_volume = parse_vid_blocks(ubi)
    records = parse_volume_table(by_volume)
    layout_error = None
    try:
        validate_expected(records)
    except PatchError as exc:
        layout_error = str(exc)
    static_errors: List[str] = []
    for volume_id in (0, 2, 3):
        if volume_id in records:
            static_errors.extend(static_crc_errors(records[volume_id]))
    free_pebs = []
    for peb in range(UBI_SIZE // PEB_SIZE):
        block = ubi[peb * PEB_SIZE : (peb + 1) * PEB_SIZE]
        if block[:4] == UBI_EC_MAGIC and block[VID_HDR_OFFSET : VID_HDR_OFFSET + 4] != UBI_VID_MAGIC:
            free_pebs.append(peb)
    eligible = [peb for peb in free_pebs if peb > 156]
    suggested = next((volume_id for volume_id in range(5, 128) if volume_id not in records), None)
    storage = records.get(1)
    return {
        "expected_mr56_layout": layout_error is None,
        "layout_error": layout_error,
        "volumes": [
            {
                "id": volume_id,
                "name": record.name,
                "type": "dynamic" if record.vol_type == VOL_TYPE_DYNAMIC else "static",
                "reserved_pebs": record.reserved_pebs,
                "mapped_blocks": len(latest_blocks(record)),
            }
            for volume_id, record in sorted(records.items())
        ],
        "storage_is_sparse": bool(storage and len(latest_blocks(storage)) != storage.reserved_pebs),
        "static_crc_errors": static_errors,
        "static_boot_volumes_clean": not static_errors,
        "free_pebs": len(free_pebs),
        "eligible_free_pebs_after_156": len(eligible),
        "first_eligible_free_pebs": eligible[:20],
        "default_new_storage_vol_id_5_available": 5 not in records,
        "suggested_new_storage_vol_id": suggested,
        "clone_storage_patch_geometry_ready": layout_error is None and suggested is not None and len(eligible) >= 13,
    }


def make_vtbl_record(
    reserved: int,
    alignment: int,
    data_pad: int,
    volume_type: int,
    name: str,
    flags: int = 0,
    update_marker: int = 0,
) -> bytes:
    record = bytearray(172)
    encoded_name = name.encode()
    struct.pack_into(">I", record, 0, reserved)
    struct.pack_into(">I", record, 4, alignment)
    struct.pack_into(">I", record, 8, data_pad)
    record[12] = volume_type
    record[13] = update_marker
    struct.pack_into(">H", record, 14, len(encoded_name))
    record[16 : 16 + len(encoded_name)] = encoded_name
    record[144] = flags
    struct.pack_into(">I", record, 168, ubi_crc(record[:168]))
    return bytes(record)


def make_dynamic_vid(volume_id: int, lnum: int, sqnum: int) -> bytes:
    header = bytearray(64)
    header[:4] = UBI_VID_MAGIC
    header[4] = 1
    header[5] = VOL_TYPE_DYNAMIC
    struct.pack_into(">I", header, 8, volume_id)
    struct.pack_into(">I", header, 12, lnum)
    struct.pack_into(">Q", header, 40, sqnum)
    struct.pack_into(">I", header, 60, ubi_crc(header[:60]))
    return bytes(header)


def update_layout_peb(patched: bytearray, ubi_peb: int, table_data: bytes) -> None:
    absolute = UBI_OFFSET + ubi_peb * PEB_SIZE
    peb = bytearray(patched[absolute : absolute + PEB_SIZE])
    vid = bytearray(peb[VID_HDR_OFFSET : VID_HDR_OFFSET + 64])
    data_size = struct.unpack(">I", vid[20:24])[0]
    peb[DATA_OFFSET : DATA_OFFSET + data_size] = table_data[:data_size]
    struct.pack_into(">I", vid, 32, ubi_crc(table_data[:data_size]))
    struct.pack_into(">I", vid, 60, ubi_crc(vid[:60]))
    peb[VID_HDR_OFFSET : VID_HDR_OFFSET + 64] = vid
    patched[absolute : absolute + PEB_SIZE] = peb


def export_sparse_volume(record: VolRecord, output: Path) -> None:
    payload = bytearray(b"\xff" * (record.reserved_pebs * LEB_SIZE))
    for lnum, block in latest_blocks(record).items():
        payload[lnum * LEB_SIZE : (lnum + 1) * LEB_SIZE] = block.data
    output.write_bytes(payload)


def extract_storage_root(record: VolRecord, work: Path) -> Path:
    extractor = find_command("ubireader_extract_files")
    if extractor is None:
        raise PatchError("ubireader_extract_files not found; install ubi_reader")
    image = work / "storage_original.ubifs"
    root = work / "storage_original_root"
    export_sparse_volume(record, image)
    shutil.rmtree(root, ignore_errors=True)
    run([extractor, "-e", str(LEB_SIZE), "-o", str(root), str(image)])
    return root


def validate_patch_input_options(
    patch_input_dir: Optional[Path],
    config_local_file: Optional[Path],
    config_file: Optional[Path],
) -> None:
    if patch_input_dir is not None and (config_local_file is not None or config_file is not None):
        raise PatchError(
            "--patch-input-dir cannot be combined with --config-local or --config"
        )
    if patch_input_dir is not None:
        if not patch_input_dir.is_dir():
            raise PatchError(f"--patch-input-dir is not a directory: {patch_input_dir}")
        missing = [name for name in PATCH_SEED_FILES if not (patch_input_dir / name).is_file()]
        if missing:
            raise PatchError(
                "--patch-input-dir must contain all seed files; missing: " + ", ".join(missing)
            )
        return
    if config_local_file is None or config_file is None:
        raise PatchError(
            "specify either --patch-input-dir or both --config-local and --config"
        )
    for option, path in (("--config-local", config_local_file), ("--config", config_file)):
        if not path.is_file():
            raise PatchError(f"{option} is not a file: {path}")


def read_patch_seed(
    storage_root: Path,
    patch_input_dir: Optional[Path],
    config_local_file: Optional[Path],
    config_file: Optional[Path],
) -> tuple[dict[str, bytes], dict[str, Path]]:
    validate_patch_input_options(patch_input_dir, config_local_file, config_file)
    explicit_files = {
        "config.local": config_local_file,
        "config": config_file,
    }
    selected: dict[str, bytes] = {}
    sources: dict[str, Path] = {}
    for name in PATCH_SEED_FILES:
        source = storage_root / name
        if patch_input_dir:
            source = patch_input_dir / name
        else:
            explicit_source = explicit_files.get(name)
            if explicit_source is not None:
                source = explicit_source
        if not source.is_file():
            raise PatchError(f"required storage seed file is missing: {source}")
        selected[name] = source.read_bytes()
        sources[name] = source.resolve()
    if not selected["unique_config_secret"].strip():
        raise PatchError("unique_config_secret is empty")
    return selected, sources


def build_storage_root(root: Path, seed: dict[str, bytes]) -> None:
    shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    for name in PATCH_SEED_FILES:
        (root / name).write_bytes(seed[name])
    (root / "lists").mkdir()
    for path in sorted(root.rglob("*")) + [root]:
        os.utime(path, (FIXED_FILE_TIME, FIXED_FILE_TIME))


def normalize_ubifs_superblock_uuid(image: Path) -> None:
    try:
        import crcmod.predefined
    except Exception as exc:
        raise PatchError(f"crcmod is required for UBIFS UUID normalization: {exc}") from exc
    data = bytearray(image.read_bytes())
    if data[:4] != b"\x31\x18\x10\x06":
        raise PatchError("mkfs.ubifs output does not begin with UBIFS node magic")
    node_len = struct.unpack_from("<I", data, 16)[0]
    if data[20] != 6:
        raise PatchError(f"mkfs.ubifs first node is not a superblock, type={data[20]}")
    data[108:124] = FIXED_UBIFS_UUID
    crc32 = crcmod.predefined.mkPredefinedCrcFun("CrcJamCrc")
    struct.pack_into("<I", data, 4, crc32(bytes(data[8:node_len])))
    image.write_bytes(data)


def make_storage_image(root: Path, output: Path) -> None:
    mkfs_ubifs = find_command("mkfs.ubifs")
    if mkfs_ubifs is None:
        raise PatchError("mkfs.ubifs not found; install mtd-utils")
    run(
        [
            mkfs_ubifs,
            "-r",
            str(root),
            "-m",
            str(MIN_IO_SIZE),
            "-e",
            str(LEB_SIZE),
            "-c",
            "133",
            "-o",
            str(output),
        ]
    )
    if output.stat().st_size % LEB_SIZE:
        raise PatchError("mkfs.ubifs output is not LEB-aligned")
    normalize_ubifs_superblock_uuid(output)


def verify_storage_image(
    patched_main: Path,
    work: Path,
    new_volume_id: int,
    expected_seed: dict[str, bytes],
) -> Path:
    main = patched_main.read_bytes()
    ubi = main[UBI_OFFSET : UBI_OFFSET + UBI_SIZE]
    records = parse_volume_table(parse_vid_blocks(ubi))
    record = records.get(new_volume_id)
    if record is None or record.name != "storage":
        raise PatchError(f"new storage volume {new_volume_id} was not found after patch")
    image = work / "storage_verify.ubifs"
    export_sparse_volume(record, image)
    root = work / "storage_verify_root"
    shutil.rmtree(root, ignore_errors=True)
    extractor = find_command("ubireader_extract_files")
    if extractor is None:
        raise PatchError("ubireader_extract_files not found; install ubi_reader")
    run([extractor, "-e", str(LEB_SIZE), "-o", str(root), str(image)])
    for name, expected in expected_seed.items():
        actual = (root / name).read_bytes()
        if actual != expected:
            raise PatchError(f"verified {name} differs from the selected input file")
    return root


def verify_changed_page_ecc(original_raw: Path, patched_raw: Path) -> dict[str, int]:
    try:
        import bchlib
    except Exception as exc:
        raise PatchError(f"bchlib is required to verify changed raw pages: {exc}") from exc
    bch = bchlib.BCH(4, prim_poly=8219)
    changed = decoded_chunks = 0
    with original_raw.open("rb") as old, patched_raw.open("rb") as new:
        page_index = 0
        while True:
            old_page = old.read(RAW_PAGE_SIZE)
            new_page = new.read(RAW_PAGE_SIZE)
            if not old_page:
                break
            if old_page != new_page:
                changed += 1
                for chunk_off in range(0, RAW_PAGE_SIZE, QCOM_CHUNK_RAW_SIZE):
                    chunk = new_page[chunk_off : chunk_off + QCOM_CHUNK_RAW_SIZE]
                    if chunk == b"\xff" * QCOM_CHUNK_RAW_SIZE:
                        continue
                    data = bytearray(
                        chunk[:QCOM_BBM_POS]
                        + chunk[
                            QCOM_BBM_POS + 1 : QCOM_BBM_POS + 1 + (QCOM_CHUNK_DATA_SIZE - QCOM_BBM_POS)
                        ]
                    )
                    ecc_offset = QCOM_BBM_POS + 1 + (QCOM_CHUNK_DATA_SIZE - QCOM_BBM_POS)
                    ecc = bytearray(chunk[ecc_offset : ecc_offset + bch.ecc_bytes])
                    result = bch.decode(data=data, recv_ecc=ecc)
                    if result != 0:
                        raise PatchError(
                            f"changed raw page {page_index} has BCH decode result {result} at chunk {chunk_off}"
                        )
                    decoded_chunks += 1
            page_index += 1
    return {"changed_raw_pages": changed, "changed_chunks_bch_zero": decoded_chunks}


def decode_raw_page_bch(raw_page: bytes, bch: Any) -> List[Any]:
    results: List[Any] = []
    for chunk_off in range(0, RAW_PAGE_SIZE, QCOM_CHUNK_RAW_SIZE):
        chunk = raw_page[chunk_off : chunk_off + QCOM_CHUNK_RAW_SIZE]
        if chunk == b"\xff" * QCOM_CHUNK_RAW_SIZE:
            results.append("ff")
            continue
        data = bytearray(
            chunk[:QCOM_BBM_POS]
            + chunk[
                QCOM_BBM_POS + 1 : QCOM_BBM_POS + 1 + (QCOM_CHUNK_DATA_SIZE - QCOM_BBM_POS)
            ]
        )
        ecc_offset = QCOM_BBM_POS + 1 + (QCOM_CHUNK_DATA_SIZE - QCOM_BBM_POS)
        ecc = bytearray(chunk[ecc_offset : ecc_offset + bch.ecc_bytes])
        results.append(bch.decode(data=data, recv_ecc=ecc))
    return results


def scan_static_ecc(
    raw_path: Path,
    main: bytes,
    clean_part_safe: Optional[Path] = None,
) -> dict[str, Any]:
    """Scan MR56 static boot volumes at the Qualcomm BCH4 chunk level."""
    try:
        import bchlib
    except Exception as exc:
        raise PatchError(f"bchlib is required for ECC scanning: {exc}") from exc
    if raw_path.stat().st_size != NAND_RAW_QCOM_SIZE:
        raise PatchError("ECC scanning requires a full Qualcomm raw dump")

    ubi = main[UBI_OFFSET : UBI_OFFSET + UBI_SIZE]
    records = parse_volume_table(parse_vid_blocks(ubi))
    bch = bchlib.BCH(4, prim_poly=8219)
    report: dict[str, Any] = {
        "layout": "qcom-nandc-bch4",
        "static_crc_errors": {},
        "bch_scan": {},
        "part_safe_clean_compare": None,
    }
    total_uncorrectable = total_correctable = 0
    with raw_path.open("rb") as raw_file:
        for volume_id in (0, 2, 3):
            record = records[volume_id]
            crc_errors = static_crc_errors(record)
            report["static_crc_errors"][record.name] = crc_errors
            counts: dict[str, int] = {}
            uncorrectable_pages = []
            correctable_pages = []
            for block in latest_blocks(record).values():
                page_count = math.ceil(block.data_size / MAIN_PAGE_SIZE)
                for page_in_leb in range(page_count):
                    main_offset = (
                        UBI_OFFSET
                        + block.peb * PEB_SIZE
                        + DATA_OFFSET
                        + page_in_leb * MAIN_PAGE_SIZE
                    )
                    page_index = main_offset // MAIN_PAGE_SIZE
                    raw_file.seek(page_index * RAW_PAGE_SIZE)
                    raw_page = raw_file.read(RAW_PAGE_SIZE)
                    results = decode_raw_page_bch(raw_page, bch)
                    for result in results:
                        key = str(result)
                        counts[key] = counts.get(key, 0) + 1
                    detail = {
                        "leb": block.lnum,
                        "peb": block.peb,
                        "page_in_leb": page_in_leb,
                        "main_page_index": page_index,
                        "chunk_decode": results,
                    }
                    if any(isinstance(result, int) and result < 0 for result in results):
                        uncorrectable_pages.append(detail)
                    elif any(isinstance(result, int) and result > 0 for result in results):
                        correctable_pages.append(detail)
            total_uncorrectable += len(uncorrectable_pages)
            total_correctable += len(correctable_pages)
            report["bch_scan"][record.name] = {
                "chunk_decode_counts": counts,
                "uncorrectable_pages": uncorrectable_pages,
                "correctable_pages": correctable_pages,
            }

    clean_mismatches = None
    if clean_part_safe is not None:
        clean = clean_part_safe.read_bytes()
        record = records[3]
        payload = b"".join(
            latest_blocks(record)[lnum].data[: latest_blocks(record)[lnum].data_size]
            for lnum in sorted(latest_blocks(record))
        )
        mismatch_count = sum(left != right for left, right in zip(payload, clean)) + abs(len(payload) - len(clean))
        clean_mismatches = mismatch_count
        report["part_safe_clean_compare"] = {
            "path": str(clean_part_safe),
            "dump_size": len(payload),
            "clean_size": len(clean),
            "dump_sha256": sha256_bytes(payload),
            "clean_sha256": sha256_bytes(clean),
            "mismatch_bytes": mismatch_count,
        }

    total_static_crc = sum(len(items) for items in report["static_crc_errors"].values())
    report["status"] = (
        "ok"
        if total_static_crc == 0
        and total_uncorrectable == 0
        and total_correctable == 0
        and clean_mismatches in (None, 0)
        else "warning"
    )
    report["summary"] = {
        "static_crc_errors": total_static_crc,
        "uncorrectable_pages": total_uncorrectable,
        "correctable_pages": total_correctable,
        "clean_part_safe_mismatch_bytes": clean_mismatches,
    }
    return report


def write_raw_qcom_preserve(
    original_raw: Path,
    original_main: bytes,
    patched_main: bytes,
    output_raw: Path,
) -> Dict[str, int]:
    copied = encoded = erased = 0
    with original_raw.open("rb") as src, output_raw.open("wb") as out:
        for page_index in range(NAND_MAIN_SIZE // MAIN_PAGE_SIZE):
            raw_page = src.read(RAW_PAGE_SIZE)
            main_offset = page_index * MAIN_PAGE_SIZE
            original_page = original_main[main_offset : main_offset + MAIN_PAGE_SIZE]
            if depage_qcom_raw_page(raw_page) != original_page:
                raise PatchError(f"input raw does not depage to input main at page {page_index}")
            new_page = patched_main[main_offset : main_offset + MAIN_PAGE_SIZE]
            if new_page == original_page:
                out.write(raw_page)
                copied += 1
            elif new_page == b"\xff" * MAIN_PAGE_SIZE:
                out.write(b"\xff" * RAW_PAGE_SIZE)
                erased += 1
            else:
                out.write(encode_qcom_page(new_page))
                encoded += 1
    return {"raw_pages_copied": copied, "raw_pages_encoded": encoded, "raw_pages_erased": erased}


def select_new_volume_id(records: Dict[int, VolRecord], requested: Optional[int]) -> int:
    if requested is None:
        selected = next((volume_id for volume_id in range(5, 128) if volume_id not in records), None)
        if selected is None:
            raise PatchError("no unused UBI volume-table record is available")
        return selected
    if not 5 <= requested < 128:
        raise PatchError("--new-storage-vol-id must be between 5 and 127")
    if requested in records:
        raise PatchError(f"new storage vol id {requested} already exists as {records[requested].name!r}")
    return requested


def original_volume_pebs_unchanged(
    original: bytes,
    patched: bytes,
    records: Dict[int, VolRecord],
) -> dict[str, bool]:
    result = {}
    for record in records.values():
        result[record.name] = all(
            original[
                UBI_OFFSET + block.peb * PEB_SIZE : UBI_OFFSET + (block.peb + 1) * PEB_SIZE
            ]
            == patched[
                UBI_OFFSET + block.peb * PEB_SIZE : UBI_OFFSET + (block.peb + 1) * PEB_SIZE
            ]
            for block in record.blocks
        )
    return result


def do_depage(args: argparse.Namespace) -> None:
    require_distinct_paths({"--input": args.input, "--output": args.output})
    refuse_existing_outputs({"--output": args.output}, args.overwrite)
    main = depage_qcom_raw(args.input)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(main)
    print(f"main image: {args.output}")
    print(f"sha256: {sha256_file(args.output)}")


def do_check(args: argparse.Namespace) -> None:
    require_distinct_paths(
        {
            "--input": args.input,
            "--reference-part-safe": args.reference_part_safe,
            "--report": args.report,
        }
    )
    kind = detect_image_kind(args.input, args.image_kind)
    main = read_input_main(args.input, kind)
    report: dict[str, Any] = {
        "status": "ok",
        "input": str(args.input),
        "input_kind": kind,
        "input_sha256": sha256_file(args.input),
        "main_sha256": sha256_bytes(main),
        "inspection": inspect_main(main),
    }
    if args.scan_ecc:
        if kind != "raw-qcom":
            raise PatchError("--scan-ecc requires raw-qcom input")
        report["ecc"] = scan_static_ecc(args.input, main, args.reference_part_safe)
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(rendered)
    print(rendered, end="")


def do_patch(args: argparse.Namespace) -> None:
    validate_patch_input_options(args.patch_input_dir, args.config_local_file, args.config_file)
    work = args.work_dir.resolve()
    logs = work / "logs"

    kind = detect_image_kind(args.input, args.image_kind)
    if kind == "raw-qcom":
        output_raw = args.output or args.input.with_suffix(args.input.suffix + ".patched.raw.bin")
        output_main = args.output_main or work / "patched.main.bin"
    else:
        output_raw = None
        output_main = args.output_main or args.output or args.input.with_suffix(
            args.input.suffix + ".patched.main.bin"
        )
    require_distinct_paths(
        {
            "--input": args.input,
            "--output": output_raw,
            "--output-main": output_main,
            "work original.main.bin": work / "original.main.bin",
            "work storage_original.ubifs": work / "storage_original.ubifs",
            "work storage_new.ubifs": work / "storage_new.ubifs",
            "--config-local": args.config_local_file,
            "--config": args.config_file,
        }
    )
    refuse_existing_outputs(
        {"--output": output_raw, "--output-main": output_main}, args.overwrite
    )
    logs.mkdir(parents=True, exist_ok=True)

    original = read_input_main(args.input, kind)
    original_main_path = work / "original.main.bin"
    original_main_path.write_bytes(original)
    ubi = original[UBI_OFFSET : UBI_OFFSET + UBI_SIZE]
    by_volume = parse_vid_blocks(ubi)
    records = parse_volume_table(by_volume)
    validate_expected(records)
    new_volume_id = select_new_volume_id(records, args.new_storage_vol_id)

    static_errors: List[str] = []
    for volume_id in (0, 2, 3):
        static_errors.extend(static_crc_errors(records[volume_id]))
    if static_errors and not args.allow_static_crc_errors:
        raise PatchError(
            "static boot-volume CRC errors found; refusing to create a writeback image:\n"
            + "\n".join(static_errors)
        )

    extracted_root = extract_storage_root(records[1], work)
    seed, seed_sources = read_patch_seed(
        extracted_root,
        args.patch_input_dir,
        args.config_local_file,
        args.config_file,
    )
    storage_root = work / "storage_root_minimal"
    storage_image = work / "storage_new.ubifs"
    build_storage_root(storage_root, seed)
    make_storage_image(storage_root, storage_image)
    storage_payload = storage_image.read_bytes()
    leb_count = len(storage_payload) // LEB_SIZE

    free_pebs = []
    for peb in range(UBI_SIZE // PEB_SIZE):
        block = ubi[peb * PEB_SIZE : (peb + 1) * PEB_SIZE]
        if block[:4] == UBI_EC_MAGIC and block[VID_HDR_OFFSET : VID_HDR_OFFSET + 4] != UBI_VID_MAGIC:
            free_pebs.append(peb)
    target_pebs = [peb for peb in free_pebs if peb > 156][:leb_count]
    if len(target_pebs) != leb_count:
        raise PatchError(f"not enough free PEBs for new storage: need {leb_count}, got {len(target_pebs)}")

    patched = bytearray(original)
    latest_layout = max(by_volume[UBI_LAYOUT_VOL_ID], key=lambda item: item.sqnum)
    table = bytearray(latest_layout.data[: latest_layout.data_size])
    old_storage = records[1]
    table[172:344] = make_vtbl_record(
        old_storage.reserved_pebs,
        old_storage.alignment,
        old_storage.data_pad,
        old_storage.vol_type,
        "storage.bak",
        old_storage.flags,
    )
    table[new_volume_id * 172 : (new_volume_id + 1) * 172] = make_vtbl_record(
        133, 1, 0, VOL_TYPE_DYNAMIC, "storage"
    )
    for layout_block in by_volume[UBI_LAYOUT_VOL_ID]:
        update_layout_peb(patched, layout_block.peb, table)

    maximum_sqnum = max(block.sqnum for blocks in by_volume.values() for block in blocks)
    for lnum, peb in enumerate(target_pebs):
        absolute = UBI_OFFSET + peb * PEB_SIZE
        original_peb = original[absolute : absolute + PEB_SIZE]
        new_peb = bytearray(b"\xff" * PEB_SIZE)
        new_peb[:64] = original_peb[:64]
        new_peb[VID_HDR_OFFSET : VID_HDR_OFFSET + 64] = make_dynamic_vid(
            new_volume_id, lnum, maximum_sqnum + 100 + lnum
        )
        new_peb[DATA_OFFSET : DATA_OFFSET + LEB_SIZE] = storage_payload[
            lnum * LEB_SIZE : (lnum + 1) * LEB_SIZE
        ]
        patched[absolute : absolute + PEB_SIZE] = new_peb

    output_main.parent.mkdir(parents=True, exist_ok=True)
    output_main.write_bytes(patched)
    verify_root = verify_storage_image(
        output_main,
        work,
        new_volume_id,
        seed,
    )

    raw_stats = None
    ecc_stats = None
    if output_raw is not None:
        output_raw.parent.mkdir(parents=True, exist_ok=True)
        raw_stats = write_raw_qcom_preserve(args.input, original, bytes(patched), output_raw)
        ecc_stats = verify_changed_page_ecc(args.input, output_raw)

    after_ubi = bytes(patched[UBI_OFFSET : UBI_OFFSET + UBI_SIZE])
    after_records = parse_volume_table(parse_vid_blocks(after_ubi))
    preserved = original_volume_pebs_unchanged(original, bytes(patched), records)
    if not all(preserved.values()):
        raise PatchError(f"one or more original volume PEBs changed unexpectedly: {preserved}")
    if original[:UBI_OFFSET] != patched[:UBI_OFFSET]:
        raise PatchError("pre-UBI data changed unexpectedly")
    if original[UBI_OFFSET + UBI_SIZE :] != patched[UBI_OFFSET + UBI_SIZE :]:
        raise PatchError("post-UBI data changed unexpectedly")

    report = {
        "status": "ok",
        "strategy": "clone_new_storage_volume_preserve_old_storage_as_storage.bak",
        "input": str(args.input),
        "input_kind": kind,
        "output_main": str(output_main),
        "output_raw_qcom": str(output_raw) if output_raw else None,
        "old_storage_vol_id": 1,
        "new_storage_vol_id": new_volume_id,
        "new_storage_target_pebs": target_pebs,
        "volumes_after_patch": {str(index): record.name for index, record in sorted(after_records.items())},
        "patch_input_dir": str(args.patch_input_dir) if args.patch_input_dir else None,
        "config_local_file": str(args.config_local_file) if args.config_local_file else None,
        "config_file": str(args.config_file) if args.config_file else None,
        "patch_seed_sources": {name: str(path) for name, path in seed_sources.items()},
        "patch_seed_sha256": {name: sha256_bytes(data) for name, data in seed.items()},
        "original_static_crc_errors": static_errors,
        "original_volume_pebs_unchanged": preserved,
        "pre_ubi_unchanged": True,
        "post_ubi_unchanged": True,
        "raw_output_stats": raw_stats,
        "changed_page_ecc_verification": ecc_stats,
        "verified_storage_root": str(verify_root),
        "input_sha256": sha256_file(args.input),
        "input_main_sha256": sha256_bytes(original),
        "output_main_sha256": sha256_file(output_main),
        "output_raw_qcom_sha256": sha256_file(output_raw) if output_raw else None,
    }
    report_path = logs / "patch_report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"patched main: {output_main}")
    if output_raw:
        print(f"patched raw qcom: {output_raw}")
    print(f"report: {report_path}")


def parse_volume_id(value: str) -> Optional[int]:
    if value == "auto":
        return None
    try:
        return int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected 'auto' or an integer volume ID") from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect, depage, or safely patch an MR56 Qualcomm NANDC dump."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    depage = subparsers.add_parser("depage", help="convert Qualcomm raw NAND to a main-only image")
    depage.add_argument("--input", required=True, type=Path)
    depage.add_argument("--output", required=True, type=Path)
    depage.add_argument("--overwrite", action="store_true", help="replace an existing output file")
    depage.set_defaults(func=do_depage)

    def common(command_parser: argparse.ArgumentParser) -> None:
        command_parser.add_argument("--input", required=True, type=Path)
        command_parser.add_argument(
            "--image-kind", choices=["auto", "raw-qcom", "main"], default="auto"
        )

    check = subparsers.add_parser("check", help="inspect geometry, volumes, CRCs, and patch readiness")
    common(check)
    check.add_argument("--report", type=Path)
    check.add_argument("--scan-ecc", action="store_true", help="scan BCH4 chunks in static boot volumes")
    check.add_argument("--reference-part-safe", type=Path, help="optional known-clean part.safe payload")
    check.set_defaults(func=do_check)

    patch = subparsers.add_parser("patch", help="create a replacement storage volume and patched image")
    common(patch)
    patch.add_argument("--output", type=Path, help="raw output for raw input, main output for main input")
    patch.add_argument("--output-main", type=Path, help="optional main-only output path")
    patch.add_argument("--overwrite", action="store_true", help="replace existing output files")
    patch.add_argument("--work-dir", type=Path, default=Path("mr56_flash_patch_work"))
    patch.add_argument(
        "--new-storage-vol-id",
        type=parse_volume_id,
        default=None,
        metavar="auto|ID",
        help="new storage volume ID; default automatically chooses the first free ID >= 5",
    )
    patch.add_argument(
        "--patch-input-dir",
        type=Path,
        help="directory containing all five required device-specific seed files",
    )
    patch.add_argument(
        "--config-local",
        dest="config_local_file",
        type=Path,
        metavar="FILE",
        help="exact config.local to write; requires --config",
    )
    patch.add_argument(
        "--config",
        dest="config_file",
        type=Path,
        metavar="FILE",
        help="exact config to write; requires --config-local",
    )
    patch.add_argument(
        "--allow-static-crc-errors",
        action="store_true",
        help="preserve and proceed despite existing static boot-volume CRC errors",
    )
    patch.set_defaults(func=do_patch)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        args.func(args)
    except PatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
