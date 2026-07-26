#!/usr/bin/env python3
"""Patch /storage/config.local in a supported offline MR56 dump.

This utility requires a complete, linear storage-volume LEB mapping and
refuses images that do not satisfy that safety invariant.
"""

import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ubireader import settings
from ubireader.ubi import ubi
from ubireader.ubi_io import ubi_file
from ubireader.ubifs import nodes, output, ubifs
from ubireader.ubifs.defines import (
    UBIFS_COMMON_HDR_SZ,
    UBIFS_IDX_NODE,
    UBIFS_MST_NODE,
    UBIFS_MST_NODE_SZ,
)


NAND_MAIN_SIZE = 0x10000000
NAND_PAGE_SIZE = 2048
NAND_OOB_SIZE = 64
NAND_FULL_WITH_OOB_SIZE = NAND_MAIN_SIZE // NAND_PAGE_SIZE * (NAND_PAGE_SIZE + NAND_OOB_SIZE)

UBI_OFFSET = 0x01280000
UBI_SIZE = 0x0ED80000
PEB_SIZE = 0x20000
LEB_SIZE = 126976
MIN_IO_SIZE = 2048

UBI_EC_MAGIC = b"UBI#"
UBI_DYNAMIC_VOLUME = 1

DEFAULT_APPEND_LINES = [
    "leave_config_local_alone true",
    "serial_access_enabled true",
]


class PatchError(RuntimeError):
    pass


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, **kwargs):
    proc = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    if proc.returncode != 0:
        raise PatchError(f"command failed: {' '.join(map(str, cmd))}\n{proc.stdout}")
    return proc.stdout


def configure_ubireader():
    settings.logging_on = False
    settings.logging_on_verbose = False
    settings.warn_only_block_read_errors = True
    settings.use_dummy_devices = True
    settings.use_dummy_socket_file = True


def strip_oob(raw, page_size=NAND_PAGE_SIZE, oob_size=NAND_OOB_SIZE):
    stride = page_size + oob_size
    if len(raw) % stride:
        raise PatchError(f"OOB image size is not aligned to page+oob stride {stride}")
    out = bytearray()
    for off in range(0, len(raw), stride):
        out += raw[off : off + page_size]
    return bytes(out)


def detect_image_kind(path, explicit):
    size = path.stat().st_size
    if explicit != "auto":
        return explicit
    if size == NAND_MAIN_SIZE:
        return "full"
    if size == NAND_FULL_WITH_OOB_SIZE:
        return "full-oob"
    if size == UBI_SIZE:
        return "ubi"
    with path.open("rb") as f:
        if f.read(4) == UBI_EC_MAGIC:
            return "ubi"
        f.seek(UBI_OFFSET)
        if f.read(4) == UBI_EC_MAGIC:
            return "full"
    raise PatchError(
        f"cannot auto-detect image type from size 0x{size:x}; use --image-kind full|full-oob|ubi"
    )


def read_input_image(path, kind):
    raw = path.read_bytes()
    source_note = ""
    if kind == "full-oob":
        raw = strip_oob(raw)
        kind = "full"
        source_note = "input had interleaved OOB; output is main-area-only"

    if kind == "full":
        if len(raw) < UBI_OFFSET + UBI_SIZE:
            raise PatchError("full image is too small for the MR56 ubi partition offset/size")
        if raw[UBI_OFFSET : UBI_OFFSET + 4] != UBI_EC_MAGIC:
            raise PatchError(f"UBI EC header not found at full image offset 0x{UBI_OFFSET:x}")
        return bytearray(raw), bytes(raw[UBI_OFFSET : UBI_OFFSET + UBI_SIZE]), "full", source_note

    if kind == "ubi":
        if raw[:4] != UBI_EC_MAGIC:
            raise PatchError("UBI EC header not found at offset 0 of UBI image")
        return None, bytes(raw), "ubi", source_note

    raise PatchError(f"unsupported image kind: {kind}")


def write_volume_image(ubi_image, volume, out_path):
    blocks = sorted_volume_blocks(ubi_image, volume)
    with out_path.open("wb") as f:
        for block in blocks:
            f.write(ubi_image.file.read_block_data(block))
    return blocks


def find_latest_valid_master(image, leb_size):
    data = image.read_bytes()
    candidates = []
    for off in range(leb_size, min(len(data), 3 * leb_size), 8):
        if data[off : off + 4] != b"\x31\x18\x10\x06":
            continue
        chdr = nodes.common_hdr(data[off : off + UBIFS_COMMON_HDR_SZ])
        if chdr.node_type != UBIFS_MST_NODE or chdr.len < UBIFS_COMMON_HDR_SZ + UBIFS_MST_NODE_SZ:
            continue
        try:
            mst = nodes.mst_node(data[off + UBIFS_COMMON_HDR_SZ : off + chdr.len], off + UBIFS_COMMON_HDR_SZ)
        except Exception:
            continue

        root_addr = mst.root_lnum * leb_size + mst.root_offs
        if not (0 <= root_addr <= len(data) - UBIFS_COMMON_HDR_SZ):
            continue
        if data[root_addr : root_addr + 4] != b"\x31\x18\x10\x06":
            continue
        root_chdr = nodes.common_hdr(data[root_addr : root_addr + UBIFS_COMMON_HDR_SZ])
        if root_chdr.node_type == UBIFS_IDX_NODE and root_chdr.len == mst.root_len:
            candidates.append((mst.cmt_no, chdr.sqnum, off, mst))

    if not candidates:
        raise PatchError("no valid UBIFS master node found")
    return max(candidates, key=lambda item: (item[0], item[1], item[2]))


def extract_ubifs(volume_image, out_dir, leb_size):
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    _, _, _, mst = find_latest_valid_master(volume_image, leb_size)
    uf = ubi_file(str(volume_image), leb_size)
    fs = ubifs(uf)
    fs._mst_nodes[0] = mst
    output.extract_files(fs, str(out_dir), perms=False)


def append_unique_lines(path, lines):
    existing = path.read_text(errors="replace") if path.exists() else ""
    normalized = existing.replace("\r\n", "\n").replace("\r", "\n")
    present = set(line.strip() for line in normalized.splitlines())
    additions = [line for line in lines if line.strip() and line.strip() not in present]
    if not additions:
        return False

    if normalized and not normalized.endswith("\n"):
        normalized += "\n"
    normalized += "\n".join(additions) + "\n"
    path.write_text(normalized)
    return True


def build_append_lines(args):
    lines = []
    if not args.no_default_serial:
        lines.extend(DEFAULT_APPEND_LINES)

    if args.ssh_pubkey:
        pubkey = args.ssh_pubkey.read_text().strip()
        if not pubkey:
            raise PatchError(f"empty SSH public key file: {args.ssh_pubkey}")
        parts = pubkey.split()
        if len(parts) < 2:
            raise PatchError("SSH public key must contain at least key type and key body")
        root_id = args.root_access_id or (parts[-1] if "@" in parts[-1] else "")
        if not root_id or "@" not in root_id:
            raise PatchError("--root-access-id is required when SSH key comment does not contain '@'")
        if "@" not in parts[-1]:
            pubkey = pubkey + " " + root_id
        lines.append(f"more_keys {pubkey}")
        lines.append(f"root_access_list {root_id}")

    if args.append_file:
        for line in args.append_file.read_text(errors="replace").splitlines():
            if line.strip():
                lines.append(line.strip())

    if not lines:
        raise PatchError("nothing to append; provide defaults, --ssh-pubkey, or --append-file")
    return lines


def mkfs_ubifs(root_dir, out_image, max_leb_cnt):
    if not shutil.which("mkfs.ubifs"):
        raise PatchError("mkfs.ubifs not found; install mtd-utils")
    run(
        [
            "mkfs.ubifs",
            "-r",
            str(root_dir),
            "-m",
            str(MIN_IO_SIZE),
            "-e",
            str(LEB_SIZE),
            "-c",
            str(max_leb_cnt),
            "-o",
            str(out_image),
        ]
    )


def parse_ubi(ubi_path):
    configure_ubireader()
    return ubi(ubi_file(str(ubi_path), PEB_SIZE))


def sorted_volume_blocks(ubi_image, volume):
    blocks = []
    for item in volume.get_blocks(ubi_image.blocks):
        if item == "x":
            raise PatchError("missing UBI block in volume mapping")
        block = ubi_image.blocks[item] if isinstance(item, int) else item
        blocks.append(block)
    return sorted(blocks, key=lambda b: b.leb_num)


def validate_storage_volume(ubi_image, volume_name):
    if len(ubi_image.images) != 1:
        raise PatchError(f"expected one UBI image sequence, got {len(ubi_image.images)}")
    image = ubi_image.images[0]
    volumes = {
        name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name): vol
        for name, vol in image.volumes.items()
    }
    if volume_name not in volumes:
        raise PatchError(f"volume {volume_name!r} not found; available: {', '.join(sorted(volumes))}")

    volume = volumes[volume_name]
    if volume.vol_rec.vol_type != UBI_DYNAMIC_VOLUME:
        raise PatchError(f"volume {volume_name!r} is not dynamic; refusing to patch it in-place")

    reserved = volume.vol_rec.reserved_pebs
    blocks = sorted_volume_blocks(ubi_image, volume)
    lnums = [b.leb_num for b in blocks]
    expected = list(range(reserved))
    if lnums != expected:
        raise PatchError(
            f"volume {volume_name!r} LEB mapping is not complete/linear; "
            f"got {len(lnums)} blocks for reserved_pebs={reserved}"
        )

    data_offsets = {b.ec_hdr.data_offset for b in blocks}
    if len(data_offsets) != 1:
        raise PatchError(f"volume {volume_name!r} has inconsistent UBI data offsets: {sorted(data_offsets)}")
    data_offset = data_offsets.pop()
    if data_offset + LEB_SIZE > PEB_SIZE:
        raise PatchError("invalid UBI data offset/LEB size combination")

    return volume, blocks, reserved, data_offset


def patch_ubi_payload(ubi_bytes, blocks, data_offset, new_ubifs, reserved):
    max_payload = reserved * LEB_SIZE
    payload = new_ubifs.read_bytes()
    if len(payload) > max_payload:
        raise PatchError(f"new UBIFS image is too large: {len(payload)} > {max_payload}")
    payload += b"\xff" * (max_payload - len(payload))

    patched = bytearray(ubi_bytes)
    for block in blocks:
        src_off = block.leb_num * LEB_SIZE
        dst_off = block.peb_num * PEB_SIZE + data_offset
        patched[dst_off : dst_off + LEB_SIZE] = payload[src_off : src_off + LEB_SIZE]
    return bytes(patched)


def make_report(report_path, lines):
    report_path.write_text("\n".join(lines) + "\n")


def do_check(args):
    kind = detect_image_kind(args.input, args.image_kind)
    full_bytes, ubi_bytes, normalized_kind, note = read_input_image(args.input, kind)
    with tempfile.TemporaryDirectory(prefix="mr56_ubi_check_") as td:
        ubi_path = Path(td) / "ubi.bin"
        ubi_path.write_bytes(ubi_bytes)
        u = parse_ubi(ubi_path)
        volume, blocks, reserved, data_offset = validate_storage_volume(u, args.volume_name)
        print(f"input_kind={kind}")
        if note:
            print(f"note={note}")
        print(f"normalized_kind={normalized_kind}")
        print(f"ubi_size=0x{len(ubi_bytes):x}")
        print(f"peb_size={PEB_SIZE}")
        print(f"leb_size={LEB_SIZE}")
        print(f"storage_vol_id={volume.vol_id}")
        print(f"storage_reserved_pebs={reserved}")
        print(f"storage_data_offset={data_offset}")
        print(f"storage_first_peb={blocks[0].peb_num}")
        print(f"storage_last_peb={blocks[-1].peb_num}")


def do_patch(args):
    args.work_dir.mkdir(parents=True, exist_ok=True)
    work_dir = args.work_dir.resolve()
    logs_dir = work_dir / "logs"
    logs_dir.mkdir(exist_ok=True)

    kind = detect_image_kind(args.input, args.image_kind)
    full_bytes, ubi_bytes, normalized_kind, note = read_input_image(args.input, kind)

    original_ubi = work_dir / "original_ubi.bin"
    original_storage = work_dir / "storage_original.ubifs"
    extracted_storage = work_dir / "storage_root"
    new_storage = work_dir / "storage_new.ubifs"
    patched_ubi = work_dir / "patched_ubi.bin"
    verify_root = work_dir / "verify_storage_root"

    original_ubi.write_bytes(ubi_bytes)
    u = parse_ubi(original_ubi)
    volume, blocks, reserved, data_offset = validate_storage_volume(u, args.volume_name)

    write_volume_image(u, volume, original_storage)
    extract_ubifs(original_storage, extracted_storage, LEB_SIZE)

    config_local = extracted_storage / "config.local"
    append_lines = build_append_lines(args)
    changed = append_unique_lines(config_local, append_lines)
    if not changed and not args.allow_noop:
        raise PatchError(
            "config.local already contains all requested lines; use --allow-noop to still rebuild the image"
        )

    mkfs_ubifs(extracted_storage, new_storage, reserved)
    patched_ubi.write_bytes(patch_ubi_payload(ubi_bytes, blocks, data_offset, new_storage, reserved))

    if normalized_kind == "full":
        if args.output is None:
            args.output = args.input.with_suffix(args.input.suffix + ".patched_main.bin")
        patched_full = bytearray(full_bytes)
        patched_full[UBI_OFFSET : UBI_OFFSET + UBI_SIZE] = patched_ubi.read_bytes()
        args.output.write_bytes(patched_full)
    else:
        if args.output is None:
            args.output = args.input.with_suffix(args.input.suffix + ".patched_ubi.bin")
        args.output.write_bytes(patched_ubi.read_bytes())

    verify_u = parse_ubi(patched_ubi)
    verify_volume, _, _, _ = validate_storage_volume(verify_u, args.volume_name)
    verify_storage = work_dir / "storage_verify.ubifs"
    write_volume_image(verify_u, verify_volume, verify_storage)
    extract_ubifs(verify_storage, verify_root, LEB_SIZE)
    verified_config = verify_root / "config.local"
    verified_text = verified_config.read_text(errors="replace") if verified_config.exists() else ""
    missing = [line for line in append_lines if line not in verified_text]
    if missing:
        raise PatchError(f"verification failed; missing lines in patched config.local: {missing}")

    report = [
        "MR56 storage config.local patch report",
        f"input={args.input}",
        f"output={args.output}",
        f"work_dir={work_dir}",
        f"input_kind={kind}",
        f"normalized_kind={normalized_kind}",
        f"note={note}" if note else "note=",
        f"ubi_offset=0x{UBI_OFFSET:x}",
        f"ubi_size=0x{UBI_SIZE:x}",
        f"peb_size={PEB_SIZE}",
        f"leb_size={LEB_SIZE}",
        f"volume_name={args.volume_name}",
        f"volume_id={volume.vol_id}",
        f"reserved_pebs={reserved}",
        f"data_offset={data_offset}",
        f"storage_first_peb={blocks[0].peb_num}",
        f"storage_last_peb={blocks[-1].peb_num}",
        f"new_ubifs_size={new_storage.stat().st_size}",
        f"input_sha256={sha256_file(args.input)}",
        f"output_sha256={sha256_file(args.output)}",
        f"patched_ubi_sha256={sha256_file(patched_ubi)}",
        "appended_lines:",
        *[f"  {line}" for line in append_lines],
        "verification=ok",
    ]
    make_report(logs_dir / "patch_report.txt", report)
    print(f"patched image: {args.output}")
    print(f"report: {logs_dir / 'patch_report.txt'}")


def build_parser():
    parser = argparse.ArgumentParser(
        description="Patch MR56 /storage/config.local in an offline NAND main-area or UBI partition dump."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--input", required=True, type=Path, help="full NAND main dump, full dump with OOB, or UBI partition")
        p.add_argument(
            "--image-kind",
            choices=["auto", "full", "full-oob", "ubi"],
            default="auto",
            help="input image kind; auto uses size and UBI magic",
        )
        p.add_argument("--volume-name", default="storage", help="UBI volume name to patch")

    check = sub.add_parser("check", help="validate image geometry and storage volume mapping")
    common(check)
    check.set_defaults(func=do_check)

    patch = sub.add_parser("patch", help="patch /storage/config.local and write a patched image")
    common(patch)
    patch.add_argument("--output", type=Path, help="patched output image")
    patch.add_argument("--work-dir", type=Path, default=Path("mr56_flash_patch_work"), help="work/log directory")
    patch.add_argument("--no-default-serial", action="store_true", help="do not append default serial shell lines")
    patch.add_argument("--ssh-pubkey", type=Path, help="optional SSH public key to add through more_keys")
    patch.add_argument("--root-access-id", help="identity to put in root_access_list, e.g. user@example")
    patch.add_argument("--append-file", type=Path, help="append extra config.local lines from this file")
    patch.add_argument("--allow-noop", action="store_true", help="allow rebuilding when requested lines already exist")
    patch.set_defaults(func=do_patch)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        args.func(args)
    except PatchError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
