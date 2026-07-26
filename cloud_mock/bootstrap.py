#!/usr/bin/env python3
"""Render the static /storage/config.local policy layer for an AP.

The rendered file is address-independent: access lock (serial, SSH public
key, firewall), the claimed lifecycle flag, fetch-path shaping and
real-cloud/firmware blackholes. Mock server addresses live in
/storage/config (the served config), never here — this file does not
change when the mock server moves.

The SSH root public key is required and is injected after
serial_access_enabled. The private key never leaves the workstation.
"""

import argparse
import os
from pathlib import Path

TEMPLATE = os.path.join(os.path.dirname(__file__), "bootstrap.config.local")


def parse_pubkey(pubkey: str):
    """'ssh-ed25519 AAAA... comment' -> (type_blob, comment) or None."""
    parts = (pubkey or "").split()
    if len(parts) < 2 or not parts[0].startswith("ssh-"):
        return None
    comment = parts[2] if len(parts) > 2 else "root@mock"
    return " ".join(parts[:2]), comment


def render_config_local(ssh_pubkey="", template_path=TEMPLATE):
    """Render the config.local text with the given SSH root public key."""
    key = parse_pubkey(ssh_pubkey)
    if not key:
        raise ValueError("valid SSH public key required")
    with open(template_path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    out = []
    for line in lines:
        s = line.strip()
        # SSH root access lines are regenerated from the given pubkey.
        if s.startswith("more_keys ") or s.startswith("root_access_list "):
            continue
        out.append(line)
        if s.startswith("serial_access_enabled"):
            out.append(f"more_keys {key[0]} {key[1]}")
            out.append(f"root_access_list {key[1]}")
    return "\n".join(out) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Render the static cloud-mock policy config.local")
    parser.add_argument("--ssh-public-key-file", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)

    text = render_config_local(
        ssh_pubkey=args.ssh_public_key_file.read_text(encoding="utf-8"))
    args.output.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
