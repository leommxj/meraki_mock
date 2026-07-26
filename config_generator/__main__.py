"""CLI entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from . import generator, loader


DEFAULT_CONFIG = Path(__file__).with_name("examples") / "mr56_minimal.yaml"


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate MR56 config.local")
    parser.add_argument(
        "-c", "--config", default=DEFAULT_CONFIG, type=Path,
        help="YAML/JSON config spec (default: mr56_minimal.yaml)")
    parser.add_argument("-o", "--output", required=True, type=Path, help="Output config.local file")
    parser.add_argument(
        "--ssh-public-key-file", type=Path,
        help="override ssh.public_key with an OpenSSH public key file")
    args = parser.parse_args(argv)

    cfg = loader.load(args.config)
    if args.ssh_public_key_file:
        public_key = args.ssh_public_key_file.read_text(encoding="utf-8").strip()
        parts = public_key.split()
        if len(parts) < 2 or not parts[0].startswith("ssh-"):
            parser.error("--ssh-public-key-file is not a valid OpenSSH public key")
        cfg.ssh.public_key = public_key
        if len(parts) > 2:
            cfg.ssh.root_access_list = parts[2]
    for warning in generator.validate(cfg):
        print(f"WARNING: {warning}")

    text = generator.render(cfg)
    args.output.write_text(text, encoding="utf-8")
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
