"""Unit tests for MR56 patch input selection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from utils import mr56_patch_storage_configlocal as patcher


class TestPatchSeedSelection(unittest.TestCase):
    def make_storage_root(self, parent: Path) -> Path:
        root = parent / "storage"
        root.mkdir()
        values = {
            "config.local": b"original-local true\n",
            "config": b"original-config true\n",
            "unique_config_secret": b"device-secret",
            "BOOT_COUNT": b"7\n",
            "BOOT_COUNT.reserve": b"7\n",
        }
        for name, value in values.items():
            (root / name).write_bytes(value)
        return root

    def test_direct_files_are_exact_and_identity_comes_from_dump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            storage = self.make_storage_root(parent)
            config_local = parent / "custom.config.local"
            config = parent / "custom.config"
            config_local.write_bytes(b"custom-local true\r\n")
            config.write_bytes(b"custom-config true\n")

            seed, sources = patcher.read_patch_seed(
                storage,
                None,
                config_local,
                config,
            )

            self.assertEqual(seed["config.local"], b"custom-local true\r\n")
            self.assertEqual(seed["config"], b"custom-config true\n")
            self.assertEqual(seed["unique_config_secret"], b"device-secret")
            self.assertEqual(sources["config.local"], config_local.resolve())
            self.assertEqual(sources["config"], config.resolve())
            self.assertEqual(sources["unique_config_secret"], (storage / "unique_config_secret").resolve())

    def test_input_mode_contract_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            storage = self.make_storage_root(parent)
            config_local = parent / "custom.config.local"
            config = parent / "custom.config"
            config_local.write_bytes(b"custom-local true\n")
            config.write_bytes(b"custom-config true\n")

            with self.assertRaisesRegex(
                patcher.PatchError,
                "both --config-local and --config",
            ):
                patcher.read_patch_seed(storage, None, config_local, None)

            with self.assertRaisesRegex(
                patcher.PatchError,
                "--patch-input-dir cannot be combined",
            ):
                patcher.read_patch_seed(storage, storage, config_local, config)

            incomplete = parent / "incomplete"
            incomplete.mkdir()
            with self.assertRaisesRegex(patcher.PatchError, "must contain all seed files"):
                patcher.read_patch_seed(storage, incomplete, None, None)


if __name__ == "__main__":
    unittest.main()
