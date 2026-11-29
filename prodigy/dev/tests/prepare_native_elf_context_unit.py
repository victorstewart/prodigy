#!/usr/bin/env python3

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import prepare_native_elf_context as prepare


class NativeELFContextTests(unittest.TestCase):
    def test_stages_loader_under_original_and_usr_merged_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            native = base / "native"
            real_directory = native / "usr/lib"
            real_directory.mkdir(parents=True)
            (native / "lib64").symlink_to("usr/lib", target_is_directory=True)
            loader = native / "lib64/ld-linux-x86-64.so.2"
            real_loader = real_directory / loader.name
            real_loader.write_bytes(b"native loader")
            binary = native / "resolver"
            binary.write_bytes(b"executable fixture")
            binary.chmod(0o755)
            context = base / "context"

            with (patch.object(prepare.sys, "platform", "linux"),
                  patch.object(prepare.platform, "machine", return_value="x86_64"),
                  patch.object(prepare, "command", return_value="Machine: Advanced Micro Devices X86-64"),
                  patch.object(prepare, "dependencies", return_value=[loader])):
                prepare.stage_native_elf(binary, context, "/app/resolver", "x86_64")

            self.assertEqual((context / loader.relative_to("/")).read_bytes(), b"native loader")
            self.assertEqual((context / real_loader.relative_to("/")).read_bytes(), b"native loader")
            self.assertEqual((context / "app/resolver").read_bytes(), binary.read_bytes())


if __name__ == "__main__":
    unittest.main()
