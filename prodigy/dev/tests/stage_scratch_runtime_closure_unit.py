#!/usr/bin/env python3

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import stage_scratch_runtime_closure as stage

TESTS = Path(__file__).resolve().parent
INTERPRETER_HEADER = "      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"


class ScratchRuntimeClosureTests(unittest.TestCase):
    def fixture(self, base: Path, recipe_text: str, elf: bool = True) -> tuple[Path, Path, Path]:
        native = base / "native"
        (native / "usr/lib").mkdir(parents=True)
        (native / "lib64").symlink_to("usr/lib", target_is_directory=True)
        loader = native / "lib64/ld-linux-x86-64.so.2"
        (native / "usr/lib" / loader.name).write_bytes(b"native loader")
        build = base / "build"
        build.mkdir()
        (build / "app").write_bytes(b"\x7fELF fixture" if elf else b"#!/bin/sh\n")
        recipe = base / "Case.DiscombobuFile"
        recipe.write_text(recipe_text, encoding="utf-8")
        return loader, build, recipe

    def run_stage(self, base: Path, recipe: Path, build: Path, loader: Path, machine: str = "x86_64",
                  header: str = INTERPRETER_HEADER) -> tuple[bool, Path, Path]:
        output = base / "out.DiscombobuFile"
        closure = base / "closure"
        closure.mkdir()
        with (patch.object(stage.platform, "machine", return_value=machine),
              patch.object(stage, "command", return_value=header),
              patch.object(stage, "dependencies", return_value=[loader])):
            staged = stage.stage(recipe, output, closure, {"bin": build})
        return staged, output, closure

    def test_scratch_recipe_copies_loader_under_both_spellings(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            loader, build, recipe = self.fixture(
                base, "FROM scratch for x86_64\nCOPY {bin} ./app /root/app\nSURVIVE /root/app\nEXECUTE [\"/root/app\"]\n")
            staged, output, closure = self.run_stage(base, recipe, build, loader)
            self.assertTrue(staged)
            self.assertEqual(output.read_text().splitlines()[:2],
                             ["FROM scratch for x86_64", "COPY {prodigy_runtime_closure} * /"])
            self.assertEqual((closure / loader.relative_to("/")).read_bytes(), b"native loader")
            real = loader.parent.resolve() / loader.name
            self.assertEqual((closure / real.relative_to("/")).read_bytes(), b"native loader")
            # The caller's recipe stays as written; the build uses the derived one.
            self.assertNotIn("prodigy_runtime_closure", recipe.read_text())

    def test_recipes_that_need_no_host_closure_are_left_alone(self):
        cases = {
            "base_image": ("FROM ubuntu:24.04 for x86_64\nCOPY {bin} ./app /root/app\n", True, "x86_64", INTERPRETER_HEADER),
            "static": ("FROM scratch for x86_64\nCOPY {bin} ./app /root/app\n", True, "x86_64", "no interpreter\n"),
            "script": ("FROM scratch for x86_64\nCOPY {bin} ./app /root/app\n", False, "x86_64", INTERPRETER_HEADER),
            "cross_architecture": ("FROM scratch for aarch64\nCOPY {bin} ./app /root/app\n", True, "x86_64",
                                   INTERPRETER_HEADER),
        }
        for name, (text, elf, machine, header) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary).resolve()
                loader, build, recipe = self.fixture(base, text, elf)
                staged, output, closure = self.run_stage(base, recipe, build, loader, machine, header)
                self.assertFalse(staged)
                self.assertFalse(output.exists())
                self.assertEqual(list(closure.iterdir()), [])

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("ldd") and shutil.which("readelf"),
                         "needs a native Linux loader, ldd and readelf")
    def test_shared_build_helper_hands_discombobulator_the_staged_closure(self):
        true_binary = Path(shutil.which("true")).resolve()
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            project = base / "project"
            project.mkdir()
            build = base / "build"
            build.mkdir()
            shutil.copy2(true_binary, build / "app")
            arch = subprocess.run(["uname", "-m"], check=True, capture_output=True, text=True).stdout.strip()
            recipe = project / "Case.DiscombobuFile"
            recipe.write_text(f"FROM scratch for {arch}\nCOPY {{bin}} ./app /root/app\nSURVIVE /root/app\n")
            # Stand in for Discombobulator: record the recipe and contexts it was given.
            fake = base / "discombobulator"
            fake.write_text("#!/bin/bash\nprintf '%s\\n' \"$@\" > \"${FAKE_ARGS}\"\n"
                            "while [[ $# -gt 0 ]]; do [[ $1 == --file ]] && cp \"$2\" \"${FAKE_RECIPE}\"; shift; done\n")
            fake.chmod(0o755)
            env = dict(os.environ, FAKE_ARGS=str(base / "args"), FAKE_RECIPE=str(base / "recipe"))
            script = (f'source "{TESTS}/prodigy_dev_discombobulator_artifact_helpers.sh"\n'
                      f'prodigy_dev_ensure_discombobulator() {{ echo "{fake}"; }}\n'
                      f'prodigy_dev_run_discombobulator_build "{project}" "{recipe}" "{base}/out.zst" "bin={build}"\n')
            subprocess.run(["bash", "-c", script], check=True, env=env)
            args = (base / "args").read_text().splitlines()
            closure = project / ".runtime-closure"
            self.assertIn(f"prodigy_runtime_closure={closure}", args)
            self.assertIn("COPY {prodigy_runtime_closure} * /", (base / "recipe").read_text().splitlines())
            interpreter = stage.command("readelf", "-l", str(true_binary)).split(
                "Requesting program interpreter:", 1)[1].split("]", 1)[0].strip()
            self.assertTrue((closure / interpreter.lstrip("/")).is_file(), interpreter)


if __name__ == "__main__":
    unittest.main()
