#!/usr/bin/env python3
"""Stage the host runtime closure of every native executable a FROM scratch
recipe COPYs, and write a recipe that also COPYs that closure.

Discombobulator resolves an app's ELF interpreter and DT_NEEDED closure inside
the build workspace and never falls back to the builder host's root, so a
scratch recipe that copies a dynamically linked host binary must also copy the
binary's loader and libraries.  Dev harnesses build their case artifacts through
prodigy_dev_run_discombobulator_build, which runs this first.
"""

import argparse
import pathlib
import platform
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from prepare_native_elf_context import command, copy_regular, dependencies  # noqa: E402

CONTEXT_NAME = "prodigy_runtime_closure"
FROM = re.compile(r"^\s*FROM\s+(\S+)(?:\s+for\s+(\S+))?\s*$")
COPY = re.compile(r"^\s*COPY\s+\{([^}]+)\}\s+(\S+)\s+(\S+)\s*$")
ARCHITECTURES = {"x86_64": {"x86_64", "amd64"}, "aarch64": {"aarch64", "arm64"}, "arm64": {"aarch64", "arm64"},
                 "riscv64": {"riscv64"}}


def dynamic_executable(path: pathlib.Path) -> bool:
    with path.open("rb") as source:
        if source.read(4) != b"\x7fELF":
            return False
    return "Requesting program interpreter:" in command("readelf", "-l", str(path))


def stage(recipe: pathlib.Path, output_recipe: pathlib.Path, closure_root: pathlib.Path,
          contexts: dict[str, pathlib.Path]) -> bool:
    lines = recipe.read_text(encoding="utf-8").splitlines(keepends=True)
    stages = [(index, FROM.match(line)) for index, line in enumerate(lines) if FROM.match(line)]
    # Only a single FROM scratch stage lacks a base image's loader and libraries.
    if len(stages) != 1 or stages[0][1].group(1) != "scratch":
        return False
    architecture = stages[0][1].group(2) or ""
    if platform.machine().lower() not in ARCHITECTURES.get(architecture, set()):
        return False

    binaries: list[pathlib.Path] = []
    for line in lines:
        match = COPY.match(line)
        if not match or match.group(1) not in contexts:
            continue
        source = contexts[match.group(1)] / match.group(2)
        if source.is_file() and dynamic_executable(source):
            binaries.append(source.resolve(strict=True))
    if not binaries:
        return False

    for binary in binaries:
        for dependency in dependencies(binary):
            relative = pathlib.Path(str(dependency).lstrip("/"))
            if not relative.parts or ".." in relative.parts:
                raise RuntimeError(f"unsafe runtime dependency path: {dependency}")
            copy_regular(dependency, closure_root / relative)
            # Keep the ELF record's spelling and the merged-/usr real directory.
            resolved_directory = dependency.parent.resolve(strict=True)
            if resolved_directory != dependency.parent:
                copy_regular(dependency, closure_root / resolved_directory.relative_to("/") / dependency.name)

    index = stages[0][0]
    lines.insert(index + 1, f"COPY {{{CONTEXT_NAME}}} * /\n")
    output_recipe.write_text("".join(lines), encoding="utf-8")
    return True


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--recipe", required=True)
    parser.add_argument("--output-recipe", required=True)
    parser.add_argument("--closure-root", required=True)
    parser.add_argument("--context", action="append", default=[])
    args = parser.parse_args()

    contexts: dict[str, pathlib.Path] = {}
    for context in args.context:
        name, separator, directory = context.partition("=")
        if not separator or not name:
            raise RuntimeError(f"invalid context: {context}")
        contexts[name] = pathlib.Path(directory)
    if CONTEXT_NAME in contexts:
        raise RuntimeError(f"context name {CONTEXT_NAME} is reserved for the staged runtime closure")

    closure_root = pathlib.Path(args.closure_root)
    if closure_root.exists():
        raise RuntimeError(f"runtime closure root already exists: {closure_root}")
    closure_root.mkdir(parents=True)
    if stage(pathlib.Path(args.recipe), pathlib.Path(args.output_recipe), closure_root, contexts):
        print(f"{CONTEXT_NAME}={closure_root}")
    else:
        closure_root.rmdir()


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"FAIL: stage scratch runtime closure: {error}", file=sys.stderr)
        sys.exit(1)
