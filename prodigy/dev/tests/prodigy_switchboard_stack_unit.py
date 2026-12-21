"""Check clang's direct BPF frame offsets and cumulative call depth without loading BPF."""

import re
import subprocess
import sys


def check(path):
    dump = subprocess.check_output(["llvm-objdump", "-d", path], text=True)
    functions = {}
    starts = {}
    for line in dump.splitlines():
        if match := re.match(r"Disassembly of section (.*):", line):
            section = match[1]
        if match := re.match(r"([0-9a-f]+) <([^>]+)>:", line):
            name = match[2]
            if section == ".text":
                starts[int(match[1], 16) // 8] = name
            functions[name] = [0, set()]
        if match := re.search(r"r10 - (0x[0-9a-f]+|[0-9]+)", line):
            functions[name][0] = max(functions[name][0], int(match[1], 0))
        # BPF_PSEUDO_CALL uses a section relocation in program sections
        # and a PC-relative displacement for calls within .text.
        if match := re.search(r"^\s*(\d+):\s+85 10 .*\bcall ([-+0-9a-fx]+)", line):
            base = int(match[1]) if section == ".text" else 0
            functions[name][1].add(base + 1 + int(match[2], 0))

    def depth(name):
        size, calls = functions[name]
        frame = (max(1, size) + 31) // 32 * 32
        nested, chain = max((depth(starts[pc]) for pc in calls), default=(0, []))
        return frame + nested, [name] + chain

    programs = functions.keys() & {"ct_egress", "ct_ingress", "host_ingress", "host_egress"}
    if not programs:
        raise ValueError(f"{path}: no Switchboard router")
    for name in programs:
        size, chain = depth(name)
        print(path, size, " -> ".join(chain))
        if not functions[name][0] or not functions[name][1] or size > 512:
            raise ValueError(f"{name}: missing stack evidence or over budget")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Pass compiled router objects to check")
    for path in sys.argv[1:]:
        check(path)
