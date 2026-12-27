"""Check BPF frame offsets and cumulative call depth in compiled objects, without loading BPF.

The verifier charges a frame its lowest stack byte, whether an instruction
names it as r10 - N or reaches it through a pointer derived from r10, rounds
every frame up to 32 bytes, and refuses a call chain above 512.
"""

import re
import subprocess
import sys

PROGRAMS = {"bal_ingress", "host_ingress", "host_egress", "ct_ingress", "ct_egress", "ct_link_ingress"}
LIMIT = 512


def frame_bytes(lines):
    """The deepest stack byte a function's instructions touch or take the address of."""
    deepest = 0
    derived = {}  # register -> offset from r10
    for text in lines:
        for register, sign, offset in re.findall(r"\((r\d+) ([-+]) (0x[0-9a-f]+|\d+)\)", text):
            base = 0 if register == "r10" else derived.get(register)
            if base is not None:
                deepest = max(deepest, -(base + int(offset, 0) * (-1 if sign == "-" else 1)))
        if re.match(r"(call|callx)\b", text):
            derived = {r: v for r, v in derived.items() if r not in {"r0", "r1", "r2", "r3", "r4", "r5"}}
        elif match := re.match(r"(r\d+) = (r\d+)$", text):
            source = 0 if match[2] == "r10" else derived.get(match[2])
            derived.pop(match[1], None)
            if source is not None:
                derived[match[1]] = source
        elif (match := re.match(r"(r\d+) \+= (-?(?:0x[0-9a-f]+|\d+))$", text)) and match[1] in derived:
            derived[match[1]] += int(match[2], 0)
            deepest = max(deepest, -derived[match[1]])
        elif match := re.match(r"[rw](\d+) \S*=", text):
            derived.pop("r" + match[1], None)
    return deepest


def measure(dump):
    """Total stack and call chain of every Switchboard program in a disassembly."""
    bodies, calls, starts, section, name, pending = {}, {}, {}, None, None, None
    for line in dump.splitlines():
        if match := re.match(r"Disassembly of section (.*):", line):
            section = match[1]
        elif match := re.match(r"([0-9a-f]+) <([^>]+)>:", line):
            name = match[2]
            if section == ".text":
                starts[int(match[1], 16) // 8] = name
            bodies[name], calls[name] = [], set()
        elif match := re.match(r"\s*(\d+):\s+((?:[0-9a-f]{2}\s){8})\s*(.*?)\s*(?:<.*>)?$", line):
            bodies[name].append(match[3])
            # BPF_PSEUDO_CALL uses a section relocation in program sections
            # and a PC-relative displacement for calls within .text.
            if match[2].startswith("85 10 "):
                displacement = int(re.match(r"call ([-+0-9a-fx]+)", match[3])[1], 0)
                pending = (int(match[1]) if section == ".text" else 0) + 1 + displacement
                calls[name].add(pending)
        elif match := re.match(r"\s*[0-9a-f]+:\s+R_BPF_64_32\s+(\S+)$", line):
            # A subprogram that is not static is named by its relocation, and
            # the displacement says nothing.
            if match[1] != ".text":
                calls[name].discard(pending)
                calls[name].add(match[1])

    def depth(function):
        frame = (max(1, frame_bytes(bodies[function])) + 31) // 32 * 32
        nested, chain = max((depth(starts.get(callee, callee)) for callee in calls[function]), default=(0, []))
        return frame + nested, [f"{function}:{frame}"] + chain

    programs = sorted(bodies.keys() & PROGRAMS)
    if not programs:
        raise ValueError("no Switchboard router")
    for program in programs:
        if not frame_bytes(bodies[program]):
            raise ValueError(f"{program}: missing stack evidence")
    return {program: depth(program) for program in programs}


# A 16-byte key the program only passes by address below its 8 stored bytes, in
# a caller and a callee. Counting stores alone reports 32 + 32.
SELF_TEST = """
Disassembly of section .text:

0000000000000000 <helper>:
       0:\tbf a7 00 00 00 00 00 00\tr7 = r10
       1:\t07 07 00 00 00 fe ff ff\tr7 += -0x200
       2:\t63 07 08 00 00 00 00 00\t*(u32 *)(r7 + 0x8) = w0
       3:\t95 00 00 00 00 00 00 00\texit

Disassembly of section tcx/ingress:

0000000000000000 <host_ingress>:
       0:\t7b 1a f8 ff 00 00 00 00\t*(u64 *)(r10 - 0x8) = r1
       1:\tbf a2 00 00 00 00 00 00\tr2 = r10
       2:\t07 02 00 00 e8 ff ff ff\tr2 += -0x18
       3:\t85 10 00 00 ff ff ff ff\tcall -0x1
       4:\t95 00 00 00 00 00 00 00\texit
"""


# The same call to a subprogram that is not static.
GLOBAL_SELF_TEST = SELF_TEST.replace("\tcall -0x1\n", "\tcall -0x1\n\t\t0000000000000018:  R_BPF_64_32\thelper\n")


def main(paths):
    if measure(SELF_TEST)["host_ingress"][0] != 32 + 512:
        raise ValueError("address-taken stack slots are not counted")
    if measure(GLOBAL_SELF_TEST)["host_ingress"][0] != 32 + 512:
        raise ValueError("a global subprogram is not followed")
    failed = False
    for path in paths:
        dump = subprocess.check_output(["llvm-objdump", "-dr", path], text=True)
        for program, (size, chain) in measure(dump).items():
            print(path, size, " -> ".join(chain))
            if size > LIMIT:
                failed = True
                print(f"FAIL {program}: {size} bytes of stack, limit {LIMIT}", file=sys.stderr)
    return failed


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Pass compiled router objects to check")
    sys.exit(main(sys.argv[1:]))
