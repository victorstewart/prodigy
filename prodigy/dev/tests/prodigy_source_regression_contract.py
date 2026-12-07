#!/usr/bin/env python3
"""Source regression contracts for bugs that are cheapest to pin at the source level.

Integers must not reach a raw `{}` format placeholder.

Basics' compile-time `String::snprintf` copies the bytes of an integer passed
to `{}` verbatim, so `"errno={}"` renders as `errno=\\x02\\0\\0\\0`. Text that
people or other programs read must use `{itoa}`, and 128-bit identities
`{itoh}`. Keys and digest inputs are text too: raw integer bytes can contain
NUL, which truncates any tag later read back through `c_str()`, and they
silently change meaning when a field's width changes.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
SCANNED_DIRECTORIES = ("prodigy", "switchboard")
EXCLUDED_PARTS = ("/dev/tests/", "/.run/")

CALL = re.compile(r'(?:snprintf|snprintf_add|append_snprintf)<"((?:[^"\\]|\\.)*)"_ctv>\(')
TOKEN = re.compile(r'\{itoa\}|\{itoh\}|\{dtoa:\d+\}|\{\}')
INTEGRAL_CAST = r'(?:u?int(?:8|16|32|64|128)_t|unsigned|int|long|size_t|ssize_t|pid_t|uid_t|gid_t)'
INTEGRAL_ARGUMENT = re.compile(
    r'^(?:'
    r'errno|\w*Errno'
    r'|' + INTEGRAL_CAST + r'\(.*\)'
    r'|static_cast<' + INTEGRAL_CAST + r'>\(.*\)'
    r'|sizeof\(.*\)'
    r'|[-+]?\d+[uUlL]*'
    r'|.*\.size\(\)'
    r'|(?:[\w.\->]+(?:\.|->))?(?:exitCode|signal|argc|ifidx)'
    r'|(?:[\w.\->]+(?:\.|->))?\w*(?:Errno|Bytes|Count|Index|index|Code|Pid|pid|Generation|generation)'
    r'|.*\s[-+*/%]\s*\d+'
    r')$')


def split_arguments(text, start):
    depth = 0
    arguments = []
    current = ""
    quote = None
    index = start
    while index < len(text):
        character = text[index]
        if quote:
            current += character
            if character == "\\":
                current += text[index + 1]
                index += 2
                continue
            if character == quote:
                quote = None
        elif character in "\"'":
            quote = character
            current += character
        elif character in "([{":
            depth += 1
            current += character
        elif character in ")]}":
            if depth == 0:
                if current.strip():
                    arguments.append(current.strip())
                return arguments
            depth -= 1
            current += character
        elif character == "," and depth == 0:
            arguments.append(current.strip())
            current = ""
        else:
            current += character
        index += 1
    return None


def raw_integer_format_findings(text, label="<text>"):
    findings = []
    for match in CALL.finditer(text):
        tokens = TOKEN.findall(match.group(1))
        arguments = split_arguments(text, match.end())
        if arguments is None or len(arguments) != len(tokens):
            continue
        line_number = text.count("\n", 0, match.start()) + 1
        for token, argument in zip(tokens, arguments):
            if token == "{}" and not argument.startswith("String(") and INTEGRAL_ARGUMENT.match(argument):
                findings.append(f"{label}:{line_number}: '{{}}' formats integral argument '{argument}' as raw bytes; use {{itoa}}")
    return findings


def scanned_sources():
    for directory in SCANNED_DIRECTORIES:
        for path in sorted((ROOT / directory).rglob("*")):
            if path.suffix not in (".h", ".cpp"):
                continue
            text_path = "/" + str(path.relative_to(ROOT))
            if any(part in text_path for part in EXCLUDED_PARTS):
                continue
            yield path


class SnprintfIntegerFormatContract(unittest.TestCase):
    def test_scanner_rejects_raw_integer_placeholders(self):
        bad = 'failure.snprintf<"open failed errno={}({})"_ctv>(errno, String(strerror(errno)));\n'
        self.assertEqual(len(raw_integer_format_findings(bad)), 1)
        for sample in (
            'summary.snprintf<"exited with code {}"_ctv>(termination.exitCode);',
            'key.snprintf<"InstanceId.{}"_ctv>(index + 1);',
            'failure.snprintf<"size {} > {}"_ctv>(uint64_t(stat.st_size), maxLaunchMetadataBytes);',
            'failure->snprintf<"frame {}"_ctv>(unsigned(responseCode));',
        ):
            self.assertTrue(raw_integer_format_findings(sample), sample)

    def test_scanner_accepts_decimal_and_string_placeholders(self):
        for sample in (
            'failure.snprintf<"open failed errno={itoa}({})"_ctv>(errno, String(strerror(errno)));',
            'failure.snprintf<"path {} missing"_ctv>(path);',
        ):
            self.assertEqual(raw_integer_format_findings(sample), [], sample)

    def test_scanner_rejects_raw_key_and_digest_placeholders(self):
        for sample in (
            '// binary key\nkey.snprintf<"membership/grant/{}/{}"_ctv>(grant.membershipUUID, uint32_t(grant.memberID));',
            'counters.snprintf<"{}:{}"_ctv>(before.sourceConnections, before.generation);',
            'indexText.snprintf<"{}"_ctv>(credentialIndex);',
        ):
            self.assertTrue(raw_integer_format_findings(sample), sample)

    def test_sources_never_format_integers_as_raw_bytes(self):
        findings = []
        for path in scanned_sources():
            text = path.read_text(errors="replace")
            findings.extend(raw_integer_format_findings(text, str(path.relative_to(ROOT))))
        self.assertEqual(findings, [], "\n".join(findings))


class BrainStateHandoffContract(unittest.TestCase):
    def test_brain_restores_only_an_explicit_versioned_state_descriptor(self):
        brain = (ROOT / "prodigy/brain/brain.h").read_text()
        begin = brain.index("Fast-restore brain state from memfd")
        block = brain[begin:begin + 2000]
        self.assertNotIn("fcntl(4", block, "Brain must not adopt an arbitrary inherited fd 4")
        self.assertIn('getenv("PRODIGY_BRAIN_STATE_FD")', block)
        self.assertIn("header.version == ProdigyBinaryVersion", block)


class BootStateArgumentContract(unittest.TestCase):
    INLINE_BOOT_JSON = re.compile(r'--boot-json=(?:"_ctv|\$\{)')

    def test_no_launcher_passes_boot_state_in_process_arguments(self):
        # Boot state carries bootstrap SSH keys; /proc/<pid>/cmdline is world-readable.
        findings = []
        for directory in SCANNED_DIRECTORIES:
            for path in sorted((ROOT / directory).rglob("*")):
                if path.suffix not in (".h", ".cpp", ".sh", ".py") or path == Path(__file__).resolve():
                    continue
                for line_number, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
                    if self.INLINE_BOOT_JSON.search(line):
                        findings.append(f"{path.relative_to(ROOT)}:{line_number}: {line.strip()}")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_scanner_rejects_inline_boot_json(self):
        for sample in (
            'persistCommand.append(" --persist-only --reset-brain-snapshot --boot-json="_ctv);',
            '/root/prodigy/prodigy --isolated "--boot-json=${boot_json}"',
        ):
            self.assertTrue(self.INLINE_BOOT_JSON.search(sample), sample)
        self.assertIsNone(self.INLINE_BOOT_JSON.search('" --boot-json-path="_ctv'))


if __name__ == "__main__":
    unittest.main()
