#!/usr/bin/env python3
"""Stateful member retirement names no application.

Application IDs and service numbers are assigned at runtime. The member
retirement path (record, delivery, acknowledgement, relay) decides only from
the retired member's and the recipient's runtime identities, so none of its
bodies may compare an application ID or service against a compiled number or
name a registry entry.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]

# (file, function signature fragment) whose bodies must stay identity-free.
GUARDED = (
    ("prodigy/types.h", "static inline bool prodigyStatefulMemberRetirementValid("),
    ("prodigy/types.h", "static inline bool prodigyStatefulMemberRetirementNoticeValid("),
    ("prodigy/neuron/neuron.h", "const char *relayStatefulMemberRetirement("),
    ("prodigy/neuron/neuron.h", "const char *relayStatefulMemberRetirementAck("),
    ("prodigy/brain/brain.h", "case NeuronTopic::statefulMemberRetired:"),
    ("prodigy/brain/brain.h", "static bool statefulMemberRetirementRecipient("),
    ("prodigy/brain/brain.h", "void driveStatefulMemberRetirements("),
    ("prodigy/brain/brain.h", "void recordStatefulMemberRetirement("),
    ("prodigy/brain/brain.h", "void acknowledgeStatefulMemberRetirement("),
    ("prodigy/brain/containerviews.h", "bool statefulRetirementApplies("),
)

FORBIDDEN = (
    # applicationID == 3, plan.config.applicationID != 4, ... (zero is the
    # "unassigned" sentinel and stays allowed)
    re.compile(r"[Aa]pplicationID\s*[!=]=\s*(?:uint16_t\()?\s*(?!0\b)\d"),
    re.compile(r"(?<![\w.])(?!0\b)\d+\s*[!=]=\s*[\w.>\-]*[Aa]pplicationID"),
    re.compile(r"MeshRegistry::"),
    re.compile(r"generateStatefulService\("),
    re.compile(r"\bservice\s*[!=]=\s*(?!0\b)\d"),
)


def body(text, signature):
    start = text.find(signature)
    if start < 0:
        raise AssertionError(f"guarded function not found: {signature}")
    if text.find(signature, start + 1) >= 0:
        raise AssertionError(f"guarded function is ambiguous: {signature}")
    if signature.startswith("case "):
        # A switch case runs until the next sibling case label.
        end = text.find("\n      case ", start + len(signature))
        return text[start:end]
    brace = text.find("{", start)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise AssertionError(f"unterminated guarded function: {signature}")


def compiled_identities(source):
    return [match.group(0) for pattern in FORBIDDEN for match in pattern.finditer(source)]


class StatefulMemberIdentityContract(unittest.TestCase):
    def test_scanner_rejects_compiled_application_and_service_ids(self):
        for sample in (
            "(value.applicationID == 3 || value.applicationID == 4)",
            "if (plan.config.applicationID != 5) return false;",
            "return 2 == v.applicationID;",
            "id == MeshRegistry::Hot::applicationID",
            "service == 7",
        ):
            self.assertTrue(compiled_identities(sample), sample)

    def test_scanner_accepts_runtime_identity_comparisons(self):
        for sample in (
            "value.applicationID != 0",
            "member->applicationID != record.applicationID",
            "uint16_t(value.deploymentID >> 48) == value.applicationID",
            "container->plan.config.applicationID != notice.applicationID",
        ):
            self.assertEqual(compiled_identities(sample), [], sample)

    def test_retirement_path_names_no_application(self):
        for relative, signature in GUARDED:
            text = (ROOT / relative).read_text()
            with self.subTest(function=signature):
                self.assertEqual(compiled_identities(body(text, signature)), [])

if __name__ == "__main__":
    unittest.main()
