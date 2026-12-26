"""Whole-text + unsigned-trace leg (proof/sbpf_whole_text.py).

No network: the pinned Memo ELF is the checked-in fixture;
these tests re-derive the whole-text decode, mutation counts,
unsigned-case trace and differentials from it, compare them
against the checked-in receipt, and kernel-check the
generated Lean fragment (packed whole text, traceFuel and
replay agreement, mutants) when a Lean toolchain is present.
"""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-whole-text-2026-12-26.json")


def load_receipt():
    return json.loads(RECEIPT.read_text())


class WholeText(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"], mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertTrue(r["axiom_audit"]["standard_only"])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("MissingRequiredSignature", summary)

    def test_whole_text_rederives_from_fixture(self):
        r = load_receipt()
        elf = wt.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        whole = wt.whole_text(elf)
        self.assertEqual(wt._public(whole), r["whole_text"])
        self.assertEqual(whole["unsupported_starts"], 0)
        self.assertEqual(
            sum(whole["kind_counts"]),
            whole["instruction_starts"])
        self.assertEqual(
            sbpf_slice.mutation_check(whole["_slots"]),
            r["mutations"])
        m = r["mutations"]
        self.assertEqual(
            m["opcode_mutants_to_0xd4_rejected"],
            m["instruction_starts"])

    def test_packed_literal_round_trips(self):
        data = bytes(range(256)) * 3
        packed = int(wt.packed_literal(data), 16)
        self.assertEqual(
            packed.to_bytes(len(data), "little"), data)
        # Byte at offset i is the packedByte definition:
        # shift right by 8*i, take the low byte.
        for i in (0, 1, 255, 767):
            self.assertEqual((packed >> (8 * i)) % 256,
                             data[i])


class UnsignedCase(unittest.TestCase):
    def test_trace_rederives_and_agrees_with_model(self):
        r = load_receipt()
        elf = wt.FIXTURE.read_bytes()
        case = wt.unsigned_case(elf)
        self.assertEqual(wt._public(case), r["case"])
        self.assertTrue(case["agree"])
        interp = case["interpreter"]
        self.assertEqual(interp["error_kind"],
                         mb.MISSING_SIGNATURE)
        self.assertEqual(interp["r0"], 8 << 32)
        self.assertEqual(interp["logs"], [])
        self.assertEqual(interp["syscalls"], {})
        self.assertEqual(len(interp["trace"]),
                         interp["steps"])
        self.assertEqual(interp["trace"][0],
                         r["whole_text"]["entry_pc"])

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = wt.FIXTURE.read_bytes()
        case = wt.unsigned_case(elf)
        diffs = wt.differentials(elf, case)
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        signer = by_label["signer-flag-flipped"]
        self.assertTrue(signer["ok"])
        self.assertEqual(signer["input_diff_offsets"], [9])
        for label in ("unsigned-invalid-data",
                      "unsigned-empty-data"):
            row = by_label[label]
            self.assertEqual(row["error_kind"],
                             mb.MISSING_SIGNATURE)
            self.assertTrue(row["trace_unchanged"])
        call = by_label["entrypoint-call-imm-plus-one"]
        self.assertEqual(call["fault"],
                         "fault:unmapped-read:0x0+8")


class LeanKernel(unittest.TestCase):
    def test_no_escapes(self):
        import re
        text = (ROOT / "proof" / "Sbpf.lean").read_text()
        text = re.sub(r"/-.*?-/", "", text, flags=re.S)
        text = re.sub(r"--.*", "", text)
        for word in proofseat.ESCAPES:
            self.assertIsNone(
                re.search(rf"\b{word}\b", text),
                f"{word} in Sbpf.lean")

    def test_whole_text_fragment_kernel_decides(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = wt.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        case = wt.unsigned_case(elf)
        diffs = wt.differentials(elf, case)
        result = wt.kernel_check(elf, whole, case, diffs)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result.get("stderr_tail"))

    def test_new_theorem_axioms_standard_only(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            wt.SBPF_AXIOM_THEOREMS)
        self.assertTrue(audit["checked"], audit)
        self.assertTrue(audit["standard_only"], audit)
        self.assertNotIn("sorryAx", audit["axioms_seen"])


if __name__ == "__main__":
    unittest.main()
