"""Entrypoint-slice checker leg (proof/sbpf_slice.py).

No network: the checked-in slice receipt carries the 512
relocated entrypoint slots of the pinned Memo ELF as hex;
these tests re-derive the decode and mutation counts from
those bytes, pin the Python decode mirror on synthetic slots,
and kernel-check the generated Lean fragment (Sbpf.lean plus
slice literals) when a Lean toolchain is present.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_slice  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-slice-2026-12-26.json")


def load_receipt():
    return json.loads(RECEIPT.read_text())


class DecodeMirror(unittest.TestCase):
    def test_field_exact_shapes(self):
        # mov64 r2, r1
        self.assertEqual(
            sbpf_slice.decode_slot(sbpf.encode(0xBF, 2, 1, 0, 0)),
            {"kind": "alu", "wide": True, "code": 11, "dst": 2,
             "src": 1, "imm": 0, "use_reg": True})
        # add64 r1, -48
        self.assertEqual(
            sbpf_slice.decode_slot(sbpf.encode(0x07, 1, 0, 0, -48)),
            {"kind": "alu", "wide": True, "code": 0, "dst": 1,
             "src": 0, "imm": -48, "use_reg": False})
        # jeq r1, 0, +3
        self.assertEqual(
            sbpf_slice.decode_slot(sbpf.encode(0x15, 1, 0, 3, 0)),
            {"kind": "jump", "code": 1, "dst": 1, "src": 0,
             "imm": 0, "off": 3, "use_reg": False})
        # ldxdw r6, [r10-48] / stxdw [r10-56], r1
        self.assertEqual(
            sbpf_slice.decode_slot(
                sbpf.encode(0x79, 6, 10, -48, 0)),
            {"kind": "load", "size": 8, "dst": 6, "src": 10,
             "off": -48})
        self.assertEqual(
            sbpf_slice.decode_slot(
                sbpf.encode(0x7B, 10, 1, -56, 0)),
            {"kind": "storeReg", "size": 8, "dst": 10, "src": 1,
             "off": -56})
        # ldxw is 4 bytes, ldxh 2, ldxb 1
        for op, size in ((0x61, 4), (0x69, 2), (0x71, 1)):
            self.assertEqual(
                sbpf_slice.decode_slot(
                    sbpf.encode(op, 1, 2, 0, 0))["size"], size)

    def test_lddw_consumes_second_slot(self):
        slots = [sbpf.encode(0x18, 1, 0, 0, 0x12345678),
                 sbpf.encode(0, 0, 0, 0, 0x1000),
                 sbpf.encode(0x95)]
        decoded = sbpf_slice.decode_slots(slots)
        self.assertEqual(decoded, [
            {"kind": "lddw", "dst": 1,
             "imm64": 0x1000_12345678},
            {"kind": "exit"}])

    def test_endian_and_zero_opcode_unsupported(self):
        for op in (0xD4, 0xDC, 0x00):
            self.assertEqual(
                sbpf_slice.decode_slot(sbpf.encode(op, 1, 0, 0, 32)),
                {"kind": "unsupported", "op": op})


class CheckedInReceipt(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertTrue(
            r["axiom_audit"]["sbpf"]["standard_only"])
        self.assertTrue(
            r["axiom_audit"]["memo"]["standard_only"])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("MissingRequiredSignature", summary)

    def test_slice_bytes_rederive_decode_and_mutations(self):
        r = load_receipt()
        s = r["slice"]
        slots = [bytes.fromhex(h) for h in s["slots_hex"]]
        self.assertEqual(len(slots), s["length"])
        self.assertTrue(all(len(slot) == 8 for slot in slots))
        decoded = sbpf_slice.decode_slots(slots)
        self.assertEqual(decoded, s["decoded"])
        self.assertEqual(len(decoded), s["instruction_starts"])
        self.assertEqual(s["unsupported_starts"], 0)
        self.assertEqual(
            sbpf_slice.mutation_check(slots), r["mutations"])
        m = r["mutations"]
        self.assertEqual(
            m["opcode_mutants_to_0xd4_rejected"],
            m["instruction_starts"])

    def test_entrypoint_prefix_expectation(self):
        s = load_receipt()["slice"]
        prefix = s["prefix"]
        self.assertIsNotNone(prefix)
        self.assertEqual(prefix["steps"], 4)
        self.assertEqual(prefix["return_pc"], s["entry_pc"] + 4)
        self.assertEqual(prefix["call_depth"], 1)
        # First decoded instruction is mov64 r2, r1.
        self.assertEqual(s["decoded"][0]["kind"], "alu")
        self.assertEqual(s["decoded"][0]["code"], 11)
        self.assertEqual(s["decoded"][0]["dst"], 2)
        self.assertEqual(s["decoded"][0]["src"], 1)


class LeanKernel(unittest.TestCase):
    def test_no_escapes(self):
        # Escape scan only; kernel checks are the tests below
        # (audit_lean would re-run the kernel on both files).
        import re
        for name in ("Sbpf.lean", "Memo.lean"):
            text = (ROOT / "proof" / name).read_text()
            text = re.sub(r"/-.*?-/", "", text, flags=re.S)
            text = re.sub(r"--.*", "", text)
            for word in proofseat.ESCAPES:
                self.assertIsNone(
                    re.search(rf"\b{word}\b", text),
                    f"{word} in {name}")

    def test_slice_fragment_kernel_decides(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        r = load_receipt()
        result = sbpf_slice.kernel_check_slice(r["slice"])
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result.get("stderr_tail"))

    def test_new_theorem_axioms_standard_only(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        sbpf_audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            sbpf_slice.SBPF_AXIOM_THEOREMS)
        self.assertTrue(sbpf_audit["checked"], sbpf_audit)
        self.assertTrue(sbpf_audit["standard_only"], sbpf_audit)
        self.assertNotIn("sorryAx", sbpf_audit["axioms_seen"])
        memo_audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Memo.lean", "MeridianMemo",
            sbpf_slice.MEMO_AXIOM_THEOREMS)
        self.assertTrue(memo_audit["checked"], memo_audit)
        self.assertTrue(memo_audit["standard_only"], memo_audit)
        self.assertNotIn("sorryAx", memo_audit["axioms_seen"])


if __name__ == "__main__":
    unittest.main()
