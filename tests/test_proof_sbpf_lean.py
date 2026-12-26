"""Lean sBPF v0 core semantics leg (proof/Sbpf.lean).

No network and no LiteSVM: the checked-in semantics receipt
pins the executed-opcode census and trace replay from the live
run; these tests pin the decode mirror, the escape/axiom
audit, and that the interpreter agrees with the Lean file's
kernel-decide step examples on the same program shapes.
"""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_trace  # noqa: E402


class DecodeMirror(unittest.TestCase):
    def test_executed_shapes_decode_inside_subset(self):
        # Opcode bytes from the curated Memo path census.
        for op, kind in [
                (0x07, "alu"), (0x0F, "alu"), (0x87, "alu"),
                (0xBF, "alu"), (0xC7, "alu"), (0x05, "jump"),
                (0x15, "jump"), (0x1D, "jump"), (0x61, "load"),
                (0x79, "load"), (0x63, "storeReg"),
                (0x7B, "storeReg"), (0x18, "lddw"),
                (0x85, "callImm"), (0x8D, "callx"),
                (0x95, "exit")]:
            self.assertEqual(sbpf_trace.lean_decode_kind(op),
                             kind, hex(op))

    def test_endian_is_unsupported_by_name(self):
        self.assertEqual(sbpf_trace.lean_decode_kind(0xD4),
                         "unsupported")
        self.assertEqual(sbpf_trace.lean_decode_kind(0xDC),
                         "unsupported")


class CheckedInReceipt(unittest.TestCase):
    def test_semantics_receipt_shape(self):
        path = (ROOT / "proof" / "bridge-receipts"
                / "sbpf-semantics-2026-12-26.json")
        r = json.loads(path.read_text())
        self.assertTrue(r["elf_pin_matches"])
        self.assertTrue(r["not_an_audit"])
        census = r["executed_census"]
        self.assertEqual(census["unsupported_executed"], [])
        self.assertGreaterEqual(
            len(census["executed_opcodes"]), 40)
        self.assertEqual(census["syscalls_hit"],
                         {"sol_log_": 46})
        self.assertTrue(census["all_traces_replay_identical"])
        self.assertTrue(census["all_tampered_rejected"])
        self.assertTrue(r["proved"])
        self.assertTrue(all("semantics model" in p
                            for p in r["proved"]))
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["axiom_audit"]["standard_only"])
        summary = path.with_suffix(".md")
        self.assertIn("not proved", summary.read_text())


class LeanAudit(unittest.TestCase):
    def test_no_escapes_and_kernel_when_present(self):
        audit = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(audit["escapes"], [])
        if audit["kernel"]["checked"]:
            self.assertTrue(audit["kernel"]["ok"],
                            audit["kernel"].get("stderr"))

    def test_axiom_footprint_standard_only(self):
        audit = sbpf_trace.axiom_audit()
        if not audit["checked"]:
            self.skipTest(audit.get("reason", "no lean"))
        self.assertTrue(audit["standard_only"], audit)
        self.assertNotIn("sorryAx", audit["axioms_seen"])


class InterpreterAgreesWithLeanExamples(unittest.TestCase):
    """The Sbpf.lean decide examples, run through the Python
    interpreter on the same instruction shapes."""

    def run_text(self, insns):
        text = b"".join(insns)
        elf = sbpf.make_elf(text)
        return sbpf.run_program(elf, b"\0" * 64)

    def test_mov_add_exit_42(self):
        out = self.run_text([
            sbpf.encode(0xB7, 0, 0, 0, 41),   # mov64 r0, 41
            sbpf.encode(0x07, 0, 0, 0, 1),    # add64 r0, 1
            sbpf.encode(0x95)])
        self.assertEqual(out["halt"], "exit")
        self.assertEqual(out["r0"], 42)

    def test_taken_jump_skips_mov(self):
        out = self.run_text([
            sbpf.encode(0x15, 0, 0, 1, 0),    # jeq r0, 0, +1
            sbpf.encode(0xB7, 0, 0, 0, 9),
            sbpf.encode(0x95)])
        self.assertEqual(out["r0"], 0)

    def test_internal_call_restores_r6(self):
        out = self.run_text([
            sbpf.encode(0xB7, 6, 0, 0, 7),    # mov64 r6, 7
            sbpf.encode(0x85, 0, 0, 0, 2),    # call +2
            sbpf.encode(0x95),
            sbpf.encode(0xB7, 6, 0, 0, 9),
            sbpf.encode(0x95)])
        self.assertEqual(out["halt"], "exit")
        self.assertEqual(out["regs"][6], 7)


if __name__ == "__main__":
    unittest.main()
