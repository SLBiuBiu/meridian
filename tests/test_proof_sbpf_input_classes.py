"""Empty-data / zero-account trace leg
(proof/sbpf_input_classes.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the signed-empty and
zero-account executions, their checkpoint chunks and
the differential ring from it, compare them against
the checked-in receipt, and kernel-check every chunk
decide (fast-layer execution, exact end state and
packed pc-trace segment) when a Lean toolchain is
present.
"""
import hashlib
import itertools
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_input_classes as ic  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-input-classes-2026-12-26.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0, syscalls)
    "signed-empty": (14202, 6, True, None, 0,
                     {"sol_log_": 2}),
    "zero-accounts-valid": (2036, 1, True, None, 0,
                            {"sol_log_": 1}),
    "zero-accounts-invalid": (1001, 1, False,
                              mb.INVALID_DATA, 3 << 32,
                              {"sol_log_": 1}),
}


def load_receipt():
    return json.loads(RECEIPT.read_text())


class InputClassCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"], mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 8)
        self.assertTrue(all(
            c["ok"] for c in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 6)
        self.assertTrue(all(m["rejected"] for m in mutants))
        self.assertEqual(
            {(m["case"], m["tamper"]) for m in mutants},
            {(label, tamper) for label in EXPECTED
             for tamper in ("packed", "r0")})
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertTrue(r["dst_bound"]["bound_holds"])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("InvalidInstructionData", summary)
        self.assertIn("zero-accounts-valid", summary)

    def test_cases_rederive_and_agree_with_model(self):
        r = load_receipt()
        elf = ic.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        self.assertEqual(ss.dst_bound(elf), r["dst_bound"])
        cases = ic.input_class_cases(elf)
        self.assertEqual([ss._public_case(c) for c in cases],
                         r["cases"])
        for case in cases:
            steps, chunks, ok, kind, r0, syscalls = \
                EXPECTED[case["label"]]
            interp = case["interpreter"]
            self.assertTrue(case["agree"], case["label"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(interp["ok"], ok)
            self.assertEqual(interp["error_kind"], kind)
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["syscalls"], syscalls)
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertLess(interp["pc_max"], ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
            for line in interp["log_bytes"]:
                self.assertTrue(all(b < 128 for b in line))
        by_label = {c["label"]: c for c in cases}
        # Empty data is accepted and logged as length 0.
        self.assertEqual(
            by_label["signed-empty"]["interpreter"]["logs"][1],
            'Memo (len 0): ""')
        # Zero accounts: no "Signed by" line either way,
        # and the serialized input is 50 bytes.
        for label in ("zero-accounts-valid",
                      "zero-accounts-invalid"):
            case = by_label[label]
            self.assertEqual(case["input_len"], 50)
            self.assertEqual(
                len(case["interpreter"]["logs"]), 1)
            self.assertNotIn(
                "Signed by",
                case["interpreter"]["logs"][0])
        # Same empty account list, same length: only the
        # memo bytes move.
        valid = by_label["zero-accounts-valid"]
        invalid = by_label["zero-accounts-invalid"]
        self.assertEqual(valid["input_len"],
                         invalid["input_len"])
        self.assertEqual(valid["input_diff_offsets_vs_pair"],
                         [16, 17])

    def test_chunks_chain_and_pack(self):
        elf = ic.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(b"".join(ss.pages_of(loaded["text"])),
                         loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in ic.input_class_cases(elf):
            self.assertEqual(
                b"".join(ss.pages_of(case["_buf"])),
                case["_buf"])
            chunks = case["chunks"]
            self.assertEqual(
                sum(c["steps"] for c in chunks),
                case["interpreter"]["steps"])
            init = chunks[0]["init"]
            self.assertEqual(init["pc"], whole["entry_pc"])
            self.assertEqual(init["stack"], [])
            self.assertEqual(init["writes"], [])
            self.assertEqual(init["logs"], [])
            self.assertEqual(init["return_data"], [])
            self.assertEqual(len(init["regs"]), 11)

            def byte_map(entries):
                out = {}
                for addr, _size, data in reversed(entries):
                    for i, b in enumerate(data):
                        out[addr + i] = b
                return out

            for prev, nxt in itertools.pairwise(chunks):
                self.assertFalse(prev["end"]["halted"])
                self.assertEqual(
                    {k: prev["end"][k] for k in (
                        "pc", "regs", "stack",
                        "logs", "return_data")},
                    {k: nxt["init"][k] for k in (
                        "pc", "regs", "stack",
                        "logs", "return_data")})
                self.assertEqual(
                    byte_map(prev["end"]["writes"]),
                    byte_map(nxt["init"]["writes"]))
                compact = nxt["init"]["writes"]
                self.assertEqual(
                    compact, ss.compact_writes(
                        [[addr, data] for addr, _size, data
                         in reversed(prev["end"]["writes"])]))
            last = chunks[-1]["end"]
            self.assertTrue(last["halted"])
            self.assertEqual(last["r0"],
                             case["interpreter"]["r0"])
            self.assertEqual(last["stack"], [])
            self.assertEqual(
                last["logs"],
                case["interpreter"]["log_bytes"])
            packed, length = 0, 0
            for chunk in chunks:
                segment = case["interpreter"]["trace"][
                    chunk["start_step"]:
                    chunk["start_step"] + chunk["steps"]]
                self.assertEqual(
                    int(chunk["packed_segment_hex"], 16),
                    ss.pack_trace(segment))
                packed += (ss.TRACE_BASE ** length) * int(
                    chunk["packed_segment_hex"], 16)
                length += chunk["steps"]
            self.assertEqual(
                packed,
                int(case["interpreter"]
                    ["packed_trace_hex"], 16))

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = ic.FIXTURE.read_bytes()
        diffs = ic.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        # Signer check runs before the UTF-8 check.
        self.assertEqual(
            by_label["unsigned-invalid"]["interpreter"]
            ["error_kind"], mb.MISSING_SIGNATURE)
        # A second account that does not sign fails the
        # whole instruction, after logging the signer.
        two = by_label["two-accounts-one-signer"]
        self.assertEqual(two["interpreter"]["error_kind"],
                         mb.MISSING_SIGNATURE)
        self.assertEqual(
            len(two["interpreter"]["logs"]), 1)
        self.assertTrue(
            by_label["zero-accounts-empty"]["interpreter"]
            ["ok"])
        self.assertIn(
            "from byte 2",
            by_label["zero-accounts-invalid-late"]
            ["interpreter"]["logs"][0])


class LeanKernel(unittest.TestCase):
    def test_input_class_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ic.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ic.input_class_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 8)
        self.assertEqual(len(result["mutants"]), 6)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]),
            result["mutants"])

    def test_theorem_axioms_standard_only(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            ss.SBPF_AXIOM_THEOREMS)
        self.assertTrue(audit["checked"], audit)
        self.assertTrue(audit["standard_only"], audit)
        self.assertNotIn("sorryAx", audit["axioms_seen"])


if __name__ == "__main__":
    unittest.main()
