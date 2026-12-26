"""Signer-matrix leg (proof/sbpf_signer_matrix.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three rejecting
signer executions, their checkpoint chunks, the
chunk-boundary overlays of the multi-chunk case and
the differential ring from it, compare them against
the checked-in receipt, and kernel-check every chunk
decide, every boundary overlay decide and the
flipped-byte mutant when a Lean toolchain is present
and MERIDIAN_KERNEL_TESTS=1.
"""
import hashlib
import itertools
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-signer-matrix-2026-12-26.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0, syscalls,
    #         log count)
    "unsigned-valid": (565, 1, False,
                       "MissingRequiredSignature",
                       34359738368, {}, 0),
    "two-accounts-none-sign": (862, 1, False,
                               "MissingRequiredSignature",
                               34359738368, {}, 0),
    "second-signs-first-not": (13489, 6, False,
                               "MissingRequiredSignature",
                               34359738368,
                               {"sol_log_": 1}, 1),
}


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class SignerMatrixCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"], mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        # The unsigned case is a re-decide in the fast
        # layer, not a twelfth distinct input.
        self.assertTrue(any("nine to eleven" in u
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
        overlay = r["kernel_check"]["overlay"]
        self.assertTrue(overlay["ok"])
        self.assertEqual(len(overlay["boundaries"]), 5)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [(b["case"], b["boundary"])
             for b in overlay["boundaries"]],
            [("second-signs-first-not", i)
             for i in range(5)])
        self.assertEqual(len(overlay["mutants"]), 1)
        self.assertTrue(overlay["mutants"][0]["rejected"])
        self.assertEqual(
            overlay["mutants"][0]["case"],
            "second-signs-first-not")
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(sm.AXIOM_THEOREMS))
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("fOverlayEqBool_refl", summary)
        self.assertIn("fOverlayEqBool_symm", summary)
        self.assertIn("fOverlayEqBool_trans", summary)
        self.assertIn("second-signs-first-not", summary)

    def test_cases_rederive_and_agree_with_model(self):
        r = load_receipt()
        elf = sm.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        cases = sm.signer_matrix_cases(elf)
        self.assertEqual([ss._public_case(c) for c in cases],
                         r["cases"])
        self.assertEqual([c["label"] for c in cases],
                         list(EXPECTED))
        for case in cases:
            (steps, chunks, ok, kind, r0, syscalls,
             log_count) = EXPECTED[case["label"]]
            interp = case["interpreter"]
            self.assertTrue(case["agree"], case["label"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(interp["ok"], ok)
            self.assertEqual(interp["error_kind"], kind)
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["syscalls"], syscalls)
            self.assertEqual(len(interp["logs"]), log_count)
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertLess(interp["pc_max"], ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
        # The second signer logs before the rejection;
        # the memo line never logs in any decided case.
        second = cases[2]["interpreter"]["logs"]
        self.assertTrue(second[0].startswith("Signed by "))
        for case in cases:
            self.assertFalse(any(
                line.startswith("Memo (")
                for line in case["interpreter"]["logs"]),
                case["label"])
        self.assertEqual(
            [c["signers"] for c in cases],
            [[False], [False, False], [False, True]])

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = sm.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(b"".join(ss.pages_of(loaded["text"])),
                         loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in sm.signer_matrix_cases(elf):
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
            for prev, nxt in itertools.pairwise(chunks):
                self.assertFalse(prev["end"]["halted"])
                self.assertEqual(
                    {k: prev["end"][k] for k in (
                        "pc", "regs", "stack",
                        "logs", "return_data")},
                    {k: nxt["init"][k] for k in (
                        "pc", "regs", "stack",
                        "logs", "return_data")})
                # Python cross-check of the kernel-decided
                # boundary equality: same byte map, and
                # the compact form is the coalesced runs.
                self.assertEqual(
                    byte_map(prev["end"]["writes"]),
                    byte_map(nxt["init"]["writes"]))
                compact = nxt["init"]["writes"]
                self.assertEqual(
                    compact, ss.compact_writes(
                        [[addr, data] for addr, _size, data
                         in reversed(prev["end"]["writes"])]))
                # Bounded as the checker requires.
                for addr, size, data in (
                        prev["end"]["writes"] + compact):
                    self.assertEqual(size, len(data))
                    self.assertLessEqual(addr + size, 2 ** 35)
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
        # Boundary counts in the receipt re-derive; the
        # single-chunk cases contribute none.
        receipt_boundaries = r["kernel_check"][
            "overlay"]["boundaries"]
        derived = [b for case in sm.signer_matrix_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 5)
        for got, want in zip(derived, receipt_boundaries,
                             strict=True):
            for key in ("case", "boundary",
                        "history_entries", "history_bytes",
                        "compact_entries", "compact_bytes"):
                self.assertEqual(got[key], want[key], key)
            self.assertLess(got["compact_entries"],
                            got["history_entries"])

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = sm.FIXTURE.read_bytes()
        diffs = sm.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        # Both signers log before the data is rejected.
        two_bad = by_label["two-signers-invalid"]
        self.assertEqual(two_bad["interpreter"]["error_kind"],
                         mb.INVALID_DATA)
        self.assertEqual(
            len(two_bad["interpreter"]["logs"]), 3)
        # Signer check precedes data validation: unsigned
        # invalid data rejects for the signature, with
        # the same step count as unsigned valid data.
        unsigned_bad = by_label["unsigned-invalid"]
        self.assertEqual(
            unsigned_bad["interpreter"]["error_kind"],
            mb.MISSING_SIGNATURE)
        self.assertEqual(unsigned_bad["interpreter"]["steps"],
                         EXPECTED["unsigned-valid"][0])
        self.assertEqual(unsigned_bad["interpreter"]["logs"],
                         [])
        self.assertTrue(
            by_label["signed-valid-four-byte"]
            ["interpreter"]["ok"])
        self.assertTrue(
            by_label["signed-valid-three-byte"]
            ["interpreter"]["ok"])
        self.assertEqual(
            by_label["signed-invalid-late"]
            ["interpreter"]["error_kind"], mb.INVALID_DATA)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sm.FIXTURE.read_bytes()
        cases = sm.signer_matrix_cases(elf)
        result = sm.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 5)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sm.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = sm.signer_matrix_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 8)
        self.assertEqual(len(result["mutants"]), 6)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]),
            result["mutants"])

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_theorem_axioms_standard_only_no_escapes(self):
        audit = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(audit["escapes"], [])
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        axioms = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            sm.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in ("fOverlayEqBool_refl",
                     "fOverlayEqBool_symm",
                     "fOverlayEqBool_trans",
                     "fOverlayEqBool_bounded"):
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
