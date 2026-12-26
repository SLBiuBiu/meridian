"""Overlay-compaction / two-signers trace leg
(proof/sbpf_overlay_signers.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the two-signers
execution, its checkpoint chunks, chunk-boundary
overlays and the differential ring from it, compare
them against the checked-in receipt, and kernel-check
every chunk decide, every boundary overlay decide, the
flipped-byte mutant and the synthetic checker mutants
when a Lean toolchain is present.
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
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-overlay-signers-2026-12-26.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0, syscalls)
    "two-signers-valid": (27885, 12, True, None, 0,
                          {"sol_log_": 3}),
}


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class OverlayMutants(unittest.TestCase):
    def test_synthetic_mutants_byte_maps(self):
        # The byte-map mutants: shadowed history compacts
        # to the same map, flipped byte and covered-zero
        # do not. Size-mismatch and out-of-depth are
        # checker refusals (boundedness), pinned by the
        # kernel fragment below, not byte-map facts.
        by_label = {label: (hist, comp, expected)
                    for label, hist, comp, expected
                    in ov.OVERLAY_MUTANTS}
        hist, comp, expected = by_label["shadowed-compacts"]
        self.assertTrue(expected)
        self.assertEqual(byte_map(hist), byte_map(comp))
        for label in ("flipped-byte",
                      "covered-zero-not-uncovered"):
            hist, comp, expected = by_label[label]
            self.assertFalse(expected, label)
            self.assertNotEqual(byte_map(hist),
                                byte_map(comp), label)
        hist, _comp, expected = \
            by_label["size-length-mismatch"]
        self.assertFalse(expected)
        self.assertNotEqual(hist[0][1], len(hist[0][2]))
        hist, _comp, expected = by_label["out-of-depth"]
        self.assertFalse(expected)
        self.assertGreaterEqual(hist[0][0] + hist[0][1],
                                2 ** 35)


class OverlaySignerCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"], mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(any("completeness" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 12)
        self.assertTrue(all(
            c["ok"] for c in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 2)
        self.assertTrue(all(m["rejected"] for m in mutants))
        self.assertEqual(
            {(m["case"], m["tamper"]) for m in mutants},
            {("two-signers-valid", tamper)
             for tamper in ("packed", "r0")})
        overlay = r["kernel_check"]["overlay"]
        self.assertTrue(overlay["ok"])
        self.assertEqual(len(overlay["boundaries"]), 11)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [b["boundary"] for b in overlay["boundaries"]],
            list(range(11)))
        self.assertEqual(len(overlay["mutants"]), 1)
        self.assertTrue(overlay["mutants"][0]["rejected"])
        self.assertEqual(
            overlay["mutants"][0]["tamper"],
            "compact-first-byte")
        self.assertTrue(overlay["synthetic"]["ok"])
        self.assertEqual(
            [(m["label"], m["expected_check"])
             for m in overlay["synthetic"]["mutants"]],
            [(label, expected)
             for label, _h, _c, expected
             in ov.OVERLAY_MUTANTS])
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("fOverlayEqBool", summary)
        self.assertIn("two-signers-valid", summary)
        self.assertIn("absState_overlay_congr", summary)

    def test_case_rederives_and_agrees_with_model(self):
        r = load_receipt()
        elf = ov.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        cases = ov.overlay_cases(elf)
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
        case = cases[0]
        # Both signers log, in account order, before the
        # memo line; the two Signed-by lines differ.
        logs = case["interpreter"]["logs"]
        self.assertEqual(len(logs), 3)
        self.assertTrue(logs[0].startswith("Signed by "))
        self.assertTrue(logs[1].startswith("Signed by "))
        self.assertNotEqual(logs[0], logs[1])
        self.assertEqual(logs[2], 'Memo (len 2): "hi"')
        self.assertEqual(case["signers"], [True, True])

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = ov.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(b"".join(ss.pages_of(loaded["text"])),
                         loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in ov.overlay_cases(elf):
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
            # Boundary counts in the receipt re-derive.
            receipt_boundaries = r["kernel_check"][
                "overlay"]["boundaries"]
            derived = ov.boundaries(case)
            self.assertEqual(len(derived), 11)
            for got, want in zip(derived,
                                 receipt_boundaries,
                                 strict=True):
                for key in ("case", "boundary",
                            "history_entries",
                            "history_bytes",
                            "compact_entries",
                            "compact_bytes"):
                    self.assertEqual(got[key], want[key],
                                     key)
                self.assertLess(got["compact_entries"],
                                got["history_entries"])

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = ov.FIXTURE.read_bytes()
        diffs = ov.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        # Both signers log before the data is rejected.
        two_bad = by_label["two-signers-invalid"]
        self.assertEqual(two_bad["interpreter"]["error_kind"],
                         mb.INVALID_DATA)
        self.assertEqual(
            len(two_bad["interpreter"]["logs"]), 3)
        self.assertEqual(
            by_label["two-accounts-none-sign"]
            ["interpreter"]["logs"], [])
        second = by_label["second-signs-first-not"]
        self.assertEqual(second["interpreter"]["error_kind"],
                         mb.MISSING_SIGNATURE)
        self.assertEqual(
            len(second["interpreter"]["logs"]), 1)
        self.assertTrue(
            by_label["signed-valid-four-byte"]
            ["interpreter"]["ok"])
        self.assertTrue(
            by_label["signed-valid-three-byte"]
            ["interpreter"]["ok"])


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("MERIDIAN_KERNEL_TESTS") == "1", "heavy kernel decides; receipt checked in, set MERIDIAN_KERNEL_TESTS=1")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ov.FIXTURE.read_bytes()
        cases = ov.overlay_cases(elf)
        result = ov.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 11)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))
        self.assertTrue(result["synthetic"]["ok"])

    @unittest.skipUnless(os.environ.get("MERIDIAN_KERNEL_TESTS") == "1", "heavy kernel decides; receipt checked in, set MERIDIAN_KERNEL_TESTS=1")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ov.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ov.overlay_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 12)
        self.assertEqual(len(result["mutants"]), 2)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]),
            result["mutants"])

    @unittest.skipUnless(os.environ.get("MERIDIAN_KERNEL_TESTS") == "1", "heavy kernel audit; receipt checked in")
    def test_theorem_axioms_standard_only_no_escapes(self):
        audit = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(audit["escapes"], [])
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        axioms = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            ov.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in ("fOverlayEqBool_sound",
                     "absState_overlay_congr",
                     "fTrieLookup_trieOf"):
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
