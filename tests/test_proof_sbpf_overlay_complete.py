"""Overlay checker completeness leg
(proof/sbpf_overlay_complete.py).

No network: these tests re-derive the curated and
seeded generated overlay pairs, compare them against
the checked-in receipt, pin the Python byte-map
oracle's behaviour (compaction and re-chunking
preserve the map, mutants change it, unbounded
equal-map pairs are refused), and kernel-check every
pair's expected check when a Lean toolchain is
present and MERIDIAN_KERNEL_TESTS=1.
"""
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_overlay_complete as oc  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-overlay-complete-2026-12-26.json")

CURATED_EXPECTED = {
    "split-run-reordered": True,
    "shadowed-partial": True,
    "covered-zero-split": True,
    "covered-zero-vs-empty": False,
    "byte-mod-256": True,
    "empty-entry": True,
    "empty-vs-empty": True,
    "top-of-depth": True,
    "last-byte-flip": False,
    "extra-covered-far": False,
    "newest-wins": True,
    "order-matters": False,
    "size-mismatch-equal-map": False,
    "out-of-depth-equal-map": False,
}


def load_receipt():
    return json.loads(RECEIPT.read_text())


class Oracle(unittest.TestCase):
    def test_curated_expected_checks(self):
        self.assertEqual(
            {label: oc.expected_check(left, right)
             for label, left, right in oc.CURATED},
            CURATED_EXPECTED)

    def test_unbounded_equal_maps_refused(self):
        # The boundedness hypotheses of completeness
        # cannot be dropped: both pairs have equal byte
        # maps and are still refused.
        for label, left, right in oc.CURATED:
            if label.endswith("equal-map"):
                self.assertEqual(oc.byte_map(left),
                                 oc.byte_map(right), label)
                self.assertFalse(
                    oc.bounded(left) and oc.bounded(right),
                    label)
                self.assertFalse(
                    oc.expected_check(left, right), label)

    def test_compact_and_chunked_preserve_map(self):
        for label, left, right in oc.generated_pairs():
            if "history-vs-compact" in label:
                self.assertEqual(oc.byte_map(left),
                                 oc.byte_map(right), label)
                self.assertTrue(
                    oc.expected_check(left, right), label)
            elif "two-chunkings" in label:
                self.assertEqual(oc.byte_map(left),
                                 oc.byte_map(right), label)
                self.assertTrue(
                    oc.expected_check(left, right), label)
            else:
                self.assertIn("mutant", label)
                self.assertNotEqual(oc.byte_map(left),
                                    oc.byte_map(right),
                                    label)
                self.assertFalse(
                    oc.expected_check(left, right), label)

    def test_generated_deterministic(self):
        self.assertEqual(oc.generated_pairs(),
                         oc.generated_pairs())
        self.assertEqual(len(oc.generated_pairs()),
                         oc.GENERATED)

    def test_byte_map_scan_semantics(self):
        # Newest covering entry wins; covered range by
        # size field; missing bytes read 0; mod 256.
        entries = [[10, 3, [1, 2]], [10, 2, [9, 9]]]
        self.assertEqual(oc.byte_map(entries),
                         {10: 1, 11: 2, 12: 0})
        self.assertEqual(
            oc.byte_map([[0, 1, [256]]]), {0: 0})


class Receipt(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"],
                         mb.MEMO_ELF_SHA256)
        elf = oc.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(any("boundedness" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertTrue(all(
            b["ok"] for b in r["kernel_check"]["batches"]))
        self.assertEqual(
            sum(b["pairs"]
                for b in r["kernel_check"]["batches"]),
            len(r["pairs"]))
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(oc.AXIOM_THEOREMS))
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("fOverlayEqBool_complete", summary)
        self.assertIn("fOverlayEqBool_iff", summary)
        self.assertIn("fOverlayEqBool_false_exists",
                      summary)

    def test_pairs_rederive(self):
        r = load_receipt()
        pairs = oc.all_pairs()
        self.assertEqual(oc._pair_rows(pairs), r["pairs"])
        self.assertEqual(r["curated_pairs"],
                         len(oc.CURATED))
        self.assertEqual(r["generated_pairs"],
                         oc.GENERATED)
        self.assertEqual(r["seed"], oc.SEED)
        n_true = sum(row["expected_check"]
                     for row in r["pairs"])
        self.assertEqual(n_true, 72)
        self.assertEqual(len(r["pairs"]) - n_true, 38)

    def test_fragment_renders_every_pair(self):
        pairs = oc.all_pairs()
        fragment = oc.render_fragment(pairs)
        for label, _left, _right in pairs:
            self.assertIn(f"-- {label}:", fragment)
        self.assertEqual(fragment.count("decide +kernel"),
                         len(pairs))


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_pairs_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        result = oc.kernel_check(oc.all_pairs())
        self.assertTrue(result["ok"], result)

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_theorem_axioms_standard_only_no_escapes(self):
        import sbpf_slice
        audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            oc.AXIOM_THEOREMS)
        self.assertTrue(audit["checked"], audit)
        self.assertTrue(audit["standard_only"], audit)
        escapes = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(escapes["escapes"], [])


if __name__ == "__main__":
    unittest.main()
