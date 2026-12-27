"""BOM / ZWJ-emoji / embedded-DEL shapes leg
(proof/sbpf_bom_zwj.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the signed-bom-memo,
signed-zwj-memo and signed-del-memo executions, their
checkpoint chunks, the chunk-boundary overlays and
the differential ring from it, compare them against
the checked-in receipt, and kernel-check every chunk
decide, every boundary overlay decide and the
flipped-byte mutants when a Lean toolchain is
present and MERIDIAN_KERNEL_TESTS=1.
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
import sbpf_bom_zwj as bz  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-bom-zwj-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0,
    #         syscalls, log count, input length)
    "signed-bom-memo": (30200, 13, True, None, 0,
                        {"sol_log_": 2}, 2, 10389),
    "signed-zwj-memo": (58501, 24, True, None, 0,
                        {"sol_log_": 2}, 2, 10395),
    "signed-del-memo": (17241, 7, True, None, 0,
                        {"sol_log_": 2}, 2, 10390),
}

NEW_THEOREMS = [
    "runFastTraceFuel_append_six_running",
    "runFastTraceFuel_append_six_running_trace_length",
]


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class BomZwjCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"],
                         mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        # Distinct kernel-decided inputs go
        # forty-four to forty-seven across the
        # bridge legs.
        self.assertTrue(any("forty-seven" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 44)
        self.assertTrue(all(
            c["ok"] for c in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 6)
        self.assertTrue(all(m["rejected"]
                            for m in mutants))
        # Rejection means a printed kernel error, not
        # a silent kill.
        self.assertTrue(all(m["output_tail"].strip()
                            for m in mutants))
        self.assertEqual(
            {(m["case"], m["tamper"]) for m in mutants},
            {(label, tamper) for label in EXPECTED
             for tamper in ("packed", "r0")})
        overlay = r["kernel_check"]["overlay"]
        self.assertTrue(overlay["ok"])
        self.assertEqual(len(overlay["boundaries"]), 41)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [(b["case"], b["boundary"])
             for b in overlay["boundaries"]],
            [("signed-bom-memo", i)
             for i in range(12)]
            + [("signed-zwj-memo", i)
               for i in range(23)]
            + [("signed-del-memo", i)
               for i in range(6)])
        self.assertEqual(len(overlay["mutants"]), 3)
        self.assertTrue(all(
            m["rejected"] for m in overlay["mutants"]))
        self.assertEqual(
            {m["case"] for m in overlay["mutants"]},
            set(EXPECTED))
        self.assertTrue(
            r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(bz.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        for name in NEW_THEOREMS:
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree_with_model(self):
        r = load_receipt()
        elf = bz.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = bz.bom_zwj_cases(elf)
        self.assertEqual(
            [ss._public_case(c) for c in cases],
            r["cases"])
        self.assertEqual([c["label"] for c in cases],
                         list(EXPECTED))
        for case in cases:
            (steps, chunks, ok, kind, r0, syscalls,
             log_count, input_len) = EXPECTED[
                 case["label"]]
            interp = case["interpreter"]
            self.assertTrue(case["agree"], case["label"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(interp["ok"], ok)
            self.assertEqual(interp["error_kind"], kind)
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["syscalls"], syscalls)
            self.assertEqual(len(interp["logs"]),
                             log_count)
            self.assertEqual(case["input_len"], input_len)
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertLess(interp["pc_max"],
                            ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
        bom, zwj, del_memo = cases
        self.assertEqual(
            [c["signers"] for c in cases],
            [[True], [True], [True]])
        # The BOM-prefixed memo accepts and logs
        # the BOM escaped.
        self.assertTrue(
            bom["interpreter"]["logs"][0]
            .startswith("Signed by "))
        self.assertIn("\\u{feff}hi",
                      bom["interpreter"]["logs"][1])
        parsed = validator.deserialize_input(
            bom["_buf"])
        self.assertEqual(parsed["instruction_data"],
                         b"\xef\xbb\xbfhi")
        self.assertEqual(
            [a["is_signer"] for a in parsed["accounts"]],
            [True])
        # The ZWJ-emoji memo (man + U+200D +
        # laptop, three code points, one grapheme)
        # accepts and logs the joiner escaped; at
        # 58,501 steps it is the longest
        # kernel-decided Memo execution so far.
        self.assertIn("\\u{200d}",
                      zwj["interpreter"]["logs"][1])
        parsed = validator.deserialize_input(
            zwj["_buf"])
        self.assertEqual(
            parsed["instruction_data"],
            "\U0001f468\u200d\U0001f4bb".encode())
        # The embedded-DEL memo accepts and logs
        # DEL escaped.
        self.assertIn("\\u{7f}",
                      del_memo["interpreter"]["logs"][1])
        parsed = validator.deserialize_input(
            del_memo["_buf"])
        self.assertEqual(parsed["instruction_data"],
                         b"hi\x7fbye")

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = bz.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in bz.bom_zwj_cases(elf):
            self.assertEqual(
                b"".join(ss.pages_of(case["_buf"])),
                case["_buf"])
            chunks = case["chunks"]
            self.assertEqual(
                sum(c["steps"] for c in chunks),
                case["interpreter"]["steps"])
            init = chunks[0]["init"]
            self.assertEqual(init["pc"],
                             whole["entry_pc"])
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
                # Python cross-check of the
                # kernel-decided boundary equality:
                # same byte map, and the compact form
                # is the coalesced runs.
                self.assertEqual(
                    byte_map(prev["end"]["writes"]),
                    byte_map(nxt["init"]["writes"]))
                compact = nxt["init"]["writes"]
                self.assertEqual(
                    compact, ss.compact_writes(
                        [[addr, data]
                         for addr, _size, data
                         in reversed(
                             prev["end"]["writes"])]))
                # Bounded as the checker requires.
                for addr, size, data in (
                        prev["end"]["writes"] + compact):
                    self.assertEqual(size, len(data))
                    self.assertLessEqual(addr + size,
                                         2 ** 35)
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
        derived = [b for case in
                   bz.bom_zwj_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 41)
        for got, want in zip(derived, receipt_boundaries,
                             strict=True):
            for key in ("case", "boundary",
                        "history_entries",
                        "history_bytes",
                        "compact_entries",
                        "compact_bytes"):
                self.assertEqual(got[key], want[key], key)
            self.assertLess(got["compact_entries"],
                            got["history_entries"])

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = bz.FIXTURE.read_bytes()
        diffs = bz.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        # The owner-plus-rent-epoch signer accepts
        # at the signed-valid step count; the
        # variation-selector, skin-tone-modifier
        # and NBSP memos accept with the selector,
        # modifier and NBSP logged escaped. They
        # are the shapes still undecided.
        owner_rent = by_label["owner-rent-epoch-signer"]
        self.assertTrue(owner_rent["interpreter"]["ok"])
        self.assertEqual(
            owner_rent["interpreter"]["steps"], 14956)
        vs = by_label["signed-variation-selector-memo"]
        self.assertTrue(vs["interpreter"]["ok"])
        self.assertEqual(vs["interpreter"]["steps"],
                         24933)
        self.assertIn("\\u{fe0f}",
                      vs["interpreter"]["logs"][1])
        skin = by_label["signed-skin-tone-memo"]
        self.assertTrue(skin["interpreter"]["ok"])
        self.assertEqual(skin["interpreter"]["steps"],
                         48776)
        nbsp = by_label["signed-nbsp-memo"]
        self.assertTrue(nbsp["interpreter"]["ok"])
        self.assertEqual(nbsp["interpreter"]["steps"],
                         17297)
        self.assertIn("\\u{a0}",
                      nbsp["interpreter"]["logs"][1])


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = bz.FIXTURE.read_bytes()
        cases = bz.bom_zwj_cases(elf)
        result = sm.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 41)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = bz.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = bz.bom_zwj_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 44)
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
            bz.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
