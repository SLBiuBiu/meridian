"""Eight-byte-data / embedded-NUL /
valid-max-codepoint shapes leg
(proof/sbpf_eight_byte_data.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the
eight-byte-data-signer, signed-nul-memo and
signed-valid-max-codepoint executions, their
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

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_eight_byte_data as af  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-eight-byte-data-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0,
    #         syscalls, log count, input length)
    "eight-byte-data-signer": (14956, 6, True, None, 0,
                               {"sol_log_": 2}, 2,
                               10394),
    "signed-nul-memo": (16857, 7, True, None, 0,
                        {"sol_log_": 2}, 2, 10390),
    "signed-valid-max-codepoint": (
        15301, 7, True, None, 0,
        {"sol_log_": 2}, 2, 10388),
}

NEW_THEOREMS = [
    "runFastTraceFuel_append_four_running_trace_length",
]


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class EightByteDataCases(unittest.TestCase):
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
        # thirty-eight to forty-one across the
        # bridge legs.
        self.assertTrue(any("forty-one" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 20)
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
        self.assertEqual(len(overlay["boundaries"]), 17)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [(b["case"], b["boundary"])
             for b in overlay["boundaries"]],
            [("eight-byte-data-signer", i)
             for i in range(5)]
            + [("signed-nul-memo", i)
               for i in range(6)]
            + [("signed-valid-max-codepoint", i)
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
            set(af.AXIOM_THEOREMS))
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
        elf = af.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = af.eight_byte_data_cases(elf)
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
        eight_byte, nul, max_cp = cases
        self.assertEqual(
            [c["signers"] for c in cases],
            [[True], [True], [True]])
        loaded = sbpf.load_program(elf)
        program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
        plain = ss._run_case(
            loaded, program_key, ("payer",), (True,),
            b"hi")
        # The eight-byte-data variant carries
        # account data: same steps and logs as
        # signed-valid (empty account data), for
        # these inputs.
        self.assertEqual(
            eight_byte["interpreter"]["logs"],
            plain["interpreter"]["logs"])
        self.assertEqual(
            eight_byte["interpreter"]["steps"],
            plain["interpreter"]["steps"])
        parsed = validator.deserialize_input(
            eight_byte["_buf"])
        self.assertEqual(
            parsed["accounts"][0]["data"],
            b"12345678")
        self.assertEqual(
            parsed["accounts"][0]["is_writable"],
            True)
        self.assertEqual(
            parsed["accounts"][0]["is_signer"], True)
        self.assertEqual(parsed["instruction_data"],
                         b"hi")
        # The embedded-NUL memo accepts and logs
        # the NUL escaped.
        self.assertTrue(
            nul["interpreter"]["logs"][0]
            .startswith("Signed by "))
        self.assertIn("\\u{0}",
                      nul["interpreter"]["logs"][1])
        parsed = validator.deserialize_input(
            nul["_buf"])
        self.assertEqual(parsed["instruction_data"],
                         b"hi\x00bye")
        self.assertEqual(
            [a["is_signer"] for a in parsed["accounts"]],
            [True])
        # The valid-max-codepoint memo (U+10FFFF)
        # accepts and logs the escaped code point;
        # its above-maximum neighbour was decided
        # rejecting in iteration 21.
        self.assertTrue(
            max_cp["interpreter"]["logs"][0]
            .startswith("Signed by "))
        self.assertIn("\\u{10ffff}",
                      max_cp["interpreter"]["logs"][1])
        parsed = validator.deserialize_input(
            max_cp["_buf"])
        self.assertEqual(parsed["instruction_data"],
                         b"\xf4\x8f\xbf\xbf")

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = af.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in af.eight_byte_data_cases(elf):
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
                   af.eight_byte_data_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 17)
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
        elf = af.FIXTURE.read_bytes()
        diffs = af.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        self.assertTrue(
            by_label["signed-valid-long"]
            ["interpreter"]["ok"])
        self.assertEqual(
            by_label["signed-valid-long"]
            ["interpreter"]["steps"], 19481)
        # The owner-plus-rent-epoch and
        # max-rent-epoch variants accept at the
        # signed-valid step count; the valid
        # minimum four-byte memo (U+10000) accepts;
        # the embedded-DEL memo accepts and logs
        # the escaped DEL. They are the shapes
        # still undecided.
        for label in ("owner-rent-epoch-signer",
                      "max-rent-epoch-signer"):
            self.assertTrue(
                by_label[label]["interpreter"]["ok"],
                label)
            self.assertEqual(
                by_label[label]["interpreter"]["steps"],
                14956, label)
        min_four = by_label["signed-valid-min-four-byte"]
        self.assertTrue(min_four["interpreter"]["ok"])
        self.assertEqual(
            min_four["interpreter"]["steps"], 14653)
        del_memo = by_label["signed-del-memo"]
        self.assertTrue(del_memo["interpreter"]["ok"])
        self.assertEqual(
            del_memo["interpreter"]["steps"], 17241)
        self.assertIn("\\u{7f}",
                      del_memo["interpreter"]["logs"][1])

class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = af.FIXTURE.read_bytes()
        cases = af.eight_byte_data_cases(elf)
        result = sm.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 17)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = af.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = af.eight_byte_data_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 20)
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
            af.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
