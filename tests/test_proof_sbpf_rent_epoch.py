"""Rent-epoch / executable-plus-data /
truncated-early shapes leg (proof/sbpf_rent_epoch.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the rent-epoch-signer,
executable-data-signer and signed-truncated-early
executions, their checkpoint chunks, the
chunk-boundary overlays and the differential ring
from it, compare them against the checked-in receipt,
and kernel-check every chunk decide, every boundary
overlay decide and the flipped-byte mutants when a
Lean toolchain is present and MERIDIAN_KERNEL_TESTS=1.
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
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_rent_epoch as af  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-rent-epoch-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0,
    #         syscalls, log count, input length)
    "rent-epoch-signer": (14956, 6, True, None, 0,
                          {"sol_log_": 2}, 2, 10386),
    "executable-data-signer": (14957, 6, True, None, 0,
                               {"sol_log_": 2}, 2,
                               10394),
    "signed-truncated-early": (13922, 6, False,
                               mb.INVALID_DATA,
                               3 << 32,
                               {"sol_log_": 2}, 2,
                               10385),
}

NEW_THEOREMS = [
    "runFastTraceFuel_checkpoint_overlay_congr_running",
    "runFastTraceFuel_checkpoint_overlay_congr_fault",
    "runFastTraceFuel_checkpoint_overlay_congr_"
    "packTrace",
]


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class RentEpochCases(unittest.TestCase):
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
        # twenty-six to twenty-nine across the
        # bridge legs.
        self.assertTrue(any("twenty-nine" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 18)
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
        self.assertEqual(len(overlay["boundaries"]), 15)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [(b["case"], b["boundary"])
             for b in overlay["boundaries"]],
            [("rent-epoch-signer", i)
             for i in range(5)]
            + [("executable-data-signer", i)
               for i in range(5)]
            + [("signed-truncated-early", i)
               for i in range(5)])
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
        cases = af.rent_epoch_cases(elf)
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
        rent, exec_data, truncated = cases
        self.assertEqual(
            [c["signers"] for c in cases],
            [[True], [True], [True]])
        loaded = sbpf.load_program(elf)
        program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
        plain = ss._run_case(
            loaded, program_key, ("payer",), (True,),
            b"hi")
        # The rent-epoch variant differs from the
        # signed-valid input at exactly the two
        # nonzero rent-epoch bytes, and takes the
        # same step count with the same logs.
        self.assertEqual(
            rent["interpreter"]["logs"],
            plain["interpreter"]["logs"])
        self.assertEqual(
            rent["interpreter"]["steps"],
            plain["interpreter"]["steps"])
        self.assertEqual(len(rent["_buf"]),
                         len(plain["_buf"]))
        rent_diffs = [
            i for i in range(len(plain["_buf"]))
            if plain["_buf"][i] != rent["_buf"][i]]
        self.assertEqual(rent_diffs, [10336, 10337])
        parsed = validator.deserialize_input(
            rent["_buf"])
        self.assertEqual(
            parsed["accounts"][0]["rent_epoch"], 999)
        self.assertEqual(parsed["instruction_data"],
                         b"hi")
        # The executable-plus-data variant combines
        # both features: one step more than
        # signed-valid, same logs.
        self.assertEqual(
            exec_data["interpreter"]["logs"],
            plain["interpreter"]["logs"])
        self.assertEqual(
            exec_data["interpreter"]["steps"],
            plain["interpreter"]["steps"] + 1)
        parsed = validator.deserialize_input(
            exec_data["_buf"])
        self.assertTrue(
            parsed["accounts"][0]["executable"])
        self.assertEqual(parsed["accounts"][0]["data"],
                         b"xyz")
        self.assertEqual(
            parsed["accounts"][0]["is_signer"], True)
        # The truncated-early case logs the signer,
        # then rejects at byte 0 with no valid
        # prefix.
        self.assertTrue(
            truncated["interpreter"]["logs"][0]
            .startswith("Signed by "))
        self.assertEqual(
            truncated["interpreter"]["logs"][1],
            "Invalid UTF-8, from byte 0")
        parsed = validator.deserialize_input(
            truncated["_buf"])
        self.assertEqual(parsed["instruction_data"],
                         b"\xc3")
        self.assertEqual(
            [a["is_signer"] for a in parsed["accounts"]],
            [True])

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
        for case in af.rent_epoch_cases(elf):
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
                   af.rent_epoch_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 15)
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
        # The owner-plus-data and readonly variants
        # accept; the surrogate and truncated
        # four-byte variants reject at byte 0 / byte
        # 2. They are the shapes still undecided.
        self.assertTrue(
            by_label["owner-data-signer"]
            ["interpreter"]["ok"])
        self.assertEqual(
            by_label["owner-data-signer"]
            ["interpreter"]["steps"], 14958)
        surrogate = by_label["signed-surrogate"]
        self.assertEqual(
            surrogate["interpreter"]["error_kind"],
            mb.INVALID_DATA)
        self.assertEqual(
            surrogate["interpreter"]["logs"][1],
            "Invalid UTF-8, from byte 0")
        self.assertEqual(
            surrogate["interpreter"]["steps"], 13937)
        self.assertTrue(
            by_label["readonly-signer"]
            ["interpreter"]["ok"])
        self.assertEqual(
            by_label["readonly-signer"]
            ["interpreter"]["steps"], 14957)
        trunc4 = by_label["signed-truncated-4byte"]
        self.assertEqual(
            trunc4["interpreter"]["error_kind"],
            mb.INVALID_DATA)
        self.assertEqual(
            trunc4["interpreter"]["logs"][1],
            "Invalid UTF-8, from byte 2")
        self.assertEqual(
            trunc4["interpreter"]["steps"], 13984)

class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = af.FIXTURE.read_bytes()
        cases = af.rent_epoch_cases(elf)
        result = sm.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 15)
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
        cases = af.rent_epoch_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 18)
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
