"""Arbitrary checkpoint induction leg
(proof/sbpf_checkpoint_induction.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the
abort-account-count-three, abort-duplicate-index-two
and abort-alloc-failure-count executions (malformed
serializations that log a panic/allocation line via
sol_log_ then abort, promoted from the iteration-26
differential ring), their checkpoint chunks, the
chunk-boundary overlays and the differential ring
from it, compare them against the checked-in
receipt, check the arbitrary-checkpoint induction
theorems are stated in proof/Sbpf.lean, and
kernel-check every chunk decide, every boundary
overlay decide and the tamper mutants when a Lean
toolchain is present and MERIDIAN_KERNEL_TESTS=1.
"""
import hashlib
import itertools
import json
import os
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_abort_log as al  # noqa: E402
import sbpf_checkpoint_induction as ci  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-checkpoint-induction-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, r0, final pc, stack depth,
    #         diff offsets vs the well-formed base,
    #         panic substring)
    "abort-account-count-three": (
        4099, 2, 0x300007DD8, 1832, 5, [0],
        "index out of bounds: the len is 1 but the "
        "index is 2"),
    "abort-duplicate-index-two": (
        3891, 2, 0x300007E80, 1832, 5, [8],
        "index out of bounds: the len is 0 but the "
        "index is 2"),
    "abort-alloc-failure-count": (
        103, 1, 0, 1834, 5, [0, 4],
        "memory allocation failed, out of memory"),
}

NEW_THEOREMS = ci.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class CheckpointInductionCases(unittest.TestCase):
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
        # fifty-three to fifty-six across the bridge
        # legs.
        self.assertTrue(any("fifty-six" in u
                            for u in r["unchecked"]))
        self.assertEqual(
            r["whole_text"]["syscall_counts"],
            {"abort": 67, "sol_log_": 5})
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 5)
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
        self.assertEqual(len(overlay["boundaries"]), 2)
        self.assertTrue(all(
            b["ok"] for b in overlay["boundaries"]))
        self.assertEqual(
            [(b["case"], b["boundary"])
             for b in overlay["boundaries"]],
            [(label, 0) for label in EXPECTED
             if EXPECTED[label][1] > 1])
        self.assertEqual(len(overlay["mutants"]), 2)
        self.assertTrue(all(
            m["rejected"] for m in overlay["mutants"]))
        self.assertEqual(
            {m["case"] for m in overlay["mutants"]},
            {label for label in EXPECTED
             if EXPECTED[label][1] > 1})
        self.assertTrue(
            r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(ci.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        for name in (
                "RunningCheckpoints",
                "runFastTraceFuel_runningCheckpoints",
                "runFastTraceFuel_runningCheckpoints_"
                "trace_length",
                "runFastTraceFuel_runningCheckpoints_"
                "packTrace"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_abort(self):
        r = load_receipt()
        elf = ci.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = ci.checkpoint_induction_cases(elf)
        self.assertEqual(
            [ss._public_case(c) for c in cases],
            r["cases"])
        self.assertEqual([c["label"] for c in cases],
                         list(EXPECTED))
        program_key = chain.b58decode(
            mb.MEMO_PROGRAM_ID)
        base = al._base_buf(program_key)
        # The base is the well-formed signed-valid
        # serialization: one account, count 1,
        # non-duplicate marker, memo "hi".
        self.assertEqual(
            struct.unpack_from("<Q", base, 0)[0], 1)
        self.assertEqual(base[8], 0xFF)
        parsed = validator.deserialize_input(base)
        self.assertEqual(parsed["instruction_data"],
                         b"hi")
        self.assertEqual(
            [a["is_signer"] for a in parsed["accounts"]],
            [True])
        for case in cases:
            (steps, chunks, r0, final_pc, stack_depth,
             diffs, panic) = EXPECTED[case["label"]]
            interp = case["interpreter"]
            # The acceptance model assumes a well-formed
            # serialization and disagrees by design.
            self.assertFalse(case["agree"], case["label"])
            self.assertTrue(case["model"]["ok"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertFalse(interp["ok"])
            self.assertEqual(interp["halt"], "abort")
            self.assertEqual(interp["fault"], "abort")
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["final_pc"], final_pc)
            self.assertEqual(interp["syscalls"],
                             {"sol_log_": 1, "abort": 1})
            self.assertEqual(len(interp["logs"]), 1)
            self.assertIn(panic, interp["logs"][0])
            self.assertEqual(case["input_len"],
                             len(base))
            self.assertEqual(
                case["input_diff_offsets_vs_base"], diffs)
            # Exactly the named field differs from base.
            buf = case["_buf"]
            self.assertEqual(
                [i for i in range(len(base))
                 if base[i] != buf[i]], diffs)
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertEqual(interp["trace"][-1],
                             final_pc)
            self.assertLess(interp["pc_max"],
                            ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
            last = case["chunks"][-1]["end"]
            self.assertEqual(len(last["stack"]),
                             stack_depth)

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = ci.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in ci.checkpoint_induction_cases(elf):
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
                self.assertEqual(prev["end"]["fault_tag"],
                                 0)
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
                        [[addr, data]
                         for addr, _size, data
                         in reversed(
                             prev["end"]["writes"])]))
                for addr, size, data in (
                        prev["end"]["writes"] + compact):
                    self.assertEqual(size, len(data))
                    self.assertLessEqual(addr + size,
                                         2 ** 35)
            # The final chunk ends in the abort fault,
            # not a halt: exact pre-abort state, panic
            # log present, stack not unwound.
            last = chunks[-1]["end"]
            self.assertFalse(last["halted"])
            self.assertEqual(last["fault"], "abort")
            self.assertEqual(last["fault_tag"], 1)
            self.assertEqual(last["r0"],
                             case["interpreter"]["r0"])
            self.assertEqual(
                last["pc"], EXPECTED[case["label"]][3])
            self.assertNotEqual(last["stack"], [])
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
        receipt_boundaries = r["kernel_check"][
            "overlay"]["boundaries"]
        derived = [b for case in ci.checkpoint_induction_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 2)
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
        elf = ci.FIXTURE.read_bytes()
        diffs = ci.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        # Neighbouring malformed shapes abort too,
        # undecided; the allocation-failure count
        # aborts at a different site (pc 1834).
        count4 = by_label["abort-account-count-four"]
        self.assertEqual(count4["interpreter"]["halt"],
                         "abort")
        self.assertEqual(count4["interpreter"]["steps"],
                         4099)
        self.assertEqual(
            count4["interpreter"]["final_pc"], 1832)
        self.assertFalse(count4["agree"])
        dup3 = by_label["abort-duplicate-index-three"]
        self.assertEqual(dup3["interpreter"]["halt"],
                         "abort")
        self.assertEqual(dup3["interpreter"]["steps"],
                         3891)
        self.assertIn("the index is 3",
                      dup3["interpreter"]["logs"][0])
        oom = by_label["abort-alloc-failure-count-two"]
        self.assertEqual(oom["interpreter"]["halt"],
                         "abort")
        self.assertEqual(oom["interpreter"]["steps"],
                         103)
        self.assertEqual(oom["interpreter"]["final_pc"],
                         1834)
        self.assertEqual(
            oom["interpreter"]["syscalls"],
            {"sol_log_": 1, "abort": 1})
        # The well-formed control logs twice (sol_log_
        # only, no abort) and accepts, model agreeing.
        control = by_label["signed-valid-control"]
        self.assertTrue(control["agree"])
        self.assertTrue(control["interpreter"]["ok"])
        self.assertEqual(control["interpreter"]["steps"],
                         14956)
        self.assertEqual(
            control["interpreter"]["syscalls"],
            {"sol_log_": 2})
        self.assertEqual(
            control["input_diff_offsets_vs_base"], [])


    def test_arbitrary_checkpoint_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        # The chain is an inductive over an arbitrary
        # fuel list, and the composition theorems are
        # proved by induction on it, quantifying over
        # the list sum -- not a fixed checkpoint count.
        self.assertIn("inductive RunningCheckpoints", lean)
        self.assertIn("List Nat \u2192 FState \u2192 Prop", lean)
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        self.assertIn("induction hchain with", lean)
        self.assertIn("ms.sum + k", lean)
        self.assertIn("pre.length = ms.sum", lean)
        self.assertIn(
            "equivalence is not proved", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_boundary_overlays_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ci.FIXTURE.read_bytes()
        cases = ci.checkpoint_induction_cases(elf)
        result = sm.overlay_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["boundaries"]), 2)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ci.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ci.checkpoint_induction_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 5)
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
            ci.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
