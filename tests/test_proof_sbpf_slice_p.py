"""Slice hypothesis P leg (proof/sbpf_slice_p.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three new
executions (U+E0001 language-tag memo, U+20000 CJK
extension B memo and the signer data-length field
rewritten to one, each flipping a distinct one-sided
conditional jump), the visited/edge union over the
89 prior kernel-decided receipt traces plus the new
cases, the census counts, the exact 512-slot
entrypoint slice bytes and the per-case trace bounds,
compare them against the checked-in receipt, check
the slice-P theorems are stated in proof/Sbpf.lean,
and kernel-check every chunk decide, census/bitmap
decide, slice-agreement segment and tamper mutant
when a Lean toolchain is present and
MERIDIAN_KERNEL_TESTS=1.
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
import sbpf  # noqa: E402
import sbpf_census_abort as ca  # noqa: E402
import sbpf_census_push as cp  # noqa: E402
import sbpf_entrypoint_slice as es  # noqa: E402
import sbpf_outcome_class as oc  # noqa: E402
import sbpf_outcome_trace as ot  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_serialized_entry as se  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_site_census as sc  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_slice_p as sp  # noqa: E402
import sbpf_trace_log as tl  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-slice-p-2026-12-28.json")

EXPECTED = {
    # label: (steps, chunks, distinct pcs, new sites,
    #         halt, fault, final pc, logs, syscalls,
    #         agree)
    "zero-accounts-language-tag-codepoint": (
        2278, 1, 1332, [], "exit", None, 322,
        ['Memo (len 4): "\\u{e0001}"'],
        {"sol_log_": 1}, True),
    "zero-accounts-cjk-ext-b-codepoint": (
        1579, 1, 1187, [], "exit", None, 322,
        ['Memo (len 4): "\U00020000"'],
        {"sol_log_": 1}, True),
    "signer-data-length-field-one": (
        14172, 6, 1976, [], "exit", None, 322,
        ["Signed by "
         "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx",
         "Invalid UTF-8, from byte 4"],
        {"sol_log_": 2}, False),
}

EXPECTED_COUNTS = [
    7024, 3358,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1428, 382, 585, 0, 556, 65, 202, 10, 130, 0,
    629, 332, 154, 43, 100, 0,
    257, 172, 0, 85, 0, 0,
    544, 202, 472, 195, 72, 7, 67, 2, 5, 5,
]

PRIOR_COUNTS = [
    7024, 3358,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1428, 382, 585, 0, 556, 65, 202, 10, 130, 0,
    629, 332, 151, 43, 103, 0,
    257, 172, 0, 85, 0, 0,
    544, 202, 472, 195, 72, 7, 67, 2, 5, 5,
]

NEW_THEOREMS = sp.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class SlicePCases(unittest.TestCase):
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
        # eighty-nine to ninety-two across the
        # bridge legs, and unvisited is not
        # unreachable.
        self.assertTrue(any("ninety-two" in u
                            for u in r["unchecked"]))
        self.assertTrue(any(
            "unvisited does not mean" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "4408" in u and "4440" in u
            and "3348" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "what remains assumed" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "0xaf" in u and "2985" in u
            and "2992" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "67 abort" in u and "1834" in u
            for u in r["unchecked"]))
        # Slice agreement header and trace bounds:
        # the whole-text bound holds for the decided
        # traces, the 512-slot entrypoint slice
        # covers only the first 4 steps.
        self.assertEqual(r["slice_agreement"]["base"],
                         282)
        self.assertEqual(r["slice_agreement"]["n"], 512)
        self.assertEqual(
            r["slice_agreement"]["guard_slot_pc"], 794)
        self.assertEqual(len(r["trace_bounds"]), 3)
        for row in r["trace_bounds"]:
            self.assertTrue(
                row["whole_slice_trace_bound_holds"])
            self.assertEqual(row["pc_max"], 7232)
            self.assertEqual(row["slot_count"], 7233)
            self.assertEqual(
                row["entry_slice_prefix_steps"], 4)
            self.assertEqual(
                row["entry_slice_exit_pc"], 803)
        c = r["census"]
        self.assertEqual(c["prior_case_count"], 89)
        self.assertEqual(c["total_cases"], 92)
        self.assertEqual(c["prior_visited_sites"], 3358)
        self.assertEqual(c["visited_count"], 3358)
        self.assertEqual(c["instruction_starts"], 7024)
        self.assertEqual(c["counts"], EXPECTED_COUNTS)
        self.assertEqual(len(c["counts"]), 44)
        self.assertEqual(
            c["conditional_jump_outcomes"],
            {"unvisited": 332, "both": 154,
             "takenOnly": 43, "fallOnly": 100,
             "noSuccessor": 0})
        self.assertEqual(
            c["ja_outcomes"],
            {"unvisited": 172, "both": 0,
             "takenOnly": 85, "fallOnly": 0,
             "noSuccessor": 0})
        self.assertEqual(c["distinct_edges"], 3587)
        self.assertEqual(c["jump_edge_count"], 536)
        prior = c["prior_census"]
        self.assertEqual(prior["total_cases"], 89)
        self.assertEqual(prior["visited_count"], 3358)
        self.assertEqual(prior["counts"], PRIOR_COUNTS)
        self.assertEqual(
            prior["conditional_jump_outcomes"],
            {"unvisited": 332, "both": 151,
             "takenOnly": 43, "fallOnly": 103,
             "noSuccessor": 0})
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 8)
        self.assertTrue(all(
            ch["ok"]
            for ch in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 6)
        self.assertTrue(all(m["rejected"]
                            for m in mutants))
        self.assertTrue(all(m["output_tail"].strip()
                            for m in mutants))
        overlay = r["kernel_check"]["overlay"]
        self.assertTrue(overlay["ok"])
        self.assertEqual(len(overlay["boundaries"]), 5)
        self.assertEqual(len(overlay["mutants"]), 1)
        self.assertTrue(all(m["rejected"]
                            for m in overlay["mutants"]))
        census_kernel = r["kernel_check"]["census"]
        self.assertTrue(census_kernel["ok"])
        self.assertEqual(
            [d["name"]
             for d in census_kernel["decides"]],
            ["census", "bitmap"])
        self.assertTrue(all(
            d["ok"] for d in census_kernel["decides"]))
        self.assertEqual(
            [m["name"]
             for m in census_kernel["mutants"]],
            ["census-mutant-bitmap",
             "census-mutant-edge", "bitmap-mutant"])
        self.assertTrue(all(
            m["rejected"]
            for m in census_kernel["mutants"]))
        self.assertTrue(all(
            m["output_tail"].strip()
            for m in census_kernel["mutants"]))
        slice_kernel = r["kernel_check"][
            "slice_agreement"]
        self.assertTrue(slice_kernel["ok"])
        self.assertEqual(
            [d["name"]
             for d in slice_kernel["decides"]],
            [f"slice-agree-seg{i}" for i in range(4)])
        self.assertTrue(all(
            d["ok"] for d in slice_kernel["decides"]))
        self.assertEqual(
            [m["name"]
             for m in slice_kernel["mutants"]],
            ["slice-agree-mutant"])
        self.assertTrue(all(
            m["rejected"]
            for m in slice_kernel["mutants"]))
        self.assertTrue(all(
            m["output_tail"].strip()
            for m in slice_kernel["mutants"]))
        self.assertTrue(
            r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(sp.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"],
                         [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("3358 of 7024", summary)
        self.assertIn("47.8%", summary)
        for name in (
                "slice_invariant_iff_agreeUpTo_all",
                "fpSlice_agreeAt",
                "agreeUpTo_of_trace_mem",
                "serEntry_fpSlice_outcome_trace_"
                "of_trace_bound",
                "serEntry_wholeSlice_outcome_trace_"
                "of_trace_bound"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree(self):
        r = load_receipt()
        elf = sp.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = sp.slice_p_cases(elf)
        self.assertEqual(
            [ss._public_case(c) for c in cases],
            r["cases"])
        self.assertEqual([c["label"] for c in cases],
                         list(EXPECTED))
        contributions = {
            row["label"]: row
            for row in r["census"]
            ["new_case_contributions"]}
        for case in cases:
            (steps, chunks, distinct, new_sites,
             halt, fault, final_pc, logs, syscalls,
             agree) = EXPECTED[case["label"]]
            interp = case["interpreter"]
            # The codepoint cases agree with the
            # acceptance model; the malformed
            # data-length case does not.
            self.assertEqual(case["agree"], agree,
                             case["label"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(
                interp["trace_distinct_pcs"], distinct)
            self.assertEqual(interp["halt"], halt)
            self.assertEqual(interp["fault"], fault)
            self.assertEqual(interp["final_pc"], final_pc)
            self.assertEqual(interp["logs"], logs)
            self.assertEqual(interp["syscalls"], syscalls)
            self.assertEqual(
                contributions[case["label"]]
                ["new_sites_vs_prior_and_earlier_new"],
                new_sites)
            # Each case contributes exactly one new
            # edge: the missing successor of the
            # one-sided jump it flips.
            self.assertEqual(
                contributions[case["label"]]
                ["new_edges_vs_prior_and_earlier_new"], 1)
            self.assertEqual(len(interp["trace"]), steps)
            self.assertLess(interp["pc_max"],
                            ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
        self.assertEqual(
            [len(c["interpreter"]["logs"])
             for c in cases], [1, 1, 2])
        self.assertEqual(
            [c["interpreter"]["r0"] for c in cases],
            [0, 0, 12884901888])
        # Trace bounds re-derive from the decided
        # traces.
        whole = wt.whole_text(elf)
        self.assertEqual(sp.trace_bounds(cases, whole),
                         r["trace_bounds"])
        # The exact slice bytes re-derive from the
        # pinned text and hash to the receipt pin.
        slots = sp.slice_slots(elf)
        self.assertEqual(len(slots), 513)
        loaded = sbpf.load_program(elf)
        text = loaded["text"]
        self.assertEqual(
            b"".join(slots), text[282 * 8:795 * 8])
        self.assertEqual(
            hashlib.sha256(b"".join(slots)).hexdigest(),
            r["slice_agreement"]["slots_sha256"])

    def test_census_rederives(self):
        r = load_receipt()
        elf = sp.FIXTURE.read_bytes()
        cases = sp.slice_p_cases(elf)
        # census_data re-ties every prior receipt
        # trace to its kernel-decided chunks (trace
        # sha, chunk coverage, packed segments)
        # before counting it, excludes this leg's
        # own receipt by name, and includes every
        # earlier census leg.
        derived = sp.census_data(elf, cases)
        self.assertEqual(derived, r["census"])
        c = derived
        self.assertEqual(len(c["prior_cases"]), 89)
        self.assertEqual(
            len({row["label"]
                 for row in c["prior_cases"]}), 89)
        receipts = {row["receipt"]
                    for row in c["prior_cases"]}
        self.assertNotIn(sp.OWN_RECEIPT, receipts)
        for name in (
                "memo-site-census-2026-12-27.json",
                "memo-deserialize-2026-12-27.json",
                "memo-census-push-2026-12-27.json",
                "memo-serialized-entry-2026-12-28.json",
                "memo-census-abort-2026-12-28.json",
                "memo-slice-correspondence-2026-12-28.json",
                "memo-outcome-class-2026-12-28.json",
                "memo-trace-log-2026-12-28.json",
                "memo-outcome-trace-2026-12-28.json"):
            self.assertIn(name, receipts)
        # The earlier census legs still snapshot
        # their prior counts: this receipt is in
        # their later-receipt exclusions.
        self.assertIn(sp.OWN_RECEIPT,
                      sc.LATER_RECEIPTS)
        self.assertEqual(len(sc.prior_cases()), 62)
        self.assertEqual(len(cp.prior_cases()), 68)
        self.assertEqual(len(se.prior_cases()), 71)
        self.assertEqual(len(ca.prior_cases()), 74)
        self.assertEqual(len(es.prior_cases()), 77)
        self.assertEqual(len(oc.prior_cases()), 80)
        self.assertEqual(len(tl.prior_cases()), 83)
        self.assertEqual(len(ot.prior_cases()), 86)
        visited = c["visited_sites"]
        self.assertEqual(visited, sorted(set(visited)))
        self.assertEqual(
            int(c["visited_bitmap_hex"], 16),
            sum(1 << pc for pc in visited))
        self.assertEqual(
            c["visited_sha256"],
            hashlib.sha256(json.dumps(
                visited).encode()).hexdigest())
        counts = c["counts"]
        self.assertEqual(sum(counts[2:12]),
                         c["instruction_starts"])
        self.assertEqual(sum(counts[12:22]),
                         c["visited_count"])
        self.assertEqual(sum(counts[23:28]), counts[22])
        self.assertEqual(sum(counts[29:34]), counts[28])
        for row, total, seen in zip(
                c["kind_rows"], counts[2:12],
                counts[12:22], strict=True):
            self.assertEqual(row["total"], total)
            self.assertEqual(row["visited"], seen)
            self.assertLessEqual(seen, total)
        # Independent outcome recomputation from the
        # visited list, jump-edge list and decoded
        # starts, plus the new conditional-jump
        # successors each case contributes.
        loaded = sbpf.load_program(elf)
        text = loaded["text"]
        slots = [text[i * 8:i * 8 + 8]
                 for i in range(len(text) // 8)]
        starts = sbpf_slice.instruction_starts(slots)
        self.assertTrue(set(visited) <= set(starts))
        successors = {}
        for a, b in c["jump_edges"]:
            successors.setdefault(a, set()).add(b)
            decoded_a = sbpf_slice.decode_slot(
                slots[a], slots[a + 1])
            self.assertEqual(decoded_a["kind"], "jump")
        # (edge, is_taken): 4408, 4440 and 3348
        # flip via their taken successors
        # (fallthrough already observed), so all
        # three are now both-successors.
        for edge, is_taken in (
                ((4408, 4401), True),
                ((4440, 4442), True),
                ((3348, 3284), True)):
            self.assertIn(list(edge), c["jump_edges"])
            decoded_a = sbpf_slice.decode_slot(
                slots[edge[0]], slots[edge[0] + 1])
            self.assertEqual(decoded_a["kind"], "jump")
            self.assertNotEqual(decoded_a["code"], 0)
            if is_taken:
                self.assertEqual(
                    edge[1],
                    edge[0] + 1 + decoded_a["off"])
                self.assertIn(edge[0] + 1,
                              successors[edge[0]])
            else:
                self.assertEqual(edge[1], edge[0] + 1)
                self.assertIn(
                    edge[0] + 1 + decoded_a["off"],
                    successors[edge[0]])
        outcomes = {"unvisited": 0, "both": 0,
                    "takenOnly": 0, "fallOnly": 0,
                    "noSuccessor": 0}
        for pc in starts:
            decoded = sbpf_slice.decode_slot(
                slots[pc],
                slots[pc + 1]
                if pc + 1 < len(slots) else b"\0" * 8)
            if decoded["kind"] != "jump" \
                    or decoded["code"] == 0:
                continue
            if pc not in visited:
                outcomes["unvisited"] += 1
                continue
            seen = successors.get(pc, set())
            taken = pc + 1 + decoded["off"] in seen
            fall = pc + 1 in seen
            if taken and fall:
                outcomes["both"] += 1
            elif taken:
                outcomes["takenOnly"] += 1
            elif fall:
                outcomes["fallOnly"] += 1
            else:
                outcomes["noSuccessor"] += 1
        self.assertEqual(
            outcomes, c["conditional_jump_outcomes"])
        self.assertEqual(c["jump_offset_zero_sites"],
                         [])
        opcode = c["opcode_census_python_only"]
        self.assertEqual(
            opcode["distinct_opcodes_total"], 43)
        self.assertEqual(
            opcode["distinct_opcodes_visited"], 42)
        self.assertEqual(
            opcode["unvisited_opcodes"],
            [{"opcode": "0xaf", "sites": [2985, 2992]}])

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = sp.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        for case in sp.slice_p_cases(elf):
            self.assertEqual(
                b"".join(ss.pages_of(case["_buf"])),
                case["_buf"])
            chunks = case["chunks"]
            self.assertEqual(
                sum(ch["steps"] for ch in chunks),
                case["interpreter"]["steps"])
            init = chunks[0]["init"]
            self.assertEqual(init["pc"],
                             whole["entry_pc"])
            self.assertEqual(init["stack"], [])
            self.assertEqual(init["writes"], [])
            self.assertEqual(init["logs"], [])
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
            last = chunks[-1]["end"]
            self.assertEqual(
                last["pc"],
                case["interpreter"]["final_pc"])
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
        derived = [b for case in sp.slice_p_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 5)
        for got, want in zip(derived, receipt_boundaries,
                             strict=True):
            for key in ("case", "boundary",
                        "history_entries",
                        "history_bytes",
                        "compact_entries",
                        "compact_bytes"):
                self.assertEqual(got[key], want[key], key)

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = sp.FIXTURE.read_bytes()
        diffs = sp.differentials(elf, r["census"])
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        for label in (
                "zero-accounts-language-tag-base",
                "zero-accounts-cjk-ext-b-next",
                "zero-accounts-tag-space",
                "zero-accounts-linear-b-codepoint",
                "signer-data-length-field-two"):
            row = by_label[label]
            self.assertEqual(
                row["new_sites_vs_decided_census"], [],
                label)
        for label in (
                "zero-accounts-language-tag-base",
                "zero-accounts-cjk-ext-b-next",
                "zero-accounts-tag-space",
                "zero-accounts-linear-b-codepoint"):
            self.assertTrue(by_label[label]["agree"],
                            label)
        self.assertFalse(
            by_label["signer-data-length-field-two"]
            ["agree"])

    def test_fragments_render(self):
        r = load_receipt()
        elf = sp.FIXTURE.read_bytes()
        census_fragment = sc.render_census_fragment(
            elf, r["census"],
            generator="sbpf_slice_p.py")
        self.assertIn("siteCensus censusPackedText 7233",
                      census_fragment)
        self.assertIn(str(EXPECTED_COUNTS),
                      census_fragment)
        self.assertIn("sbpf_slice_p.py",
                      census_fragment)
        loaded = sbpf.load_program(elf)
        self.assertIn(wt.packed_literal(loaded["text"]),
                      census_fragment)
        self.assertIn(r["census"]["visited_bitmap_hex"],
                      census_fragment)
        bitmap_fragment = sc.render_bitmap_fragment(
            r["census"], generator="sbpf_slice_p.py")
        self.assertIn("sitesBitmap censusVisited",
                      bitmap_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="bitmap",
                generator="sbpf_slice_p.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="edge",
                generator="sbpf_slice_p.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_bitmap_fragment(
                r["census"], tamper=True,
                generator="sbpf_slice_p.py"),
            bitmap_fragment)
        with self.assertRaises(ValueError):
            sc.render_census_fragment(
                elf, r["census"], tamper="nope")
        whole = wt.whole_text(elf)
        for seg in range(4):
            fragment = sp.render_slice_agreement_fragment(
                elf, whole, seg)
            self.assertIn("ProgAgreeAt", fragment)
            self.assertIn("progOfSlice 282", fragment)
            self.assertIn(
                f"{282 + seg * 128} + i", fragment)
            self.assertNotEqual(
                sp.render_slice_agreement_fragment(
                    elf, whole, seg, tamper=True),
                fragment)

    def test_slice_p_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        self.assertIn("def ProgAgreeAt", lean)
        self.assertIn("def AgreeUpTo", lean)
        self.assertIn("def fpSliceSlots", lean)
        self.assertIn("equivalence is not proved", lean)
        self.assertIn(
            "unvisited does not mean unreachable", lean)
        self.assertIn("sbpf_slice_p.py", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_census_and_bitmap_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sp.FIXTURE.read_bytes()
        cases = sp.slice_p_cases(elf)
        data = sp.census_data(elf, cases)
        result = sc.census_kernel_check(
            elf, data, generator="sbpf_slice_p.py")
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertTrue(all(
            d["ok"] for d in result["decides"]))
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sp.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = sp.slice_p_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 8)
        self.assertEqual(len(result["mutants"]), 6)
        overlay = sm.overlay_kernel_check(cases)
        self.assertTrue(overlay["ok"], overlay)
        self.assertEqual(len(overlay["boundaries"]), 5)
        self.assertEqual(len(overlay["mutants"]), 1)

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_slice_agreement_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sp.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        result = sp.slice_agreement_kernel_check(
            elf, whole)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["decides"]), 4)
        self.assertEqual(len(result["mutants"]), 1)

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_theorem_axioms_standard_only_no_escapes(
            self):
        audit = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(audit["escapes"], [])
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        axioms = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            sp.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
