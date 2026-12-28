"""Slice guard leg (proof/sbpf_slice_guard.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three new
executions (U+1FB00 legacy computing memo, ed 00
surrogate-lead invalid-continuation memo and f0 90
four-byte-lead invalid-third memo, each flipping a
distinct one-sided conditional jump), the
visited/edge union over the 92 prior kernel-decided
receipt traces plus the new cases, the census
counts, the exact 512-slot entrypoint slice bytes
and guard pc, and the per-case guard-avoidance
facts, compare them against the checked-in receipt,
check the slice-guard theorems are stated in
proof/Sbpf.lean, and kernel-check every chunk
decide, census/bitmap decide, slice-agreement
segment and guard decide and tamper mutant when a
Lean toolchain is present and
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
import sbpf_slice_guard as sg  # noqa: E402
import sbpf_slice_p as sp  # noqa: E402
import sbpf_trace_log as tl  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-slice-guard-2026-12-28.json")

EXPECTED = {
    # label: (steps, chunks, distinct pcs, new sites,
    #         halt, fault, final pc, logs, syscalls,
    #         agree)
    "zero-accounts-legacy-computing-codepoint": (
        21021, 9, 1466, [], "exit", None, 322,
        ['Memo (len 4): "\\u{1fb00}"'],
        {"sol_log_": 1}, True),
    "zero-accounts-surrogate-lead-"
    "invalid-continuation": (
        1014, 1, 904, [], "exit", None, 322,
        ["Invalid UTF-8, from byte 0"],
        {"sol_log_": 1}, True),
    "zero-accounts-four-byte-lead-invalid-third": (
        1021, 1, 911, [], "exit", None, 322,
        ["Invalid UTF-8, from byte 0"],
        {"sol_log_": 1}, True),
}

EXPECTED_COUNTS = [
    7024, 3358,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1428, 382, 585, 0, 556, 65, 202, 10, 130, 0,
    629, 332, 157, 43, 97, 0,
    257, 172, 0, 85, 0, 0,
    544, 202, 472, 195, 72, 7, 67, 2, 5, 5,
]

PRIOR_COUNTS = [
    7024, 3358,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1428, 382, 585, 0, 556, 65, 202, 10, 130, 0,
    629, 332, 154, 43, 100, 0,
    257, 172, 0, 85, 0, 0,
    544, 202, 472, 195, 72, 7, 67, 2, 5, 5,
]

NEW_THEOREMS = sg.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class SliceGuardCases(unittest.TestCase):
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
        # ninety-two to ninety-five across the
        # bridge legs, and unvisited is not
        # unreachable.
        self.assertTrue(any("ninety-five" in u
                            for u in r["unchecked"]))
        self.assertTrue(any(
            "unvisited does not mean" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "4261" in u and "3318" in u
            and "3372" in u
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
        # Slice agreement header and guard facts:
        # guard avoidance holds for the decided
        # traces, the 512-slot entrypoint slice
        # covers only the first 4 steps, and its
        # guard slot 794 is an exit (opcode 0x95).
        self.assertEqual(r["slice_agreement"]["base"],
                         282)
        self.assertEqual(r["slice_agreement"]["n"], 512)
        self.assertEqual(
            r["slice_agreement"]["guard_slot_pc"], 794)
        self.assertEqual(
            r["slice_agreement"]["guard_pc_decided"],
            794)
        self.assertEqual(
            r["slice_agreement"]["guard_slot_opcode"],
            0x95)
        self.assertEqual(len(r["trace_bounds"]), 3)
        for row in r["trace_bounds"]:
            self.assertTrue(
                row["whole_slice_trace_bound_holds"])
            self.assertEqual(row["guard_pc"], 7233)
            self.assertTrue(row["guard_not_in_trace"])
            self.assertEqual(row["pc_max"], 7232)
            self.assertEqual(row["slot_count"], 7233)
            self.assertEqual(
                row["entry_slice_prefix_steps"], 4)
            self.assertEqual(
                row["entry_slice_exit_pc"], 803)
        c = r["census"]
        self.assertEqual(c["prior_case_count"], 92)
        self.assertEqual(c["total_cases"], 95)
        self.assertEqual(c["prior_visited_sites"], 3358)
        self.assertEqual(c["visited_count"], 3358)
        self.assertEqual(c["instruction_starts"], 7024)
        self.assertEqual(c["counts"], EXPECTED_COUNTS)
        self.assertEqual(len(c["counts"]), 44)
        self.assertEqual(
            c["conditional_jump_outcomes"],
            {"unvisited": 332, "both": 157,
             "takenOnly": 43, "fallOnly": 97,
             "noSuccessor": 0})
        self.assertEqual(
            c["ja_outcomes"],
            {"unvisited": 172, "both": 0,
             "takenOnly": 85, "fallOnly": 0,
             "noSuccessor": 0})
        self.assertEqual(c["distinct_edges"], 3590)
        self.assertEqual(c["jump_edge_count"], 539)
        prior = c["prior_census"]
        self.assertEqual(prior["total_cases"], 92)
        self.assertEqual(prior["visited_count"], 3358)
        self.assertEqual(prior["counts"], PRIOR_COUNTS)
        self.assertEqual(
            prior["conditional_jump_outcomes"],
            {"unvisited": 332, "both": 154,
             "takenOnly": 43, "fallOnly": 100,
             "noSuccessor": 0})
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 11)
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
        self.assertEqual(len(overlay["boundaries"]), 8)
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
            [f"slice-agree-seg{i}" for i in range(4)]
            + ["slice-agree-guard"])
        self.assertTrue(all(
            d["ok"] for d in slice_kernel["decides"]))
        self.assertEqual(
            [m["name"]
             for m in slice_kernel["mutants"]],
            ["slice-agree-mutant",
             "slice-agree-guard-mutant"])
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
            set(sg.AXIOM_THEOREMS))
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
                "fpSlice_agreeAt_iff",
                "wholeSlice_agreeAt_iff",
                "wholeSlice_agreeUpTo_iff_guard_not_mem",
                "serEntry_fpSlice_outcome_trace_"
                "of_trace_mem_or_out",
                "serEntry_wholeSlice_outcome_trace_"
                "of_guard_not_mem",
                "serEntry_wholeSlice_outcome_trace_"
                "of_class_ne_fault"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree(self):
        r = load_receipt()
        elf = sg.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = sg.slice_guard_cases(elf)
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
            # All three cases agree with the
            # acceptance model (legacy computing
            # codepoint accepted and logged escaped;
            # both invalid-UTF-8 memos rejected).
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
             for c in cases], [1, 1, 1])
        self.assertEqual(
            [c["interpreter"]["r0"] for c in cases],
            [0, 12884901888, 12884901888])
        # Trace bounds re-derive from the decided
        # traces.
        whole = wt.whole_text(elf)
        self.assertEqual(sg.trace_bounds(cases, whole),
                         r["trace_bounds"])
        # The exact slice bytes re-derive from the
        # pinned text and hash to the receipt pin.
        slots = sg.slice_slots(elf)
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
        elf = sg.FIXTURE.read_bytes()
        cases = sg.slice_guard_cases(elf)
        # census_data re-ties every prior receipt
        # trace to its kernel-decided chunks (trace
        # sha, chunk coverage, packed segments)
        # before counting it, excludes this leg's
        # own receipt by name, and includes every
        # earlier census leg.
        derived = sg.census_data(elf, cases)
        self.assertEqual(derived, r["census"])
        c = derived
        self.assertEqual(len(c["prior_cases"]), 92)
        self.assertEqual(
            len({row["label"]
                 for row in c["prior_cases"]}), 92)
        receipts = {row["receipt"]
                    for row in c["prior_cases"]}
        self.assertNotIn(sg.OWN_RECEIPT, receipts)
        for name in (
                "memo-site-census-2026-12-27.json",
                "memo-deserialize-2026-12-27.json",
                "memo-census-push-2026-12-27.json",
                "memo-serialized-entry-2026-12-28.json",
                "memo-census-abort-2026-12-28.json",
                "memo-slice-correspondence-2026-12-28.json",
                "memo-outcome-class-2026-12-28.json",
                "memo-trace-log-2026-12-28.json",
                "memo-outcome-trace-2026-12-28.json",
                "memo-slice-p-2026-12-28.json"):
            self.assertIn(name, receipts)
        # The earlier census legs still snapshot
        # their prior counts: this receipt is in
        # their later-receipt exclusions.
        self.assertIn(sg.OWN_RECEIPT,
                      sc.LATER_RECEIPTS)
        self.assertEqual(len(sc.prior_cases()), 62)
        self.assertEqual(len(cp.prior_cases()), 68)
        self.assertEqual(len(se.prior_cases()), 71)
        self.assertEqual(len(ca.prior_cases()), 74)
        self.assertEqual(len(es.prior_cases()), 77)
        self.assertEqual(len(oc.prior_cases()), 80)
        self.assertEqual(len(tl.prior_cases()), 83)
        self.assertEqual(len(ot.prior_cases()), 86)
        self.assertEqual(len(sp.prior_cases()), 89)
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
        # (edge, is_taken): 4261, 3318 and 3372
        # flip via their taken successors
        # (fallthrough already observed), so all
        # three are now both-successors.
        for edge, is_taken in (
                ((4261, 4297), True),
                ((3318, 3284), True),
                ((3372, 3405), True)):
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
        elf = sg.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        for case in sg.slice_guard_cases(elf):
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
        derived = [b for case in sg.slice_guard_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 8)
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
        elf = sg.FIXTURE.read_bytes()
        diffs = sg.differentials(elf, r["census"])
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        for label in (
                "zero-accounts-legacy-computing-next",
                "zero-accounts-before-legacy-computing",
                "zero-accounts-surrogate-lead-7f",
                "zero-accounts-private-use-lead-"
                "invalid-continuation",
                "zero-accounts-four-byte-lead-f1-"
                "invalid-third",
                "zero-accounts-four-byte-lead-f4-"
                "invalid-continuation"):
            row = by_label[label]
            self.assertEqual(
                row["new_sites_vs_decided_census"], [],
                label)
            self.assertTrue(row["agree"], label)

    def test_fragments_render(self):
        r = load_receipt()
        elf = sg.FIXTURE.read_bytes()
        census_fragment = sc.render_census_fragment(
            elf, r["census"],
            generator="sbpf_slice_guard.py")
        self.assertIn("siteCensus censusPackedText 7233",
                      census_fragment)
        self.assertIn(str(EXPECTED_COUNTS),
                      census_fragment)
        self.assertIn("sbpf_slice_guard.py",
                      census_fragment)
        loaded = sbpf.load_program(elf)
        self.assertIn(wt.packed_literal(loaded["text"]),
                      census_fragment)
        self.assertIn(r["census"]["visited_bitmap_hex"],
                      census_fragment)
        bitmap_fragment = sc.render_bitmap_fragment(
            r["census"], generator="sbpf_slice_guard.py")
        self.assertIn("sitesBitmap censusVisited",
                      bitmap_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="bitmap",
                generator="sbpf_slice_guard.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="edge",
                generator="sbpf_slice_guard.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_bitmap_fragment(
                r["census"], tamper=True,
                generator="sbpf_slice_guard.py"),
            bitmap_fragment)
        with self.assertRaises(ValueError):
            sc.render_census_fragment(
                elf, r["census"], tamper="nope")
        whole = wt.whole_text(elf)
        for seg in range(4):
            fragment = sg.render_slice_agreement_fragment(
                elf, whole, seg)
            self.assertIn("ProgAgreeAt", fragment)
            self.assertIn("progOfSlice 282", fragment)
            self.assertIn(
                f"{282 + seg * 128} + i", fragment)
            self.assertNotEqual(
                sg.render_slice_agreement_fragment(
                    elf, whole, seg, tamper=True),
                fragment)
        guard_fragment = \
            sg.render_slice_agreement_fragment(
                elf, whole, 0, guard=True)
        self.assertIn("ProgAgreeAt", guard_fragment)
        self.assertIn("sliceGuardProg 794",
                      guard_fragment)
        self.assertNotEqual(
            sg.render_slice_agreement_fragment(
                elf, whole, 0, tamper=True, guard=True),
            guard_fragment)

    def test_slice_guard_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        self.assertIn("def ProgAgreeAt", lean)
        self.assertIn("def AgreeUpTo", lean)
        self.assertIn("def fpSliceSlots", lean)
        self.assertIn("equivalence is not proved", lean)
        self.assertIn(
            "unvisited does not mean unreachable", lean)
        self.assertIn("sbpf_slice_guard.py", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_census_and_bitmap_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sg.FIXTURE.read_bytes()
        cases = sg.slice_guard_cases(elf)
        data = sg.census_data(elf, cases)
        result = sc.census_kernel_check(
            elf, data, generator="sbpf_slice_guard.py")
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
        elf = sg.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = sg.slice_guard_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 11)
        self.assertEqual(len(result["mutants"]), 6)
        overlay = sm.overlay_kernel_check(cases)
        self.assertTrue(overlay["ok"], overlay)
        self.assertEqual(len(overlay["boundaries"]), 8)
        self.assertEqual(len(overlay["mutants"]), 1)

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_slice_agreement_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sg.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        result = sg.slice_agreement_kernel_check(
            elf, whole)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["decides"]), 5)
        self.assertEqual(len(result["mutants"]), 2)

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
            sg.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
