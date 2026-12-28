"""Census / abort push leg
(proof/sbpf_census_abort.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three new
executions (single four-byte lead, truncated
four-byte, wrapped-data-length compact accounts
aborting in the deserializer), the visited/edge
union over the 74 prior kernel-decided receipt
traces plus the new cases, and the census counts,
compare them against the checked-in receipt, check
the census restriction theorems are stated in
proof/Sbpf.lean, and kernel-check every chunk
decide, census/bitmap decide and tamper mutant when
a Lean toolchain is present and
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

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_census_abort as ca  # noqa: E402
import sbpf_census_push as cp  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_serialized_entry as se  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_site_census as sc  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-census-abort-2026-12-28.json")

EXPECTED = {
    # label: (steps, chunks, distinct pcs, new sites,
    #         halt, fault, final pc, logs, syscalls,
    #         agree)
    "zero-accounts-single-four-byte-lead": (
        1005, 1, 895, [3300], "exit", None, 322,
        ["Invalid UTF-8, from byte 0"],
        {"sol_log_": 1}, True),
    "zero-accounts-truncated-four-byte": (
        1017, 1, 907, [3367], "exit", None, 322,
        ["Invalid UTF-8, from byte 0"],
        {"sol_log_": 1}, True),
    "wrapped-datalen-compact-accounts-alloc-abort": (
        432, 1, 296, [991, 992, 1075, 1076],
        "abort", "abort", 1834,
        ["Error: memory allocation failed, "
         "out of memory"],
        {"sol_log_": 1, "abort": 1}, False),
}

EXPECTED_COUNTS = [
    7024, 3350,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1425, 380, 583, 0, 556, 65, 201, 10, 130, 0,
    629, 333, 135, 45, 116, 0,
    257, 173, 0, 84, 0, 0,
    544, 201, 472, 194, 72, 7, 67, 2, 5, 5,
]

PRIOR_COUNTS = [
    7024, 3344,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1423, 377, 583, 0, 556, 65, 200, 10, 130, 0,
    629, 333, 132, 48, 116, 0,
    257, 176, 0, 81, 0, 0,
    544, 200, 472, 193, 72, 7, 67, 2, 5, 5,
]

NEW_THEOREMS = ca.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class CensusAbortCases(unittest.TestCase):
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
        # seventy-four to seventy-seven across the
        # bridge legs, and unvisited is not
        # unreachable.
        self.assertTrue(any("seventy-seven" in u
                            for u in r["unchecked"]))
        self.assertTrue(any(
            "unvisited does not mean" in u
            and "973" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "0xaf" in u and "2985" in u
            and "2992" in u
            for u in r["unchecked"]))
        self.assertTrue(any(
            "67 abort" in u and "1834" in u
            for u in r["unchecked"]))
        c = r["census"]
        self.assertEqual(c["prior_case_count"], 74)
        self.assertEqual(c["total_cases"], 77)
        self.assertEqual(c["prior_visited_sites"], 3344)
        self.assertEqual(c["visited_count"], 3350)
        self.assertEqual(c["instruction_starts"], 7024)
        self.assertEqual(c["counts"], EXPECTED_COUNTS)
        self.assertEqual(len(c["counts"]), 44)
        self.assertEqual(
            c["conditional_jump_outcomes"],
            {"unvisited": 333, "both": 135,
             "takenOnly": 45, "fallOnly": 116,
             "noSuccessor": 0})
        self.assertEqual(
            c["ja_outcomes"],
            {"unvisited": 173, "both": 0,
             "takenOnly": 84, "fallOnly": 0,
             "noSuccessor": 0})
        self.assertEqual(c["distinct_edges"], 3560)
        self.assertEqual(c["jump_edge_count"], 515)
        # The prior (74-execution) census is the
        # unchanged serialized-entry count list.
        prior = c["prior_census"]
        self.assertEqual(prior["total_cases"], 74)
        self.assertEqual(prior["visited_count"], 3344)
        self.assertEqual(prior["counts"], PRIOR_COUNTS)
        self.assertEqual(
            prior["conditional_jump_outcomes"],
            {"unvisited": 333, "both": 132,
             "takenOnly": 48, "fallOnly": 116,
             "noSuccessor": 0})
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 3)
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
        self.assertEqual(len(overlay["boundaries"]), 0)
        self.assertEqual(len(overlay["mutants"]), 0)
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
        self.assertTrue(
            r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(ca.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"],
                         [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("3350 of 7024", summary)
        self.assertIn("47.7%", summary)
        for name in (
                "mem_trace_of_mem_traceEdges",
                "branchOutcome_both_append_visited_edges",
                "visited_count_append_mono_bounded"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree(self):
        r = load_receipt()
        elf = ca.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = ca.abort_cases(elf)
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
            # The two well-formed UTF-8 cases agree
            # with the acceptance model
            # (InvalidInstructionData); the malformed
            # compact case disagrees by design (model
            # accepts, ELF aborts in the
            # deserializer).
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
            self.assertEqual(len(interp["trace"]), steps)
            self.assertLess(interp["pc_max"],
                            ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
        # The compact case's input re-derives from
        # the wrapped-data-length construction.
        compact = cases[2]
        self.assertEqual(compact["input_len"], 65330)
        self.assertEqual(
            compact["input_sha256"],
            hashlib.sha256(ca.compact_buf(
                chain.b58decode(mb.MEMO_PROGRAM_ID),
                ca.COMPACT_ACCOUNTS)).hexdigest())
        last = compact["chunks"][-1]["end"]
        self.assertFalse(last["halted"])
        self.assertEqual(last["fault"], "abort")
        self.assertEqual(last["fault_tag"], 1)
        self.assertEqual(last["pc"], 1834)

    def test_census_rederives(self):
        r = load_receipt()
        elf = ca.FIXTURE.read_bytes()
        cases = ca.abort_cases(elf)
        # census_data re-ties every prior receipt
        # trace to its kernel-decided chunks (trace
        # sha, chunk coverage, packed segments)
        # before counting it, excludes this leg's
        # own receipt by name, and includes the site
        # census, deserialization, census-push and
        # serialized-entry receipts.
        derived = ca.census_data(elf, cases)
        self.assertEqual(derived, r["census"])
        c = derived
        self.assertEqual(len(c["prior_cases"]), 74)
        self.assertEqual(
            len({row["label"]
                 for row in c["prior_cases"]}), 74)
        receipts = {row["receipt"]
                    for row in c["prior_cases"]}
        self.assertNotIn(ca.OWN_RECEIPT, receipts)
        self.assertIn("memo-site-census-2026-12-27.json",
                      receipts)
        self.assertIn(
            "memo-deserialize-2026-12-27.json", receipts)
        self.assertIn(
            "memo-census-push-2026-12-27.json", receipts)
        self.assertIn(
            "memo-serialized-entry-2026-12-28.json",
            receipts)
        # The earlier census legs still snapshot
        # their 62 prior / 65 total, 68 prior / 71
        # total and 71 prior / 74 total: this receipt
        # is in their later-receipt exclusions.
        self.assertIn(ca.OWN_RECEIPT,
                      sc.LATER_RECEIPTS)
        self.assertEqual(len(sc.prior_cases()), 62)
        self.assertEqual(len(cp.prior_cases()), 68)
        self.assertEqual(len(se.prior_cases()), 71)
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
        for edge in ((3299, 3300), (3366, 3367),
                     (990, 991)):
            self.assertIn(list(edge), c["jump_edges"])
            decoded_a = sbpf_slice.decode_slot(
                slots[edge[0]], slots[edge[0] + 1])
            self.assertEqual(decoded_a["kind"], "jump")
            self.assertNotEqual(decoded_a["code"], 0)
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
        elf = ca.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        for case in ca.abort_cases(elf):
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
        derived = [b for case in ca.abort_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 0)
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
        elf = ca.FIXTURE.read_bytes()
        diffs = ca.differentials(elf, r["census"])
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        # The 670-slot compact shape reaches the
        # other allocation-failure cleanup sites,
        # which no decided execution visits; the
        # 690-slot shape is past the capacity cliff
        # and reaches no new site; the
        # replacement-character memo flips one-sided
        # jumps without a new site.
        below = by_label[
            "wrapped-datalen-compact-accounts-670"]
        self.assertEqual(
            below["new_sites_vs_decided_census"],
            [973, 974])
        self.assertEqual(
            below["interpreter"]["halt"], "abort")
        self.assertEqual(
            below["interpreter"]["final_pc"], 1834)
        above = by_label[
            "wrapped-datalen-compact-accounts-690"]
        self.assertEqual(
            above["new_sites_vs_decided_census"], [])
        self.assertEqual(
            above["interpreter"]["steps"], 105)
        fffd = by_label["zero-accounts-replacement-char"]
        self.assertEqual(
            fffd["new_sites_vs_decided_census"], [])
        self.assertTrue(fffd["agree"])
        self.assertEqual(
            fffd["interpreter"]["logs"],
            ["Memo (len 3): \"�\""])

    def test_fragments_render(self):
        r = load_receipt()
        elf = ca.FIXTURE.read_bytes()
        census_fragment = sc.render_census_fragment(
            elf, r["census"],
            generator="sbpf_census_abort.py")
        self.assertIn("siteCensus censusPackedText 7233",
                      census_fragment)
        self.assertIn(str(EXPECTED_COUNTS),
                      census_fragment)
        self.assertIn("sbpf_census_abort.py",
                      census_fragment)
        loaded = sbpf.load_program(elf)
        self.assertIn(wt.packed_literal(loaded["text"]),
                      census_fragment)
        self.assertIn(r["census"]["visited_bitmap_hex"],
                      census_fragment)
        bitmap_fragment = sc.render_bitmap_fragment(
            r["census"], generator="sbpf_census_abort.py")
        self.assertIn("sitesBitmap censusVisited",
                      bitmap_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="bitmap",
                generator="sbpf_census_abort.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="edge",
                generator="sbpf_census_abort.py"),
            census_fragment)
        self.assertNotEqual(
            sc.render_bitmap_fragment(
                r["census"], tamper=True,
                generator="sbpf_census_abort.py"),
            bitmap_fragment)
        with self.assertRaises(ValueError):
            sc.render_census_fragment(
                elf, r["census"], tamper="nope")

    def test_census_abort_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        self.assertIn("equivalence is not proved", lean)
        self.assertIn(
            "unvisited does not mean unreachable", lean)
        self.assertIn("sbpf_census_abort.py", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_census_and_bitmap_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ca.FIXTURE.read_bytes()
        cases = ca.abort_cases(elf)
        data = ca.census_data(elf, cases)
        result = sc.census_kernel_check(
            elf, data, generator="sbpf_census_abort.py")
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
        elf = ca.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ca.abort_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 3)
        self.assertEqual(len(result["mutants"]), 6)
        overlay = sm.overlay_kernel_check(cases)
        self.assertTrue(overlay["ok"], overlay)
        self.assertEqual(len(overlay["boundaries"]), 0)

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
            ca.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
