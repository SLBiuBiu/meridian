"""Reachable-site census leg
(proof/sbpf_site_census.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three new
executions (supplementary private-use memo,
quote-backslash memo, zero-key signer), the
visited/edge union over the 62 prior kernel-decided
receipt traces plus the new cases, and the census
counts, compare them against the checked-in receipt,
check the census theorems are stated in
proof/Sbpf.lean, and kernel-check every chunk decide,
boundary overlay decide, census/bitmap decide and
tamper mutant when a Lean toolchain is present and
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
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_site_census as sc  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-site-census-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, distinct pcs, new sites,
    #         sol_log_ count, logs)
    "zero-accounts-supplementary-private-use": (
        2311, 1, 1365,
        [3328, 3357, 3358, 3359, 3360, 3361, 3362,
         3363],
        1, ['Memo (len 4): "\\u{f0000}"']),
    "zero-accounts-quote-backslash": (
        1944, 1, 1109, [6332, 6333],
        1, ['Memo (len 2): "\\"\\\\"']),
    "zero-key-signer": (
        6778, 3, 2239,
        [802, 1302, 1303, 1305, 1306, 1307, 1308,
         1309, 1310, 1311, 1312],
        2, ["Signed by "
            "11111111111111111111111111111111",
            'Memo (len 2): "hi"']),
}

EXPECTED_COUNTS = [
    7024, 3303,
    3036, 886, 1110, 0, 980, 209, 544, 37, 222, 0,
    1394, 371, 580, 0, 553, 65, 200, 10, 130, 0,
    629, 334, 126, 54, 115, 0,
    257, 181, 0, 76, 0, 0,
    544, 200, 472, 193, 72, 7, 67, 2, 5, 5,
]

NEW_THEOREMS = sc.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class SiteCensusCases(unittest.TestCase):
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
        # sixty-two to sixty-five across the bridge
        # legs, and unvisited is not unreachable.
        self.assertTrue(any("sixty-five" in u
                            for u in r["unchecked"]))
        self.assertTrue(any(
            "unvisited does not mean" in u
            and "3397" in u for u in r["unchecked"]))
        c = r["census"]
        self.assertEqual(c["prior_case_count"], 62)
        self.assertEqual(c["total_cases"], 65)
        self.assertEqual(c["prior_visited_sites"], 3282)
        self.assertEqual(c["visited_count"], 3303)
        self.assertEqual(c["instruction_starts"], 7024)
        self.assertEqual(c["counts"], EXPECTED_COUNTS)
        self.assertEqual(len(c["counts"]), 44)
        self.assertEqual(
            c["conditional_jump_outcomes"],
            {"unvisited": 334, "both": 126,
             "takenOnly": 54, "fallOnly": 115,
             "noSuccessor": 0})
        self.assertEqual(
            c["ja_outcomes"],
            {"unvisited": 181, "both": 0,
             "takenOnly": 76, "fallOnly": 0,
             "noSuccessor": 0})
        self.assertEqual(c["call_rows"]
                         ["internal_call_visited"], 193)
        self.assertEqual(c["call_rows"]
                         ["internal_call_total"], 472)
        self.assertEqual(c["call_rows"]
                         ["abort_visited"], 2)
        self.assertEqual(c["call_rows"]
                         ["sol_log_visited"], 5)
        self.assertEqual(c["distinct_edges"], 3504)
        self.assertEqual(c["jump_edge_count"], 497)
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 5)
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
        self.assertEqual(len(overlay["boundaries"]), 2)
        self.assertEqual(len(overlay["mutants"]), 1)
        self.assertTrue(all(
            m["rejected"] for m in overlay["mutants"]))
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
            set(sc.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"],
                         [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("3303 of 7024", summary)
        self.assertIn("47.0%", summary)
        for name in (
                "mem_distinctSites",
                "testBit_sitesBitmap",
                "decodePackedSites_map_snd",
                "branchOutcome_both_iff",
                "branchOutcomeCounts_sum",
                "siteCensus_length"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree(self):
        r = load_receipt()
        elf = sc.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = sc.census_cases(elf)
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
             log_count, logs) = EXPECTED[case["label"]]
            interp = case["interpreter"]
            # Well-formed serializations: the
            # acceptance model agrees on each.
            self.assertTrue(case["agree"], case["label"])
            self.assertTrue(interp["ok"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(
                interp["trace_distinct_pcs"], distinct)
            self.assertEqual(interp["halt"], "exit")
            self.assertIsNone(interp["fault"])
            self.assertEqual(interp["r0"], 0)
            self.assertEqual(interp["final_pc"], 322)
            self.assertEqual(interp["logs"], logs)
            self.assertEqual(interp["syscalls"],
                             {"sol_log_": log_count})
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

    def test_census_rederives(self):
        r = load_receipt()
        elf = sc.FIXTURE.read_bytes()
        cases = sc.census_cases(elf)
        # census() re-ties every prior receipt trace
        # to its kernel-decided chunks (trace sha,
        # chunk coverage, packed segments) before
        # counting it, and excludes this leg's own
        # receipt by name.
        derived = sc.census(elf, cases)
        self.assertEqual(derived, r["census"])
        c = derived
        self.assertEqual(len(c["prior_cases"]), 62)
        self.assertEqual(
            len({row["label"]
                 for row in c["prior_cases"]}), 62)
        self.assertNotIn(
            sc.OWN_RECEIPT,
            {row["receipt"] for row in c["prior_cases"]})
        visited = c["visited_sites"]
        self.assertEqual(visited, sorted(set(visited)))
        self.assertEqual(
            int(c["visited_bitmap_hex"], 16),
            sum(1 << pc for pc in visited))
        self.assertEqual(
            c["visited_sha256"],
            hashlib.sha256(json.dumps(
                visited).encode()).hexdigest())
        # Count-list arithmetic cross-checks the
        # structured rows.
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
        # starts.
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
        elf = sc.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        for case in sc.census_cases(elf):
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
            self.assertTrue(last["halted"])
            self.assertEqual(last["r0"], 0)
            self.assertEqual(last["pc"], 322)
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
        derived = [b for case in sc.census_cases(elf)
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

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = sc.FIXTURE.read_bytes()
        diffs = sc.differentials(elf, r["census"])
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        # Neighbouring shapes reach no new site; the
        # truncated shape reaches pc 3397, which no
        # decided execution visits.
        for label in (
                "zero-accounts-supplementary-"
                "unassigned",
                "zero-accounts-single-quote",
                "leading-zero-key-signer"):
            self.assertEqual(
                by_label[label]
                ["new_sites_vs_decided_census"], [])
            self.assertTrue(by_label[label]["agree"])
        truncated = by_label[
            "zero-accounts-truncated-three-byte"]
        self.assertEqual(
            truncated["new_sites_vs_decided_census"],
            [3397])
        self.assertEqual(
            truncated["interpreter"]["steps"], 1025)
        self.assertFalse(truncated["interpreter"]["ok"])
        self.assertTrue(truncated["agree"])

    def test_fragments_render(self):
        r = load_receipt()
        elf = sc.FIXTURE.read_bytes()
        census_fragment = sc.render_census_fragment(
            elf, r["census"])
        self.assertIn("siteCensus censusPackedText 7233",
                      census_fragment)
        self.assertIn(str(EXPECTED_COUNTS),
                      census_fragment)
        # The packed-text and bitmap literals are the
        # pinned ELF text and the receipt bitmap,
        # re-derived here.
        loaded = sbpf.load_program(elf)
        self.assertIn(wt.packed_literal(loaded["text"]),
                      census_fragment)
        self.assertIn(r["census"]["visited_bitmap_hex"],
                      census_fragment)
        bitmap_fragment = sc.render_bitmap_fragment(
            r["census"])
        self.assertIn("sitesBitmap censusVisited",
                      bitmap_fragment)
        # Mutants differ from the honest fragments
        # exactly at the named bit / edge.
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="bitmap"),
            census_fragment)
        self.assertNotEqual(
            sc.render_census_fragment(
                elf, r["census"], tamper="edge"),
            census_fragment)
        self.assertNotEqual(
            sc.render_bitmap_fragment(
                r["census"], tamper=True),
            bitmap_fragment)
        with self.assertRaises(ValueError):
            sc.render_census_fragment(
                elf, r["census"], tamper="nope")

    def test_census_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        for definition in (
                "def distinctSites", "def traceEdges",
                "def sitesBitmap",
                "def decodePackedSites",
                "inductive BranchOutcome",
                "def branchOutcome",
                "def condJumpSites", "def jaSites",
                "def branchOutcomeCounts",
                "def siteCensus"):
            self.assertIn(definition, lean)
        self.assertIn("equivalence is not proved", lean)
        self.assertIn(
            "unvisited does not mean unreachable", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_census_and_bitmap_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sc.FIXTURE.read_bytes()
        cases = sc.census_cases(elf)
        census_data = sc.census(elf, cases)
        result = sc.census_kernel_check(elf, census_data)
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
        elf = sc.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = sc.census_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 5)
        self.assertEqual(len(result["mutants"]), 6)
        overlay = sm.overlay_kernel_check(cases)
        self.assertTrue(overlay["ok"], overlay)
        self.assertEqual(len(overlay["boundaries"]), 2)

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
            sc.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
