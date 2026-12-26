"""Signed valid/invalid trace leg (proof/sbpf_signed.py).

No network: the pinned Memo ELF is the checked-in fixture;
these tests re-derive both signed executions, their
checkpoint chunks and the differential ring from it,
compare them against the checked-in receipt, and
kernel-check every chunk decide (fast-layer execution,
exact end state and packed pc-trace segment) when a Lean
toolchain is present.
"""
import hashlib
import itertools
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-signed-trace-2026-12-26.json")


def load_receipt():
    return json.loads(RECEIPT.read_text())


class SignedCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"], mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 12)
        self.assertTrue(all(
            c["ok"] for c in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 4)
        self.assertTrue(all(m["rejected"] for m in mutants))
        self.assertEqual(
            {(m["case"], m["tamper"]) for m in mutants},
            {("signed-valid", "packed"),
             ("signed-valid", "r0"),
             ("signed-invalid", "packed"),
             ("signed-invalid", "r0")})
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertTrue(r["dst_bound"]["bound_holds"])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("InvalidInstructionData", summary)

    def test_cases_rederive_and_agree_with_model(self):
        r = load_receipt()
        elf = ss.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        self.assertEqual(ss.dst_bound(elf), r["dst_bound"])
        cases = ss.signed_cases(elf)
        self.assertEqual([ss._public_case(c) for c in cases],
                         r["cases"])
        valid, invalid = cases
        self.assertTrue(valid["agree"] and invalid["agree"])
        vi, ii = valid["interpreter"], invalid["interpreter"]
        self.assertTrue(vi["ok"])
        self.assertEqual(vi["r0"], 0)
        self.assertFalse(ii["ok"])
        self.assertEqual(ii["error_kind"], mb.INVALID_DATA)
        self.assertEqual(ii["r0"], 3 << 32)
        for interp in (vi, ii):
            self.assertEqual(interp["syscalls"],
                             {"sol_log_": 2})
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertLess(interp["pc_max"], ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
            # Log byte lists are the ASCII log strings.
            for line in interp["log_bytes"]:
                self.assertTrue(all(b < 128 for b in line))
        # Same signer, same length: only the memo bytes move.
        self.assertEqual(valid["input_len"],
                         invalid["input_len"])
        self.assertEqual(
            valid["input_diff_offsets_vs_pair"],
            [valid["input_len"] - 34,
             valid["input_len"] - 33])

    def test_chunks_chain_and_pack(self):
        elf = ss.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        # Paged encoding concatenates to the exact bytes.
        self.assertEqual(b"".join(ss.pages_of(loaded["text"])),
                         loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in ss.signed_cases(elf):
            self.assertEqual(
                b"".join(ss.pages_of(case["_buf"])),
                case["_buf"])
            chunks = case["chunks"]
            self.assertEqual(
                sum(c["steps"] for c in chunks),
                case["interpreter"]["steps"])
            # Chunk 0 starts at the entry state.
            init = chunks[0]["init"]
            self.assertEqual(init["pc"], whole["entry_pc"])
            self.assertEqual(init["stack"], [])
            self.assertEqual(init["writes"], [])
            self.assertEqual(init["logs"], [])
            self.assertEqual(init["return_data"], [])
            self.assertEqual(len(init["regs"]), 11)
            # Every chunk ends where the next begins: all
            # fields exact, write overlay byte-map-equal
            # (history form vs compacted runs).
            def byte_map(entries):
                out = {}
                for addr, _size, data in reversed(entries):
                    for i, b in enumerate(data):
                        out[addr + i] = b
                return out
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
                # Compact form is disjoint coalesced runs.
                compact = nxt["init"]["writes"]
                self.assertEqual(
                    compact, ss.compact_writes(
                        [[addr, data] for addr, _size, data
                         in reversed(prev["end"]["writes"])]))
            last = chunks[-1]["end"]
            self.assertTrue(last["halted"])
            self.assertEqual(last["r0"],
                             case["interpreter"]["r0"])
            self.assertEqual(last["stack"], [])
            self.assertEqual(
                last["logs"],
                case["interpreter"]["log_bytes"])
            # Segment packs compose to the whole packed trace
            # (packTrace_append, checked arithmetically).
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

    def test_differentials_rederive(self):
        r = load_receipt()
        elf = ss.FIXTURE.read_bytes()
        diffs = ss.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        self.assertEqual(
            by_label["unsigned-valid"]["interpreter"]
            ["error_kind"], mb.MISSING_SIGNATURE)
        self.assertTrue(
            by_label["zero-accounts-valid"]["interpreter"]
            ["ok"])
        self.assertEqual(
            by_label["zero-accounts-invalid"]["interpreter"]
            ["error_kind"], mb.INVALID_DATA)

    def test_pack_trace_round_trips(self):
        for trace in ([], [0], [1, 2, 8191],
                      [282, 283, 322, 7232]):
            packed = ss.pack_trace(trace)
            out = []
            for _ in trace:
                out.append(packed % ss.TRACE_BASE)
                packed //= ss.TRACE_BASE
            self.assertEqual(out, trace)
            self.assertEqual(packed, 0)
        # Length matters: a leading zero pc is not free.
        self.assertEqual(ss.pack_trace([0]),
                         ss.pack_trace([0, 0]))


class LeanKernel(unittest.TestCase):
    def test_no_escapes(self):
        import re
        text = (ROOT / "proof" / "Sbpf.lean").read_text()
        text = re.sub(r"/-.*?-/", "", text, flags=re.S)
        text = re.sub(r"--.*", "", text)
        for word in proofseat.ESCAPES:
            self.assertIsNone(
                re.search(rf"\b{word}\b", text),
                f"{word} in Sbpf.lean")

    def test_signed_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ss.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ss.signed_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 12)
        self.assertEqual(len(result["mutants"]), 4)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]),
            result["mutants"])

    def test_new_theorem_axioms_standard_only(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        audit = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            ss.SBPF_AXIOM_THEOREMS)
        self.assertTrue(audit["checked"], audit)
        self.assertTrue(audit["standard_only"], audit)
        self.assertNotIn("sorryAx", audit["axioms_seen"])


if __name__ == "__main__":
    unittest.main()
