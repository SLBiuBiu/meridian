"""Destination-bound / multibyte / two-account signer
trace leg (proof/sbpf_dst_signer.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the whole-text dst scan
cross-checks, the multibyte and two-account executions,
their checkpoint chunks and the differential ring from
it, compare them against the checked-in receipt, and
kernel-check the dst scan, its synthetic mutants and
every chunk decide when a Lean toolchain is present.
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
import sbpf_dst_signer as ds  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-dst-signer-2026-12-26.json")

EXPECTED = {
    # label: (steps, chunks, ok, error kind, r0, syscalls)
    "signed-valid-multibyte": (16234, 7, True, None, 0,
                               {"sol_log_": 2}),
    "two-accounts-one-signer": (13429, 6, False,
                                mb.MISSING_SIGNATURE,
                                8 << 32, {"sol_log_": 1}),
}


def load_receipt():
    return json.loads(RECEIPT.read_text())


class DstBoundScan(unittest.TestCase):
    def test_all_slot_cross_check(self):
        r = load_receipt()
        elf = ds.FIXTURE.read_bytes()
        self.assertEqual(ds.all_slot_dst_bound(elf),
                         r["all_slot_dst_bound"])
        scan = r["all_slot_dst_bound"]
        self.assertEqual(scan["slots"], 7233)
        self.assertEqual(scan["instruction_starts"], 7024)
        self.assertEqual(scan["lddw_second_slots"], 209)
        self.assertEqual(scan["violations"], [])
        self.assertTrue(scan["bound_holds"])
        self.assertEqual(ss.dst_bound(elf), r["dst_bound"])
        self.assertTrue(r["dst_bound"]["bound_holds"])

    def test_synthetic_mutants_decode_as_labelled(self):
        # The fragment's one-slot mutants: dst nibble 15,
        # writing kinds scan false, jump scans true.
        for label, opcode, expected in ds.DST_MUTANTS:
            slot = bytes([opcode, 0x0F, 0, 0, 0, 0, 0, 0])
            decoded = sbpf_slice.decode_slot(
                slot, b"\0" * 8)
            self.assertEqual(decoded["dst"], 15, label)
            self.assertEqual(
                decoded["kind"] in ("alu", "load", "lddw"),
                not expected, label)


class DstSignerCases(unittest.TestCase):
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
            len(r["kernel_check"]["chunks"]), 13)
        self.assertTrue(all(
            c["ok"] for c in r["kernel_check"]["chunks"]))
        mutants = r["kernel_check"]["mutants"]
        self.assertEqual(len(mutants), 4)
        self.assertTrue(all(m["rejected"] for m in mutants))
        self.assertEqual(
            {(m["case"], m["tamper"]) for m in mutants},
            {(label, tamper) for label in EXPECTED
             for tamper in ("packed", "r0")})
        dst = r["kernel_check"]["dst_bound"]
        self.assertTrue(dst["ok"])
        self.assertEqual(dst["slots"], 7233)
        self.assertEqual(
            [(m["label"], m["expected_scan"])
             for m in dst["mutants"]],
            [(label, expected)
             for label, _op, expected in ds.DST_MUTANTS])
        self.assertTrue(r["axiom_audit"]["standard_only"])
        self.assertEqual(r["escape_audit"]["escapes"], [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("MissingRequiredSignature", summary)
        self.assertIn("fDstBoundOk", summary)
        self.assertIn("signed-valid-multibyte", summary)

    def test_cases_rederive_and_agree_with_model(self):
        r = load_receipt()
        elf = ds.FIXTURE.read_bytes()
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         r["elf_sha256"])
        cases = ds.dst_cases(elf)
        self.assertEqual([ss._public_case(c) for c in cases],
                         r["cases"])
        for case in cases:
            steps, chunks, ok, kind, r0, syscalls = \
                EXPECTED[case["label"]]
            interp = case["interpreter"]
            self.assertTrue(case["agree"], case["label"])
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(interp["ok"], ok)
            self.assertEqual(interp["error_kind"], kind)
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["syscalls"], syscalls)
            self.assertEqual(len(interp["trace"]),
                             interp["steps"])
            self.assertLess(interp["pc_max"], ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))
        by_label = {c["label"]: c for c in cases}
        # Multibyte: the memo log line carries the
        # two-byte UTF-8 sequence itself, not ASCII.
        multi = by_label["signed-valid-multibyte"]
        memo_line = multi["interpreter"]["log_bytes"][1]
        self.assertIn(0xC3, memo_line)
        self.assertIn(0xA9, memo_line)
        self.assertEqual(
            bytes(memo_line).decode(),
            'Memo (len 6): "héllo"')
        # Two accounts, one signer: the signing account
        # is logged, the memo line never is, and the
        # halt is the MissingRequiredSignature code.
        two = by_label["two-accounts-one-signer"]
        logs = two["interpreter"]["logs"]
        self.assertEqual(len(logs), 1)
        self.assertTrue(logs[0].startswith("Signed by "))
        self.assertEqual(two["signers"], [True, False])

    def test_chunks_chain_and_pack(self):
        elf = ds.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(b"".join(ss.pages_of(loaded["text"])),
                         loaded["text"])
        self.assertEqual(
            b"".join(ss.pages_of(loaded["image"])),
            loaded["image"])
        for case in ds.dst_cases(elf):
            self.assertEqual(
                b"".join(ss.pages_of(case["_buf"])),
                case["_buf"])
            chunks = case["chunks"]
            self.assertEqual(
                sum(c["steps"] for c in chunks),
                case["interpreter"]["steps"])
            init = chunks[0]["init"]
            self.assertEqual(init["pc"], whole["entry_pc"])
            self.assertEqual(init["stack"], [])
            self.assertEqual(init["writes"], [])
            self.assertEqual(init["logs"], [])
            self.assertEqual(init["return_data"], [])
            self.assertEqual(len(init["regs"]), 11)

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
        elf = ds.FIXTURE.read_bytes()
        diffs = ds.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        self.assertTrue(all(d["agree"] for d in diffs))
        by_label = {d["label"]: d for d in diffs}
        # Both signers log before the data is rejected.
        two_bad = by_label["two-signers-invalid"]
        self.assertEqual(two_bad["interpreter"]["error_kind"],
                         mb.INVALID_DATA)
        self.assertEqual(
            len(two_bad["interpreter"]["logs"]), 3)
        # Neither signing: no log line at all; only the
        # second signing still logs that signer, then
        # rejects.
        self.assertEqual(
            by_label["two-accounts-none-sign"]
            ["interpreter"]["logs"], [])
        second = by_label["second-signs-first-not"]
        self.assertEqual(second["interpreter"]["error_kind"],
                         mb.MISSING_SIGNATURE)
        self.assertEqual(
            len(second["interpreter"]["logs"]), 1)
        self.assertTrue(
            by_label["signed-valid-four-byte"]
            ["interpreter"]["ok"])


class LeanKernel(unittest.TestCase):
    def test_dst_scan_kernel_decides(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ds.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        result = ds.dst_kernel_check(elf, whole)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["slots"], 7233)

    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = ds.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = ds.dst_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 13)
        self.assertEqual(len(result["mutants"]), 4)
        self.assertTrue(all(
            m["rejected"] for m in result["mutants"]),
            result["mutants"])

    def test_theorem_axioms_standard_only_no_escapes(self):
        audit = proofseat.audit_lean(
            [ROOT / "proof" / "Sbpf.lean"])
        self.assertEqual(audit["escapes"], [])
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        axioms = sbpf_slice.axiom_audit(
            ROOT / "proof" / "Sbpf.lean", "MeridianSbpf",
            ds.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in ("fDstBoundOk_sound",
                     "runFastTraceFuel_abs_of_dstBoundOk"):
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
