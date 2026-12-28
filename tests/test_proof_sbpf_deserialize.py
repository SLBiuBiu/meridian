"""Serialized-input deserialization correspondence leg
(proof/sbpf_deserialize.py).

No network: the pinned Memo ELF is the checked-in
fixture; these tests re-derive the three new executions
(one-byte account data, seven-byte account data with
rent epoch, duplicate slot after a signer), the
deserialization facts for their exact serialized
buffers, and the differential ring, compare them
against the checked-in receipt, check the
correspondence theorems are stated in proof/Sbpf.lean,
and kernel-check every chunk decide, boundary overlay
decide, deserialize/serialize decide and mutant when a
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
import sbpf_deserialize as sd  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

RECEIPT = (ROOT / "proof" / "bridge-receipts"
           / "memo-deserialize-2026-12-27.json")

EXPECTED = {
    # label: (steps, chunks, distinct pcs, r0, logs,
    #         input_len)
    "one-byte-data-signer": (
        14958, 6, 2258, 0,
        ["Signed by "
         "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
         'Memo (len 2): "hi"'],
        10394),
    "seven-byte-data-rent-epoch-signer": (
        15321, 7, 2258, 0,
        ["Signed by "
         "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
         'Memo (len 3): "hey"'],
        10395),
    "duplicate-of-first-after-signer": (
        13656, 6, 1848, 8 << 32,
        ["Signed by "
         "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR"],
        20730),
}

NEW_THEOREMS = sd.NEW_THEOREMS


def load_receipt():
    return json.loads(RECEIPT.read_text())


def byte_map(entries):
    out = {}
    for addr, _size, data in reversed(entries):
        for i, b in enumerate(data):
            out[addr + i] = b
    return out


class DeserializeCases(unittest.TestCase):
    def test_receipt_shape_and_pin(self):
        r = load_receipt()
        self.assertTrue(r["elf_pin_matches"])
        self.assertEqual(r["elf_sha256"],
                         mb.MEMO_ELF_SHA256)
        self.assertTrue(r["not_an_audit"])
        self.assertTrue(r["proved"])
        self.assertTrue(any("not proved" in u
                            for u in r["unchecked"]))
        # Distinct kernel-decided inputs go sixty-five
        # to sixty-eight across the bridge legs, and
        # the ELF's own deserializer agreeing in
        # general is not claimed.
        self.assertTrue(any("sixty-eight" in u
                            for u in r["unchecked"]))
        self.assertTrue(r["kernel_check"]["ok"])
        self.assertEqual(
            len(r["kernel_check"]["chunks"]), 19)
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
        self.assertEqual(len(overlay["boundaries"]), 16)
        self.assertEqual(len(overlay["mutants"]), 3)
        self.assertTrue(all(
            m["rejected"] for m in overlay["mutants"]))
        deser = r["kernel_check"]["deserialize"]
        self.assertTrue(deser["ok"])
        self.assertEqual(
            [d["name"] for d in deser["decides"]],
            ["one-byte-data-signer/deserialize",
             "one-byte-data-signer/serialize",
             "one-byte-data-signer/marker-zero",
             "one-byte-data-signer/truncated",
             "seven-byte-data-rent-epoch-signer"
             "/deserialize",
             "seven-byte-data-rent-epoch-signer"
             "/serialize",
             "seven-byte-data-rent-epoch-signer"
             "/marker-zero",
             "seven-byte-data-rent-epoch-signer"
             "/truncated",
             "duplicate-of-first-after-signer"
             "/deserialize",
             "duplicate-of-first-after-signer/serialize",
             "duplicate-of-first-after-signer"
             "/marker-zero",
             "duplicate-of-first-after-signer/truncated",
             "duplicate-of-first-after-signer"
             "/duplicate-marker-one"])
        self.assertTrue(all(
            d["ok"] for d in deser["decides"]))
        self.assertTrue(
            r["axiom_audit"]["standard_only"])
        self.assertEqual(
            set(r["axiom_audit"]["theorems"]),
            set(sd.AXIOM_THEOREMS))
        for name in NEW_THEOREMS:
            self.assertIn(name,
                          r["axiom_audit"]["theorems"])
        self.assertEqual(r["escape_audit"]["escapes"],
                         [])
        summary = RECEIPT.with_suffix(".md").read_text()
        self.assertIn("not proved", summary)
        self.assertIn("sixty-five to sixty-eight",
                      summary)
        for name in (
                "deserialize_serialize",
                "deserialize_sound",
                "parseEntries_sound",
                "serInput_count_read",
                "serInput_initState"):
            self.assertIn(name, summary)
        for label in EXPECTED:
            self.assertIn(label, summary)

    def test_cases_rederive_and_agree(self):
        r = load_receipt()
        elf = sd.FIXTURE.read_bytes()
        self.assertEqual(
            hashlib.sha256(elf).hexdigest(),
            r["elf_sha256"])
        cases = sd.deserialize_cases(elf)
        self.assertEqual(
            [ss._public_case(c) for c in cases],
            r["cases"])
        self.assertEqual([c["label"] for c in cases],
                         list(EXPECTED))
        for case in cases:
            (steps, chunks, distinct, r0, logs,
             input_len) = EXPECTED[case["label"]]
            interp = case["interpreter"]
            # Well-formed serializations: the
            # acceptance model agrees on each, including
            # the duplicate-of-unsigned rejection.
            self.assertTrue(case["agree"], case["label"])
            self.assertEqual(interp["ok"], r0 == 0)
            self.assertEqual(interp["steps"], steps)
            self.assertEqual(len(case["chunks"]), chunks)
            self.assertEqual(
                interp["trace_distinct_pcs"], distinct)
            self.assertEqual(interp["halt"], "exit")
            self.assertIsNone(interp["fault"])
            self.assertEqual(interp["r0"], r0)
            self.assertEqual(interp["logs"], logs)
            self.assertEqual(
                interp["syscalls"],
                {"sol_log_": len(logs)})
            self.assertEqual(len(case["_buf"]),
                             input_len)
            self.assertEqual(len(interp["trace"]), steps)
            self.assertLess(interp["pc_max"],
                            ss.TRACE_BASE)
            self.assertEqual(
                int(interp["packed_trace_hex"], 16),
                ss.pack_trace(interp["trace"]))

    def test_deserialize_facts_rederive(self):
        r = load_receipt()
        elf = sd.FIXTURE.read_bytes()
        cases = sd.deserialize_cases(elf)
        program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
        accounts_by_label = {
            label: (accounts, data)
            for label, accounts, _s, data, _a in sd.CASES}
        for case in cases:
            facts = case["deserialize"]
            self.assertEqual(
                facts, r["deserialize"][case["label"]])
            accounts, data = accounts_by_label[
                case["label"]]
            buf = case["_buf"]
            # The buffer is exactly what the Python
            # serializer writes, the Lean-model mirror
            # reproduces it, and the Python
            # deserializer reads back the stated
            # entries.
            self.assertEqual(
                buf, validator.serialize_input(
                    program_key, accounts, data))
            entries = sd.entries_of(accounts)
            self.assertEqual(
                sd.lean_serialize(entries, data,
                                  program_key), buf)
            self.assertTrue(facts[
                "lean_model_serialize_matches_validator"])
            self.assertTrue(facts[
                "validator_deserialize_matches_entries"])
            self.assertTrue(
                facts["length_formula_holds"])
            self.assertEqual(
                facts["input_len"],
                48 + facts["entries_len"]
                + facts["ix_len"])
            # Slot offsets are 8-aligned and slot
            # lengths are multiples of 8; the marker
            # byte at each offset is the stated marker.
            for row in facts["entries"]:
                self.assertEqual(row["offset"] % 8, 0)
                self.assertEqual(row["slot_len"] % 8, 0)
                self.assertEqual(buf[row["offset"]],
                                 row["marker"])
                if row["kind"] == "unique":
                    self.assertEqual(
                        row["slot_len"],
                        10336 + row["data_len"]
                        + row["pad_len"])
                    self.assertEqual(
                        row["pad_len"],
                        sd.pad_len(row["data_len"]))
                else:
                    self.assertEqual(row["slot_len"], 8)
            # Count, instruction length and program id
            # sit at the stated offsets.
            self.assertEqual(
                int.from_bytes(buf[:8], "little"),
                facts["entry_count"])
            ix_off = facts["ix_offset"]
            self.assertEqual(
                int.from_bytes(
                    buf[ix_off:ix_off + 8], "little"),
                facts["ix_len"])
            self.assertEqual(
                buf[ix_off + 8:
                    ix_off + 8 + facts["ix_len"]], data)
            self.assertEqual(
                buf[facts["program_id_offset"]:],
                program_key)
            # Paged packed literals in the deserialize
            # fragments reproduce the buffer.
            pages = ss.pages_of(buf)
            self.assertEqual(b"".join(pages), buf)
            for page in pages:
                packed = int.from_bytes(page, "little")
                self.assertEqual(
                    packed.to_bytes(len(page), "little"),
                    page)
        # The pad shapes the cases pin.
        by_label = {c["label"]: c["deserialize"]
                    for c in cases}
        self.assertEqual(
            by_label["one-byte-data-signer"]
            ["entries"][0]["pad_len"], 7)
        self.assertEqual(
            by_label["seven-byte-data-rent-epoch-signer"]
            ["entries"][0]["pad_len"], 1)
        self.assertEqual(
            by_label["seven-byte-data-rent-epoch-signer"]
            ["entries"][0]["rent_epoch"], 9)
        dup = by_label["duplicate-of-first-after-signer"]
        self.assertEqual(
            [row["kind"] for row in dup["entries"]],
            ["unique", "unique", "duplicate"])
        self.assertEqual(
            dup["entries"][2]["duplicate_of"], 0)
        self.assertEqual(dup["entries"][2]["offset"],
                         20680)

    def test_chunks_chain_and_boundaries_compact(self):
        r = load_receipt()
        elf = sd.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        loaded = whole["_loaded"]
        self.assertEqual(
            b"".join(ss.pages_of(loaded["text"])),
            loaded["text"])
        for case in sd.deserialize_cases(elf):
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
            self.assertEqual(
                last["r0"], case["interpreter"]["r0"])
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
        derived = [b for case in sd.deserialize_cases(elf)
                   for b in ov.boundaries(case)]
        self.assertEqual(len(derived), 16)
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
        elf = sd.FIXTURE.read_bytes()
        diffs = sd.differentials(elf)
        self.assertEqual(diffs, r["differentials"])
        by_label = {d["label"]: d for d in diffs}
        for label in (
                "two-byte-data-signer",
                "six-byte-data-signer",
                "duplicate-of-second-signer"):
            self.assertTrue(by_label[label]["agree"])
            self.assertTrue(
                by_label[label]["interpreter"]["ok"])
            self.assertEqual(
                by_label[label]["trailing_bytes"], 0)
        self.assertEqual(
            by_label["two-byte-data-signer"]
            ["deserialize"]["entries"][0]["pad_len"], 6)
        self.assertEqual(
            by_label["six-byte-data-signer"]
            ["deserialize"]["entries"][0]["pad_len"], 2)
        self.assertEqual(
            by_label["duplicate-of-second-signer"]
            ["deserialize"]["entries"][2]
            ["duplicate_of"], 1)
        # The trailing byte: the ELF accepts and
        # deserialize_input ignores it, where the Lean
        # deserializeInput rejects trailing bytes (the
        # recorded difference).
        trailing = by_label["trailing-byte-after-program-id"]
        self.assertTrue(trailing["agree"])
        self.assertTrue(trailing["interpreter"]["ok"])
        self.assertEqual(trailing["trailing_bytes"], 1)
        self.assertTrue(trailing[
            "validator_deserialize_ignores_trailing"])

    def test_fragments_render(self):
        elf = sd.FIXTURE.read_bytes()
        cases = sd.deserialize_cases(elf)
        program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
        accounts_by_label = {
            label: (accounts, data)
            for label, accounts, _s, data, _a in sd.CASES}
        for case in cases:
            accounts, data = accounts_by_label[
                case["label"]]
            fragment = sd.render_deserialize_fragment(
                case, accounts, data, program_key,
                "deserialize")
            self.assertIn(
                "deserializeInput caseBytes "
                "= some (caseEntries, caseIx, caseProg)",
                fragment)
            # The paged packed literals are the exact
            # serialized buffer pages, re-derived here.
            for page in ss.pages_of(case["_buf"]):
                self.assertIn(
                    f"toBytes {len(page)} "
                    f"{wt.packed_literal(page)}",
                    fragment)
            serialize_fragment = \
                sd.render_deserialize_fragment(
                    case, accounts, data, program_key,
                    "serialize")
            self.assertIn(
                "serializeInput caseEntries caseIx "
                "caseProg = caseBytes",
                serialize_fragment)
            for mode in ("marker-zero", "truncated"):
                mutant = sd.render_deserialize_fragment(
                    case, accounts, data, program_key,
                    mode)
                self.assertIn(
                    "deserializeInput caseBytes = none",
                    mutant)
                self.assertNotEqual(mutant, fragment)
            with self.assertRaises(ValueError):
                sd.render_deserialize_fragment(
                    case, accounts, data, program_key,
                    "nope")
        dup_case = cases[2]
        accounts, data = accounts_by_label[
            dup_case["label"]]
        rewritten = sd.render_deserialize_fragment(
            dup_case, accounts, data, program_key,
            "duplicate-marker-one")
        self.assertIn(".duplicate 1", rewritten)
        self.assertNotIn(".duplicate 0", rewritten)
        with self.assertRaises(ValueError):
            sd.render_deserialize_fragment(
                cases[0],
                *accounts_by_label[cases[0]["label"]],
                program_key, "duplicate-marker-one")

    def test_deserialize_theorems_stated(self):
        lean = (ROOT / "proof" / "Sbpf.lean").read_text()
        for name in NEW_THEOREMS:
            self.assertIn(f"theorem {name}", lean)
        for definition in (
                "structure SerAccount",
                "inductive SerEntry",
                "def serPadLen",
                "def serializeInput",
                "def parseUnique",
                "def parseEntries",
                "def deserializeInput",
                "def SerEntriesWF",
                "def listMem"):
            self.assertIn(definition, lean)
        self.assertIn("equivalence is not proved", lean)
        self.assertNotIn("sorry", lean)


class LeanKernel(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_deserialize_kernel_decides(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sd.FIXTURE.read_bytes()
        cases = sd.deserialize_cases(elf)
        result = sd.deserialize_kernel_check(cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["decides"]), 13)
        self.assertTrue(all(
            d["ok"] for d in result["decides"]))

    @unittest.skipUnless(
        os.environ.get("MERIDIAN_KERNEL_TESTS") == "1",
        "heavy kernel check; receipt checked in")
    def test_case_chunks_kernel_decide(self):
        if not proofseat.find_lean():
            self.skipTest("no Lean toolchain found")
        elf = sd.FIXTURE.read_bytes()
        whole = wt.whole_text(elf)
        cases = sd.deserialize_cases(elf)
        result = ss.kernel_check(elf, whole, cases)
        self.assertTrue(result["checked"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["chunks"]), 19)
        self.assertEqual(len(result["mutants"]), 6)
        overlay = sm.overlay_kernel_check(cases)
        self.assertTrue(overlay["ok"], overlay)
        self.assertEqual(len(overlay["boundaries"]), 16)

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
            sd.AXIOM_THEOREMS)
        self.assertTrue(axioms["checked"], axioms)
        self.assertTrue(axioms["standard_only"], axioms)
        self.assertNotIn("sorryAx", axioms["axioms_seen"])
        for name in NEW_THEOREMS:
            self.assertIn(name, axioms["theorems"])


if __name__ == "__main__":
    unittest.main()
