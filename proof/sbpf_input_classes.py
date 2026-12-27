"""More Memo input classes kernel-decided in Lean.

Iteration 6 kernel-decided the two signed paths (valid
"hi", invalid c0 80) in 2,500-step chunks over the
kernel-executable representation in proof/Sbpf.lean
(proof/sbpf_signed.py). The neighbouring input classes
were interpreter-exercised only. This leg kernel-decides
three of them, same machinery, same chunking:

  signed-empty          one signer account, empty memo
                        data: 14,202 steps in 6 chunks,
                        sol_log_ twice ("Signed by ..." and
                        'Memo (len 0): ""'), halts r0 = 0.
                        Empty data is accepted, and the
                        length-0 log line is produced by
                        the program, not assumed.
  zero-accounts-valid   no accounts at all, memo "hi":
                        2,036 steps in 1 chunk, sol_log_
                        once (the memo line only, no
                        "Signed by" line), halts r0 = 0.
                        With no account there is no signer
                        check to fail; the serialized
                        input is 50 bytes, not the ~10 KB
                        one-account form.
  zero-accounts-invalid no accounts, memo bytes c0 80:
                        1,001 steps in 1 chunk, sol_log_
                        once ("Invalid UTF-8, from byte
                        0"), halts r0 = 3 << 32
                        (InvalidInstructionData). The
                        UTF-8 rejection does not depend
                        on the signer path running first.

Each chunk decide pins the full end state (registers,
pc, call stack, write overlay in history form, logs,
return data) to the next interpreter checkpoint and the
exact packed pc-trace segment, exactly as in the signed
leg; fStep_abs / runFastTraceFuel_abs /
packTrace_inj / packTrace_append / runFuel_append /
traceFuel_append_running (all iteration 6, unchanged)
carry the fast-layer facts to the semantics model and
chain the chunks. No new Lean is added in this leg: the
step is three more complete executions decided by the
kernel, in input classes the signed pair does not cover
(empty data; zero accounts, valid and invalid).

Labels, plainly: proved is the Lean model (the
iteration-6 simulation, packing and append theorems)
plus kernel-decided facts about these exact paged
bytes, these three inputs and these checkpoints.
Exercised is the interpreter differential ring around
them (longer and multibyte memos, two signers, zero
accounts with empty data, the unsigned flip on invalid
data, a second account that does not sign, invalid
UTF-8 at a later byte offset) and the Python-side
encoding checks inherited from the signed leg. Not
proved: model-to-ELF equivalence for all inputs --
five kernel-decided inputs across the two legs is
still not equivalence -- agreement with Agave, and
that the paged literals are the ELF / input bytes by
a Lean theorem.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import sbpf  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

# (label, layout, signers, data, account description):
# the kernel-decided trio.
CASES = [
    ("signed-empty", ("payer",), (True,), b"",
     "one account, key 0x01 * 32, owner zero, lamports "
     "1000000, writable, signer true; empty memo data"),
    ("zero-accounts-valid", (), (), b"hi",
     "no accounts; memo data \"hi\""),
    ("zero-accounts-invalid", (), (), b"\xc0\x80",
     "no accounts; memo data c0 80"),
]

# Interpreter-only ring around the decided trio.
DIFFERENTIALS = [
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian"),
    ("signed-valid-multibyte", ("payer",), (True,),
     "héllo".encode()),
    ("two-signers-valid", ("payer", "data"), (True, True),
     b"hi"),
    ("zero-accounts-empty", (), (), b""),
    ("unsigned-invalid", ("payer",), (False,),
     b"\xc0\x80"),
    ("two-accounts-one-signer", ("payer", "data"),
     (True, False), b"hi"),
    ("signed-invalid-late", ("payer",), (True,),
     b"hi\xff"),
    ("zero-accounts-invalid-late", (), (), b"hi\xff"),
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (signed empty data; zero accounts with "
    "valid and with invalid data, sol_log_ reached in "
    "all three); whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved, and "
    "five kernel-decided inputs across this leg and the "
    "signed leg agreeing exactly does not prove it for "
    "any other input",
    "the signed-empty execution is decided in "
    "2,500-step chunks for the same measured reason as "
    "the signed leg (a single kernel decide over "
    "~14,000 steps OOMs; late chunks OOM on "
    "write-overlay scans unless the checkpoint overlay "
    "is compacted); every chunk decide pins the full "
    "end state, write overlay in history form included, "
    "to the next checkpoint, and the append theorems "
    "compose outcome and trace, but the checkpoints "
    "themselves are interpreter snapshots re-derived "
    "from the fixture in tests, and the compaction of "
    "the history overlay to coalesced byte runs between "
    "chunks is checked in Python over every written "
    "address, not proved in Lean; the two zero-account "
    "executions fit in one chunk each and need no "
    "compaction step",
    "the fast-layer simulation needs every presented "
    "instruction to write only registers below 11; that "
    "bound is checked in Python over the whole decoded "
    "text (field-exact decode mirror from the whole-text "
    "leg), not kernel-decided over the paged text",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the paging "
    "is Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, asserted "
    "in tests), and cross-checked by the outcome and "
    "trace facts decided from the same literals",
    "the serialized inputs are the bridge fixture (one "
    "signer account with empty data; no accounts with "
    "data \"hi\" and c0 80), not validator transactions; "
    "LiteSVM/Agave agreement for these input classes is "
    "not re-run here",
    "log byte lists are the UTF-8 encoding of the "
    "interpreter's log strings; all three decided cases "
    "log pure ASCII, asserted in tests, so no "
    "replacement-character loss is hidden in that "
    "encoding here",
    "the differential ring (longer and multibyte memos, "
    "two signers, zero accounts with empty data, "
    "unsigned invalid data, a second account that does "
    "not sign, invalid UTF-8 at byte 2 signed and "
    "zero-account) is interpreter-exercised only; those "
    "paths are not kernel-decided in this leg, and no "
    "abort syscall is reached on any decided path, so "
    "abort semantics remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def input_class_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, layout, signers, data, account in CASES:
        row = ss._run_case(loaded, program_key, layout,
                           signers, data, chunked=True)
        cases.append({"label": label, "account": account,
                      **row})
    # The zero-account pair differs only in the two memo
    # data bytes: same (empty) account list, same length.
    valid, invalid = cases[1], cases[2]
    diffs = [i for i in range(len(valid["_buf"]))
             if valid["_buf"][i] != invalid["_buf"][i]]
    for row in (valid, invalid):
        row["input_diff_offsets_vs_pair"] = diffs
    return cases


def differentials(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, layout, signers, data in DIFFERENTIALS:
        row = ss._run_case(loaded, program_key, layout,
                           signers, data)
        interp = row.pop("interpreter")
        row.pop("_buf")
        rows.append({
            "label": label,
            **row,
            "interpreter": {
                k: interp[k] for k in (
                    "ok", "error_kind", "halt", "fault", "r0",
                    "logs", "syscalls", "steps",
                    "trace_sha256", "trace_distinct_pcs",
                    "final_pc")},
        })
    return rows


def _proved(cases):
    proved = [
        "fStep_abs / runFastTraceFuel_abs / packTrace_inj "
        "/ packTrace_append / runFuel_append / "
        "traceFuel_append_running / absState_fInitState "
        "(iteration 6, unchanged): the kernel-executable "
        "representation steps, halts and traces exactly "
        "as the semantics model under the 11-register "
        "invariant and destination-register bound, packed "
        "trace segments are exact pc-trace equality, and "
        "fuel segments compose across a still-running "
        "checkpoint, so the decided chunks chain into "
        "each whole execution (semantics model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        proved.append(
            f"kernel decide over the {case['label']} "
            f"execution in {len(case['chunks'])} chunk(s) "
            f"of at most {ss.CHUNK_STEPS:,} steps: "
            "runFastTraceFuel of the paged whole text on "
            f"the paged serialized input ({case['account']}) "
            "ends each chunk in exactly the interpreter "
            "checkpoint state (registers, pc, call stack, "
            "write overlay, logs, return data) with the "
            "exact interpreter pc-trace segment, and the "
            f"last chunk halts r0 = {interp['r0']} with "
            f"log byte lists {interp['log_bytes']} and "
            f"empty call stack; {interp['steps']:,} steps "
            "in total (this input, this execution)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    cases = input_class_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf",
        ss.SBPF_AXIOM_THEOREMS)
    proved = _proved(cases) if (
        kernel.get("ok") and axioms.get("standard_only")
        and bound["bound_holds"]
        and all(c["agree"] for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-input-classes",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_len": len(elf),
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean"],
        "whole_text": {
            k: whole[k] for k in (
                "entry_pc", "slots", "instruction_starts",
                "unsupported_starts", "text_sha256",
                "decoded_sha256", "syscall_counts")},
        "dst_bound": bound,
        "trace_base": ss.TRACE_BASE,
        "page_size": ss.PAGE_SIZE,
        "chunk_steps": ss.CHUNK_STEPS,
        "cases": [ss._public_case(c) for c in cases],
        "differentials": diffs,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "proved": proved,
        "proved_note": "proved is the Lean model plus "
                       "kernel-decided facts about the "
                       "signed-empty and zero-account "
                       "executions, chunk by chunk; "
                       "equivalence for all inputs is not "
                       "proved",
        "exercised": [
            "interpreter differentials around the decided "
            "trio: "
            + "; ".join(
                f"{d['label']} {d['interpreter']['steps']} "
                f"steps ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "the zero-account pair's serialized inputs "
            "differ only at the memo data offsets "
            f"{cases[1]['input_diff_offsets_vs_pair']}: "
            "same empty account list, same length, valid "
            "vs invalid data is the only change",
            f"destination-register bound over the whole "
            f"decoded text: max dst by kind "
            f"{bound['max_dst_by_kind']} over "
            f"{bound['instruction_starts']} instruction "
            f"starts, bound holds {bound['bound_holds']}",
            "tamper mutants on each decided case's final "
            "chunk (packed trace segment + 1, halt r0 "
            "flipped 0 <-> 3 << 32) are rejected by the "
            "kernel decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", [])),
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    lines = [
        "# Memo empty-data and zero-account traces in "
        "the Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), pinned "
        f"ELF sha256 `{receipt['elf_sha256']}`, pin match "
        f"{receipt['elf_pin_matches']}.",
        "",
    ]
    for case in receipt["cases"]:
        interp = case["interpreter"]
        lines.append(
            f"- {case['label']}: data {case['data_hex']}, "
            f"{interp['steps']} steps in "
            f"{len(case['chunks'])} chunks, "
            f"{interp['trace_distinct_pcs']} distinct pcs, "
            f"ok {interp['ok']}, error kind "
            f"{interp['error_kind']}, r0 {interp['r0']}, "
            f"logs {interp['logs']}, syscalls "
            f"{interp['syscalls']}.")
    lines += [
        "",
        "## Proved (Lean model + kernel-decided facts)",
        "",
    ]
    lines += [f"- {item}" for item in receipt["proved"]] or [
        "- nothing: kernel or axiom audit did not pass"]
    lines += ["", "## Exercised", ""]
    lines += [f"- {item}" for item in receipt["exercised"]]
    lines += ["", "## Unchecked / limits", ""]
    lines += [f"- {item}" for item in receipt["unchecked"]]
    lines += ["", "Not an audit. Whole-program model-to-ELF "
              "equivalence is not proved.", ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the Memo input-classes receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(render_summary(receipt))
    for case in receipt["cases"]:
        interp = case["interpreter"]
        print(f"{case['label']}: {interp['steps']} steps, "
              f"{len(case['chunks'])} chunks, "
              f"ok {interp['ok']}, kind "
              f"{interp['error_kind']}, agree "
              f"{case['agree']}")
    print(f"proved {len(receipt['proved'])} theorem groups, "
          f"kernel ok {receipt['kernel_check'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
