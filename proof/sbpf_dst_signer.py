"""Destination bound kernel-decided; multibyte and
multi-account signer traces in the Lean model.

Iterations 5-7 kernel-decided six Memo executions
(unsigned, signed valid/invalid/empty, zero accounts
valid/invalid), but every one of those legs carried the
same labelled gap: the fast-layer simulation theorem
(runFastTraceFuel_abs) needs every instruction the
program can present to write only registers below 11,
and that destination-register bound was checked in
Python over the decoded instruction starts, not decided
by the kernel over the paged text the chunks execute.
This leg closes that gap and decides two more input
classes the earlier legs only exercised:

  dst bound   proof/Sbpf.lean gains insnDstOkBool,
              fDstBoundFuel / fDstBoundOk (a scan of
              every slot pc, decoding each slot exactly
              as fInsnAt presents it) and the soundness
              theorems fDstBoundFuel_sound /
              fDstBoundOk_sound /
              runFastTraceFuel_abs_of_dstBoundOk, so an
              accepted scan discharges the simulation
              hypothesis for every pc, not only for
              instruction starts: the second slot of an
              lddw is scanned too, because a jump into
              it would present its bytes as an
              instruction. The kernel decides
              fDstBoundOk = true over the paged pinned
              Memo text (7,233 slots, of which 7,024
              are instruction starts and 209 are lddw
              second slots). Synthetic one-slot mutants
              pin the checker: alu, load and lddw slots
              with dst 15 scan false, a jump slot with
              dst 15 scans true (a jump reads its dst
              register, it does not write it).
  signed-valid-multibyte
              one signer account, memo "héllo" (6 bytes,
              one two-byte UTF-8 sequence): 16,234 steps
              in 7 chunks, sol_log_ twice, halts r0 = 0.
              First kernel-decided execution whose log
              bytes are not pure ASCII: the memo log
              line carries the c3 a9 bytes themselves,
              so the UTF-8 acceptance path for a
              multibyte sequence is decided, not only
              the ASCII and invalid paths.
  two-accounts-one-signer
              two accounts, first signs, second does
              not, memo "hi": 13,429 steps in 6 chunks,
              sol_log_ once ("Signed by ..." for the
              signing account), halts r0 = 8 << 32
              (MissingRequiredSignature). First
              kernel-decided multi-account execution
              and the first decided
              MissingRequiredSignature that reaches a
              syscall: the signer loop logs the signer
              it has, then rejects on the account that
              did not sign, before the data is logged.

Chunking, checkpoints, packed trace segments and tamper
mutants are the iteration-6 machinery unchanged
(proof/sbpf_signed.py); the r0 mutant now flips any
error code to 0, so the 8 << 32 halt is mutated the
same way the 3 << 32 halt was.

Labels, plainly: proved is the Lean model (the new
dst-bound checker soundness on top of the iteration-6
simulation, packing and append theorems) plus
kernel-decided facts about these exact paged bytes:
the whole-text dst scan and these two inputs, chunk by
chunk. Exercised is the interpreter differential ring
around them (two signers valid and invalid, three- and
four-byte UTF-8, no account signing, only the second
account signing, invalid UTF-8 at a later byte) and the
Python-side encoding checks inherited from the signed
leg. Not proved: model-to-ELF equivalence for all
inputs -- eight kernel-decided inputs across the legs
is still not equivalence -- agreement with Agave, and
that the paged literals are the ELF / input bytes by a
Lean theorem.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

# (label, layout, signers, data, account description):
# the kernel-decided pair.
CASES = [
    ("signed-valid-multibyte", ("payer",), (True,),
     "héllo".encode(),
     "one account, key 0x01 * 32, owner zero, lamports "
     "1000000, writable, signer true; memo data "
     "\"héllo\" (6 bytes, c3 a9 for é)"),
    ("two-accounts-one-signer", ("payer", "data"),
     (True, False), b"hi",
     "two accounts: key 0x01 * 32 writable signer true, "
     "key 0x02 * 32 owner Memo program readonly signer "
     "false, lamports 1000000 each; memo data \"hi\""),
]

# Interpreter-only ring around the decided pair.
DIFFERENTIALS = [
    ("two-signers-valid", ("payer", "data"), (True, True),
     b"hi"),
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80"),
    ("signed-valid-three-byte", ("payer",), (True,),
     "€uro".encode()),
    ("signed-valid-four-byte", ("payer",), (True,),
     "squid \U0001f991".encode()),
    ("two-accounts-none-sign", ("payer", "data"),
     (False, False), b"hi"),
    ("second-signs-first-not", ("payer", "data"),
     (False, True), b"hi"),
    ("signed-invalid-late", ("payer",), (True,),
     b"hi\xff"),
]

# Synthetic one-slot dst-bound mutants: (label, opcode,
# expected scan). dst nibble is 15 in every slot; only
# the writing kinds (alu/load/lddw) may scan false.
DST_MUTANTS = [
    ("alu-dst15", 0x07, False),
    ("load-dst15", 0x79, False),
    ("lddw-dst15", 0x18, False),
    ("jump-dst15", 0x15, True),
]

AXIOM_THEOREMS = [
    *ss.SBPF_AXIOM_THEOREMS,
    "insnDstOkBool_iff", "fDstBoundFuel_sound",
    "fDstBoundOk_sound",
    "runFastTraceFuel_abs_of_dstBoundOk",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about the whole-text "
    "destination-bound scan and two complete executions "
    "(signed multibyte data; two accounts with only the "
    "first signing, sol_log_ reached in both); "
    "whole-program model-to-ELF equivalence for the Memo "
    "acceptance rule is not proved, and eight "
    "kernel-decided inputs across the bridge legs "
    "agreeing exactly does not prove it for any other "
    "input",
    "the destination bound is now kernel-decided over "
    "the paged text itself, every one of the 7,233 "
    "slots including the 209 lddw second slots, and "
    "fDstBoundOk_sound turns that scan into the "
    "per-pc hypothesis runFastTraceFuel_abs needs; the "
    "Python-side bound over the 7,024 decoded "
    "instruction starts is kept as a cross-check, and "
    "the two must agree, but the scan is over the same "
    "paged literals the chunks execute, so it does not "
    "by itself tie those literals to the pinned ELF",
    "each execution is decided in 2,500-step chunks for "
    "the same measured reason as the signed leg (a "
    "single kernel decide over ~15,000 steps OOMs; late "
    "chunks OOM on write-overlay scans unless the "
    "checkpoint overlay is compacted); every chunk "
    "decide pins the full end state, write overlay in "
    "history form included, to the next checkpoint, and "
    "the append theorems compose outcome and trace, but "
    "the checkpoints themselves are interpreter "
    "snapshots re-derived from the fixture in tests, "
    "and the compaction of the history overlay to "
    "coalesced byte runs between chunks is checked in "
    "Python over every written address, not proved in "
    "Lean",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the paging "
    "is Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, asserted "
    "in tests), and cross-checked by the dst scan, "
    "outcome and trace facts decided from the same "
    "literals",
    "the serialized inputs are the bridge fixture (one "
    "signer account with multibyte data; two accounts, "
    "first signing and second not, with data \"hi\"), "
    "not validator transactions; LiteSVM/Agave "
    "agreement for these input classes is not re-run "
    "here",
    "log byte lists are the UTF-8 encoding of the "
    "interpreter's log strings; the multibyte case's "
    "memo log line is not pure ASCII (it carries the "
    "c3 a9 bytes for é, asserted in tests), and the "
    "decided byte list is exactly those bytes, so the "
    "encoding step is pinned by the kernel decide for "
    "this input rather than assumed ASCII-only",
    "the differential ring (two signers valid and "
    "invalid, three- and four-byte UTF-8 sequences, "
    "neither account signing, only the second account "
    "signing, invalid UTF-8 at byte 2) is "
    "interpreter-exercised only; those paths are not "
    "kernel-decided in this leg, and no abort syscall "
    "is reached on either decided path, so abort "
    "semantics remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def dst_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, layout, signers, data, account in CASES:
        row = ss._run_case(loaded, program_key, layout,
                           signers, data, chunked=True)
        cases.append({"label": label, "account": account,
                      **row})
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


def all_slot_dst_bound(elf):
    """Python cross-check of the kernel scan: decode
    every slot (not only instruction starts) and check
    the dst bound, counting lddw second slots."""
    loaded = sbpf.load_program(elf)
    text = loaded["text"]
    slots = [text[i * 8:i * 8 + 8]
             for i in range(len(text) // 8)]
    starts = sbpf_slice.instruction_starts(slots)
    violations = []
    for i, slot in enumerate(slots):
        nxt = slots[i + 1] if i + 1 < len(slots) \
            else b"\0" * 8
        decoded = sbpf_slice.decode_slot(slot, nxt)
        if decoded["kind"] in ("alu", "load", "lddw") \
                and decoded["dst"] >= 11:
            violations.append(i)
    return {
        "slots": len(slots),
        "instruction_starts": len(starts),
        "lddw_second_slots": len(slots) - len(starts),
        "violations": violations,
        "bound_holds": not violations,
    }


def render_dst_fragment(elf, whole):
    """Lean fragment deciding the whole-text dst scan
    over the paged pinned text, plus the synthetic
    one-slot mutants. Generated; tests re-render from
    the pinned fixture."""
    loaded = whole["_loaded"]
    lines = [
        "-- Generated by proof/sbpf_dst_signer.py from",
        "-- the pinned Memo ELF; do not edit by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
    ]
    lines += ss._page_list_literal("dstTextPages",
                                   loaded["text"])
    lines += ["", "def dstSyscalls : List (Nat \u00d7 Syscall)"
              " := ["]
    for pc, name in whole["syscalls"].items():
        lines.append(
            f"  ({pc}, {sbpf_slice.lean_syscall(name)}),")
    lines += [
        "]",
        "",
        "def dstFProg : FProg where",
        "  textPages := dstTextPages",
        f"  slotsPerPage := {ss.PAGE_SIZE // 8}",
        f"  slotCount := {whole['slots']}",
        "  syscalls := dstSyscalls",
        f"  textOffset := {whole['text_offset']}",
        f"  imageLen := {whole['image_len']}",
        f"  textLen := {whole['text_len']}",
        "",
        "-- Every slot, lddw second slots included, writes",
        "-- only registers below 11 when presented.",
        "set_option maxRecDepth 100000 in",
        "example : fDstBoundOk dstFProg = true",
        "    := by decide +kernel",
        "",
    ]
    for label, opcode, expected in DST_MUTANTS:
        name = label.replace("-", "_")
        slot = bytes([opcode, 0x0F, 0, 0, 0, 0, 0, 0])
        lines += ss._page_list_literal(f"{name}Pages", slot)
        lines += [
            "",
            f"def {name}FProg : FProg where",
            f"  textPages := {name}Pages",
            f"  slotsPerPage := {ss.PAGE_SIZE // 8}",
            "  slotCount := 1",
            "  syscalls := []",
            "  textOffset := 0",
            "  imageLen := 8",
            "  textLen := 8",
            "",
            f"-- {label}: dst nibble 15, scan is "
            f"{str(expected).lower()}.",
            f"example : fDstBoundOk {name}FProg = "
            f"{str(expected).lower()}",
            "    := by decide +kernel",
            "",
        ]
    lines += ["end MeridianSbpf", ""]
    return "\n".join(lines)


def dst_kernel_check(elf, whole):
    """Kernel-decide the dst scan fragment in its own
    Lean process, importing Sbpf.lean compiled once to
    an olean (same pattern as ss.kernel_check)."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "Sbpf.lean").write_text(
            (HERE / "Sbpf.lean").read_text())
        build = subprocess.run(
            [lean, "-o", str(tmp / "Sbpf.olean"),
             str(tmp / "Sbpf.lean")],
            capture_output=True, text=True, timeout=600,
            cwd=tmp)
        if build.returncode != 0:
            return {"checked": True, "ok": False,
                    "stage": "Sbpf.lean olean build",
                    "stderr_tail": build.stderr[-500:]}
        path = tmp / "dst-bound.lean"
        path.write_text(render_dst_fragment(elf, whole))
        run = subprocess.run(
            [lean, str(path)], capture_output=True,
            text=True, timeout=600,
            env={**os.environ, "LEAN_PATH": str(tmp)},
            cwd=tmp)
    return {
        "checked": True,
        "ok": run.returncode == 0,
        "slots": whole["slots"],
        "mutants": [
            {"label": label, "opcode": opcode,
             "expected_scan": expected}
            for label, opcode, expected in DST_MUTANTS],
        "output_tail": (run.stdout + run.stderr)[-500:],
    }


def _proved(cases, whole):
    proved = [
        "insnDstOkBool_iff / fDstBoundFuel_sound / "
        "fDstBoundOk_sound / "
        "runFastTraceFuel_abs_of_dstBoundOk: the Boolean "
        "whole-text scan in proof/Sbpf.lean is sound for "
        "the destination-register bound at every pc the "
        "paged program can present (every slot decoded "
        "as fInsnAt presents it, lddw second slots "
        "included), and an accepted scan discharges the "
        "hypothesis of the fast/semantics simulation "
        "theorem, so that hypothesis is no longer "
        "assumed or Python-checked for the decided "
        "executions (semantics model)",
        f"kernel decide over the paged pinned Memo text: "
        f"fDstBoundOk = true over all {whole['slots']:,} "
        "slots, so every instruction this text can "
        "present at any pc writes only registers below "
        "11 (this text)",
        "fStep_abs / runFastTraceFuel_abs / packTrace_inj "
        "/ packTrace_append / runFuel_append / "
        "traceFuel_append_running / absState_fInitState "
        "(iteration 6, unchanged): the kernel-executable "
        "representation steps, halts and traces exactly "
        "as the semantics model under the 11-register "
        "invariant and the destination bound now "
        "discharged by the scan above, packed trace "
        "segments are exact pc-trace equality, and fuel "
        "segments compose across a still-running "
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
    all_slots = all_slot_dst_bound(elf)
    cases = dst_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    dst_kernel = dst_kernel_check(elf, whole)
    kernel = {**kernel, "dst_bound": dst_kernel,
              "ok": bool(kernel.get("ok"))
              and bool(dst_kernel.get("ok"))}
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", AXIOM_THEOREMS)
    escapes = proofseat.audit_lean([HERE / "Sbpf.lean"])
    proved = _proved(cases, whole) if (
        kernel.get("ok") and axioms.get("standard_only")
        and escapes["escapes"] == []
        and bound["bound_holds"]
        and all_slots["bound_holds"]
        and all(c["agree"] for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-dst-signer",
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
        "all_slot_dst_bound": all_slots,
        "trace_base": ss.TRACE_BASE,
        "page_size": ss.PAGE_SIZE,
        "chunk_steps": ss.CHUNK_STEPS,
        "cases": [ss._public_case(c) for c in cases],
        "differentials": diffs,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "escape_audit": {"escapes": escapes["escapes"]},
        "proved": proved,
        "proved_note": "proved is the Lean model plus "
                       "kernel-decided facts about the "
                       "whole-text destination-bound scan "
                       "and the multibyte / "
                       "two-account-signer executions, "
                       "chunk by chunk; equivalence for "
                       "all inputs is not proved",
        "exercised": [
            "interpreter differentials around the decided "
            "pair: "
            + "; ".join(
                f"{d['label']} {d['interpreter']['steps']} "
                f"steps ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "destination-register bound cross-checks: "
            f"Python over the {bound['instruction_starts']} "
            "decoded instruction starts (max dst by kind "
            f"{bound['max_dst_by_kind']}, bound holds "
            f"{bound['bound_holds']}) and over all "
            f"{all_slots['slots']} slots including "
            f"{all_slots['lddw_second_slots']} lddw second "
            f"slots (violations {all_slots['violations']}), "
            "agreeing with the kernel-decided scan",
            "synthetic dst-bound mutants decided in the "
            "same fragment: "
            + ", ".join(
                f"{label} scan={str(expected).lower()}"
                for label, _opcode, expected in DST_MUTANTS)
            + " (dst nibble 15 in each; only the writing "
            "kinds scan false)",
            "tamper mutants on each decided case's final "
            "chunk (packed trace segment + 1, halt r0 "
            "flipped 0 -> 3 << 32 / error code -> 0) are "
            "rejected by the kernel decide: "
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
        "# Memo destination bound, multibyte and "
        "two-account signer traces in the Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), pinned "
        f"ELF sha256 `{receipt['elf_sha256']}`, pin match "
        f"{receipt['elf_pin_matches']}.",
        "",
        f"- dst-bound scan: fDstBoundOk over "
        f"{receipt['all_slot_dst_bound']['slots']} slots "
        f"({receipt['all_slot_dst_bound']['instruction_starts']} "
        "instruction starts, "
        f"{receipt['all_slot_dst_bound']['lddw_second_slots']} "
        "lddw second slots), kernel ok "
        f"{receipt['kernel_check']['dst_bound'].get('ok')}, "
        "Python violations "
        f"{receipt['all_slot_dst_bound']['violations']}.",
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
        description="Build the Memo dst-bound / signer "
                    "receipt.")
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
          f"kernel ok {receipt['kernel_check'].get('ok')}, "
          "dst scan ok "
          f"{receipt['kernel_check']['dst_bound'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
