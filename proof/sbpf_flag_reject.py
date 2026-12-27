"""Executable-flag and rejecting shapes kernel-decided;
fast-layer terminal stability proved.

The kernel-decided Memo executions before this leg left
three neighbouring shapes only interpreter-exercised:
a duplicated account that does not sign, invalid UTF-8
after a valid ASCII prefix, and a signing account with
the executable flag set (the one serialized flag byte
no decided execution had flipped; the signer byte is
offset 9 and the writable byte offset 10, both decided
in earlier legs). This leg kernel-decides all three in
the fast layer, chunk by chunk, with the
overlay-compaction check decided at every chunk
boundary of the multi-chunk cases:

  duplicate-unsigned
              the same unsigned account passed twice;
              the second occurrence serializes as an
              8-byte duplicate slot carrying no flags
              of its own. Rejects
              MissingRequiredSignature, r0 = 8 << 32,
              no logs and no syscall reached, in 733
              steps. The serialized input differs from
              the duplicate-signer input decided in the
              account-shapes leg at exactly one byte,
              the signer flag at offset 9. First
              kernel-decided execution whose duplicate
              slot is on a rejecting path.
  signed-invalid-late
              one signing account, memo bytes 68 69 ff
              ("hi" then 0xFF): rejects
              InvalidInstructionData, r0 = 3 << 32,
              logging the Signed-by line and "Invalid
              UTF-8, from byte 2". First kernel-decided
              execution whose invalid byte is at a
              nonzero offset; every earlier decided
              invalid input failed at byte 0.
  executable-signer
              one signing, writable account with the
              executable flag set: accepts, r0 = 0,
              both sol_log_ lines. The serialized
              input differs from the signed-valid input
              at exactly one byte, the executable flag
              at offset 11, and the execution takes one
              step fewer (14,955 vs 14,956), so the
              executed path depends on that byte and
              the verdict for this input does not.
              First kernel-decided execution whose
              signer is executable.

proof/Sbpf.lean also gains
runFastTraceFuel_append_halted and
runFastTraceFuel_append_fault: once a fast-layer fuel
segment has halted or faulted, extra fuel changes
neither the outcome nor the trace. With the
iteration-14 append_running lemma that covers every
first segment -- still running continues, halted or
faulted is final -- so a chunk decide that reaches
the halt also decides every larger fuel bound, not
only the exact step count the chunk literals pin.

Labels, plainly: proved is the Lean semantics model
(the two terminal-stability theorems on top of the
iteration 10-14 checker/congruence/composition
theorems) plus kernel-decided facts about these exact
paged bytes: three complete executions and the
overlay equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
seventeen to twenty. Not proved: model-to-ELF
equivalence for all inputs -- a duplicated unsigned
account, one late invalid byte and one executable
signer appearing once each is not equivalence --
agreement with Agave, and that the paged literals are
the ELF / input bytes by a Lean theorem. As in the
account-shapes leg, a duplicate slot carries no
signer flag, so the model's signer list for the
duplicate case is the effective, merged flags.
"""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_account_shapes as ash  # noqa: E402
import sbpf_dst_signer as ds  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

EXECUTABLE_SIGNER_ACCOUNTS = [{
    "key": bytes([1]) * 32, "owner": bytes(32),
    "lamports": 1_000_000, "data": b"",
    "is_signer": True, "is_writable": True,
    "executable": True, "rent_epoch": 0}]

DATA_SIGNER_ACCOUNTS = [{
    "key": bytes([1]) * 32, "owner": bytes(32),
    "lamports": 1_000_000, "data": b"xyz",
    "is_signer": True, "is_writable": True,
    "executable": False, "rent_epoch": 0}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("duplicate-unsigned", ("payer", "payer"),
     (False, False), b"hi", None,
     "two account slots for one account: key 0x01 * 32 "
     "owner zero lamports 1000000 writable signer "
     "false, then an 8-byte duplicate slot (marker 0 = "
     "duplicate of account 0, 7 pad bytes) with no "
     "flags of its own; memo data \"hi\""),
    ("signed-invalid-late", ("payer",), (True,),
     b"hi\xff", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data 68 69 ff "
     "(\"hi\" then 0xFF, invalid at byte 2)"),
    ("executable-signer", ("payer",), (True,), b"hi",
     EXECUTABLE_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true executable true; "
     "memo data \"hi\""),
]

# Interpreter-only ring: the rejecting neighbours that
# remain, plus the account-data variant.
DIFFERENTIALS = [
    ("three-third-unsigned", ("payer", "data", "extra"),
     (True, True, False), b"hi", None),
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80", None),
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian", None),
    ("data-signer", ("payer",), (True,), b"hi",
     DATA_SIGNER_ACCOUNTS),
]

AXIOM_THEOREMS = [
    *ash.AXIOM_THEOREMS,
    "runFastTraceFuel_append_halted",
    "runFastTraceFuel_append_fault",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one duplicated unsigned account "
    "rejecting MissingRequiredSignature with no logs, "
    "one signing account with invalid UTF-8 at byte 2 "
    "rejecting InvalidInstructionData, one executable "
    "signing account accepting memo data \"hi\") and "
    "the overlay-compaction equality at each chunk "
    "boundary of the multi-chunk cases; whole-program "
    "model-to-ELF equivalence for the Memo acceptance "
    "rule is not proved -- these three shapes each "
    "appearing in one kernel-decided execution is "
    "still not equivalence for other account counts, "
    "keys, owners, lamports, data or serializations, "
    "and twenty kernel-decided inputs across the "
    "bridge legs agreeing exactly does not prove it "
    "for any other input",
    "the duplicate-unsigned case states the model's "
    "signer list as effective flags: a duplicate slot "
    "in the serialized input carries no signer or "
    "writable flag, so the program necessarily treats "
    "the duplicate as the first occurrence; the input "
    "differs from the decided duplicate-signer input "
    "at exactly the signer flag byte (offset 9, "
    "asserted in tests), and an equivalence statement "
    "over per-meta flags before merging is not what "
    "is decided here",
    "the signed-invalid-late case pins one nonzero "
    "invalid offset (byte 2, after an ASCII prefix, "
    "0xFF lead) for this input only; other invalid "
    "offsets, lead bytes and truncated multi-byte "
    "sequences at a nonzero offset remain undecided "
    "shapes, and no theorem here states where the "
    "program reports the invalid byte in general",
    "the executable-signer case pins the executable "
    "flag for this input only: the serialized input "
    "differs from the signed-valid input at exactly "
    "the flag byte (offset 11, asserted in tests) "
    "and the execution takes one step fewer, but no "
    "theorem here states flag-independence for other "
    "inputs; owner, lamports, rent-epoch and "
    "account-data variants remain undecided shapes "
    "(the data-bearing signer is interpreter-"
    "exercised only, in the differential ring)",
    "runFastTraceFuel_append_halted and "
    "runFastTraceFuel_append_fault are model "
    "theorems: they state that extra fuel after a "
    "halt or fault in the fast layer changes neither "
    "outcome nor trace, composing with the "
    "iteration-14 append_running and checkpoint-"
    "substitution theorems to cover every first "
    "segment; they say nothing about whether a "
    "halted state is the right record of a real "
    "execution, and no decided path here faults, so "
    "the fault case is proved for the model but not "
    "exercised by a kernel-decided faulting execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its "
    "own Lean process, for the same measured "
    "kernel-cache reason as the signed leg; the "
    "boundary decides use the same history/compact "
    "literals the chunk decides pin, re-derived from "
    "the fixture in tests, so the compaction step "
    "between chunks is kernel-decided for the "
    "multi-chunk cases (the duplicate-unsigned case "
    "is a single chunk and has no boundary), but the "
    "checkpoints themselves are still interpreter "
    "snapshots; a fragment process killed silently "
    "(nonzero exit, no output -- an OOM kill, never "
    "a decide verdict, which always prints) is "
    "retried up to three attempts with the count "
    "recorded per chunk/boundary/mutant in the "
    "receipt",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the "
    "paging is Python-side, re-derived from the "
    "checked-in fixture whose sha256 matches the pin "
    "(pages concatenate to the text/image/input "
    "bytes, asserted in tests), and cross-checked by "
    "the dst scan, outcome, trace and overlay facts "
    "decided from the same literals",
    "the serialized inputs are the bridge fixture, "
    "not validator transactions; LiteSVM/Agave "
    "agreement for these shapes is not re-run here, "
    "and how a real transaction's account metas "
    "merge into this serialization (including when "
    "an executable account may sign) is outside the "
    "decided facts",
    "the differential ring (third of three accounts "
    "unsigned, two signers with invalid data, long "
    "ASCII memo, data-bearing signer) is "
    "interpreter-exercised only; those paths are "
    "not kernel-decided in this leg, and no abort "
    "syscall is reached on any decided path, so "
    "abort semantics remain a table lookup",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def flag_reject_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for (label, layout, signers, data, accounts,
         account) in CASES:
        row = ss._run_case(loaded, program_key, layout,
                           signers, data, chunked=True,
                           accounts=accounts)
        cases.append({"label": label, "account": account,
                      **row})
    return cases


def differentials(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, layout, signers, data, accounts in (
            DIFFERENTIALS):
        row = ss._run_case(loaded, program_key, layout,
                           signers, data,
                           accounts=accounts)
        interp = row.pop("interpreter")
        row.pop("_buf")
        rows.append({
            "label": label,
            **row,
            "interpreter": {
                k: interp[k] for k in (
                    "ok", "error_kind", "halt", "fault",
                    "r0", "logs", "syscalls", "steps",
                    "trace_sha256", "trace_distinct_pcs",
                    "final_pc")},
        })
    return rows


def _proved(cases, kernel):
    proved = [
        "runFastTraceFuel_append_halted / "
        "runFastTraceFuel_append_fault: once a "
        "fast-layer fuel segment has halted or "
        "faulted, running it with any extra fuel "
        "gives exactly the same outcome and trace, "
        "so with runFastTraceFuel_append_running "
        "(iteration 14) every first segment is "
        "covered -- still running continues from "
        "the checkpoint, halted or faulted is "
        "final -- and a chunk decide that reaches "
        "the halt also decides every larger fuel "
        "bound (semantics model)",
        "runFastTraceFuel_append_running / "
        "runFastTraceFuel_checkpoint_overlay_congr "
        "(iteration 14) and "
        "runFastTraceFuel_overlay_congr (iteration "
        "13): checkpointed chunk decides chain "
        "inside the kernel-executable "
        "representation, and continuing from a "
        "checkpoint whose write overlay was "
        "replaced by a form passing fOverlayEqBool "
        "gives the same abstracted outcome as the "
        "unsegmented run with the segment traces "
        "concatenating (semantics model)",
        "fOverlayEqBool_bounded / "
        "fOverlayEqBool_refl / fOverlayEqBool_symm "
        "/ fOverlayEqBool_trans (iteration 12), "
        "fOverlayEqBool_sound / "
        "fOverlayEqBool_complete / "
        "fOverlayEqBool_iff / "
        "fOverlayEqBool_false_exists (iterations "
        "10-11) and absState_overlay_congr: the "
        "overlay check is an equivalence relation "
        "on bounded overlays and decides byte-map "
        "equality exactly over every base memory "
        "and address (semantics model)",
        "fDstBoundOk_sound / "
        "runFastTraceFuel_abs_of_dstBoundOk "
        "(iteration 9) and fStep_abs / "
        "runFastTraceFuel_abs / packTrace_inj / "
        "packTrace_append / runFuel_append / "
        "traceFuel_append_running / "
        "absState_fInitState (iteration 6): the "
        "kernel-executable representation steps, "
        "halts and traces exactly as the semantics "
        "model under the destination bound the "
        "iteration-9 whole-text scan "
        "kernel-decided, and packed trace segments "
        "are exact pc-trace equality (semantics "
        "model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        outcome = (f"halts r0 = {interp['r0']}"
                   if interp["error_kind"] is None else
                   f"halts r0 = {interp['r0']} "
                   f"({interp['error_kind']})")
        proved.append(
            f"kernel decide over the {case['label']} "
            f"execution in {len(case['chunks'])} "
            f"chunk(s) of at most "
            f"{ss.CHUNK_STEPS:,} steps: "
            "runFastTraceFuel of the paged whole "
            "text on the paged serialized input "
            f"({case['account']}) ends each chunk "
            "in exactly the interpreter checkpoint "
            "state (registers, pc, call stack, "
            "write overlay, logs, return data) "
            "with the exact interpreter pc-trace "
            f"segment, and the last chunk {outcome} "
            f"with log byte lists "
            f"{interp['log_bytes']} and empty call "
            f"stack; {interp['steps']:,} steps in "
            "total (this input, this execution)")
        case_boundaries = [
            b for b in kernel.get("overlay", {})
            .get("boundaries", [])
            if b["case"] == case["label"]]
        if case_boundaries:
            proved.append(
                f"kernel decide at each of the "
                f"{len(case_boundaries)} chunk "
                f"boundaries of {case['label']}: "
                "fOverlayEqBool of the history-form "
                "end overlay against the compacted "
                "checkpoint overlay is true "
                "(history "
                f"{min(b['history_entries'] for b in case_boundaries)}"
                "-"
                f"{max(b['history_entries'] for b in case_boundaries)} "
                "entries compacting to "
                f"{min(b['compact_entries'] for b in case_boundaries)}"
                "-"
                f"{max(b['compact_entries'] for b in case_boundaries)} "
                "coalesced runs), so by "
                "fOverlayEqBool_sound and "
                "absState_overlay_congr each "
                "boundary's two overlay forms are "
                "the same byte map and the same "
                "abstracted semantics state, and by "
                "runFastTraceFuel_checkpoint_"
                "overlay_congr continuing from the "
                "compacted form has the same "
                "abstracted outcome and concatenated "
                "trace as the unsegmented run "
                "(these boundaries, this execution)")
    proved.append(
        "the duplicate-unsigned execution is the "
        "first kernel-decided input whose "
        "duplicate-account slot is on a rejecting "
        "path: it differs from the decided "
        "duplicate-signer input at exactly the "
        "signer flag byte and rejects with no logs "
        "and no syscall; the signed-invalid-late "
        "execution is the first kernel-decided "
        "invalid input failing at a nonzero byte "
        "offset (byte 2); the executable-signer "
        "execution differs from the signed-valid "
        "input at exactly the executable flag "
        "byte, takes one step fewer, and still "
        "accepts (these inputs, this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = flag_reject_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    overlay = sm.overlay_kernel_check(cases)
    kernel = {**kernel, "overlay": overlay,
              "ok": bool(kernel.get("ok"))
              and bool(overlay.get("ok"))}
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf",
        AXIOM_THEOREMS)
    escapes = proofseat.audit_lean([HERE / "Sbpf.lean"])
    proved = _proved(cases, kernel) if (
        kernel.get("ok") and axioms.get("standard_only")
        and escapes["escapes"] == []
        and bound["bound_holds"]
        and all_slots["bound_holds"]
        and all(c["agree"] for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-flag-reject",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_len": len(elf),
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean"],
        "whole_text": {
            k: whole[k] for k in (
                "entry_pc", "slots",
                "instruction_starts",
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
                       "duplicate-unsigned, "
                       "signed-invalid-late and "
                       "executable-signer executions, "
                       "chunk by chunk, and the "
                       "overlay-compaction equality at "
                       "each chunk boundary; "
                       "equivalence for all inputs is "
                       "not proved",
        "exercised": [
            "interpreter differentials around the "
            "decided cases: "
            + "; ".join(
                f"{d['label']} "
                f"{d['interpreter']['steps']} steps "
                f"ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "tamper mutants on each decided case's "
            "final chunk (packed trace segment + 1, "
            "halt r0 flipped) are rejected by the "
            "kernel decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", []))
            + "; the flipped-compact-byte mutant at "
            "the last boundary of each multi-chunk "
            "case decides fOverlayEqBool = false: "
            + ", ".join(
                f"{m['case']}/boundary"
                f"{m['boundary']} "
                f"rejected={m['rejected']}"
                for m in overlay.get("mutants", [])),
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    lines = [
        "# Memo executable-flag and rejecting shapes "
        "in the Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), "
        f"pinned ELF sha256 `{receipt['elf_sha256']}`, "
        f"pin match {receipt['elf_pin_matches']}.",
        "",
    ]
    for case in receipt["cases"]:
        interp = case["interpreter"]
        lines.append(
            f"- {case['label']}: data "
            f"{case['data_hex']}, {interp['steps']} "
            f"steps in {len(case['chunks'])} chunks, "
            f"{interp['trace_distinct_pcs']} distinct "
            f"pcs, ok {interp['ok']}, error kind "
            f"{interp['error_kind']}, r0 "
            f"{interp['r0']}, logs {interp['logs']}, "
            f"syscalls {interp['syscalls']}.")
    overlay = receipt["kernel_check"]["overlay"]
    lines.append(
        f"- overlay boundaries: "
        f"{len(overlay.get('boundaries', []))} "
        "history-vs-compact fOverlayEqBool decides, "
        f"ok {overlay.get('ok')}.")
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
    lines += ["", "Not an audit. Whole-program "
              "model-to-ELF equivalence is not proved.",
              ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the Memo executable-flag "
                    "and rejecting-shapes receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(
        render_summary(receipt))
    for case in receipt["cases"]:
        interp = case["interpreter"]
        print(f"{case['label']}: {interp['steps']} "
              f"steps, {len(case['chunks'])} chunks, "
              f"ok {interp['ok']}, kind "
              f"{interp['error_kind']}, agree "
              f"{case['agree']}")
    print(f"proved {len(receipt['proved'])} theorem "
          f"groups, kernel ok "
          f"{receipt['kernel_check'].get('ok')}, "
          "overlay ok "
          f"{receipt['kernel_check']['overlay'].get('ok')}")
    ok = (receipt["elf_pin_matches"]
          and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
