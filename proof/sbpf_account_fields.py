"""Two-signer invalid and account-field shapes
kernel-decided; checkpoint composition proved.

The kernel-decided Memo executions before this leg left
three neighbouring shapes only interpreter-exercised
(named as such in the iteration-16 limits): two signing
accounts whose memo data is invalid, a signing account
with a nonzero owner, and a signing account with zero
lamports. This leg kernel-decides all three in the fast
layer, chunk by chunk, with the overlay-compaction
check decided at every chunk boundary:

  two-signers-invalid
              two accounts, both signers, memo bytes
              c0 80 (an overlong two-byte UTF-8
              encoding of NUL): logs "Signed by ..."
              for both accounts (two sol_log_ calls),
              then rejects InvalidInstructionData,
              r0 = 3 << 32, logging "Invalid UTF-8,
              from byte 0" as a third sol_log_, in
              26,850 steps. First kernel-decided
              execution that rejects on the data after
              logging two signers, and the first
              decided overlong-encoding input; the
              iteration-16 partial-log rejection was
              MissingRequiredSignature after two
              signers, with no third log line.
  owner-signer
              one signing, writable account whose
              owner is 0x02 * 32 instead of the zero
              key: accepts, r0 = 0, both sol_log_
              lines, in 14,956 steps. The serialized
              input differs from the signed-valid
              input at exactly the 32 owner bytes
              (offsets 48-79) and the execution takes
              the same step count with the same logs,
              so for this input neither the verdict
              nor the executed path length depends on
              the owner field. First kernel-decided
              execution whose signer has a nonzero
              owner.
  zero-lamport-signer
              one signing, writable account carrying
              zero lamports: accepts, r0 = 0, both
              sol_log_ lines, in 14,956 steps. The
              serialized input differs from the
              signed-valid input at exactly the
              lamports bytes (offsets 80-82, the
              nonzero bytes of 1000000) and the
              execution again takes the same step
              count with the same logs. First
              kernel-decided execution whose signer
              carries no lamports.

proof/Sbpf.lean also gains three theorems composing
the checkpoint machinery across boundaries:
runFastTraceFuel_append_three_running (two successive
running segments compose concretely: the whole
m + n + k run is the third segment from the second
checkpoint, with the three segment traces
concatenating in order),
runFastTraceFuel_checkpoint_overlay_congr_halted
(under the checkpoint-substitution hypotheses, a
continuation from the compacted checkpoint that halts
with r0 makes the unsegmented run abstractly halt
with the same r0 -- the final-chunk form of the
boundary step) and
runFastTraceFuel_checkpoint_overlay_congr_trace_length
(the whole run's trace length is the first segment's
fuel plus the substituted continuation's trace
length, so a boundary compaction neither drops nor
duplicates a recorded pc).

Labels, plainly: proved is the Lean semantics model
(the three new theorems on top of the iteration 10-16
checker/congruence/composition/terminal-stability/
dichotomy theorems) plus kernel-decided facts about
these exact paged bytes: three complete executions
and the overlay equality at each chunk boundary.
Distinct kernel-decided inputs across the bridge legs
go from twenty-three to twenty-six. Not proved:
model-to-ELF equivalence for all inputs -- two
signers rejecting on overlong data, one nonzero owner
and one zero-lamport signer appearing once each is
not equivalence -- agreement with Agave, and that the
paged literals are the ELF / input bytes by a Lean
theorem.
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
import sbpf_dst_signer as ds  # noqa: E402
import sbpf_partial_log as pl  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

OWNER_SIGNER_ACCOUNTS = pl.OWNER_SIGNER_ACCOUNTS
ZERO_LAMPORT_SIGNER_ACCOUNTS = (
    pl.ZERO_LAMPORT_SIGNER_ACCOUNTS)
RENT_EPOCH_SIGNER_ACCOUNTS = pl.RENT_EPOCH_SIGNER_ACCOUNTS

_BASE_ACCOUNT = pl._BASE_ACCOUNT

EXECUTABLE_DATA_SIGNER_ACCOUNTS = [{
    **_BASE_ACCOUNT, "executable": True, "data": b"xyz"}]
OWNER_DATA_SIGNER_ACCOUNTS = [{
    **_BASE_ACCOUNT, "owner": bytes([2]) * 32,
    "data": b"xyz"}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80", None,
     "two accounts: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; key 0x02 * 32 owner "
     "the Memo program id lamports 1000000 readonly "
     "signer true; memo data c0 80 (overlong two-byte "
     "UTF-8 encoding of NUL)"),
    ("owner-signer", ("payer",), (True,), b"hi",
     OWNER_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner 0x02 * 32 "
     "lamports 1000000 writable signer true; memo "
     "data \"hi\""),
    ("zero-lamport-signer", ("payer",), (True,), b"hi",
     ZERO_LAMPORT_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner zero lamports "
     "0 writable signer true; memo data \"hi\""),
]

# Interpreter-only ring: the account-field and data
# variants that remain.
DIFFERENTIALS = [
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian", None),
    ("rent-epoch-signer", ("payer",), (True,), b"hi",
     RENT_EPOCH_SIGNER_ACCOUNTS),
    ("executable-data-signer", ("payer",), (True,),
     b"hi", EXECUTABLE_DATA_SIGNER_ACCOUNTS),
    ("owner-data-signer", ("payer",), (True,), b"hi",
     OWNER_DATA_SIGNER_ACCOUNTS),
    ("signed-truncated-early", ("payer",), (True,),
     b"\xc3", None),
]

AXIOM_THEOREMS = [
    *pl.AXIOM_THEOREMS,
    "runFastTraceFuel_append_three_running",
    "runFastTraceFuel_checkpoint_overlay_congr_halted",
    "runFastTraceFuel_checkpoint_overlay_congr_"
    "trace_length",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (two signing accounts logging then "
    "rejecting InvalidInstructionData on overlong "
    "UTF-8 data, one nonzero-owner signing account "
    "accepting memo data \"hi\", one zero-lamport "
    "signing account accepting memo data \"hi\") and "
    "the overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- "
    "these three shapes each appearing in one "
    "kernel-decided execution is still not equivalence "
    "for other account counts, keys, owners, lamports, "
    "account data, memo data or serializations, and "
    "twenty-six kernel-decided inputs across the "
    "bridge legs agreeing exactly does not prove it "
    "for any other input",
    "the two-signers-invalid case pins the "
    "reject-on-data log order for this input only: "
    "both Signed-by lines are emitted, in account "
    "order, before the Invalid UTF-8 line, for these "
    "keys and this overlong encoding; no theorem here "
    "states the log order or the invalid-byte offset "
    "for other account counts, keys or invalid data, "
    "and other overlong encodings remain undecided "
    "shapes",
    "the owner-signer and zero-lamport-signer cases "
    "pin one owner value (0x02 * 32, differing from "
    "the signed-valid input at exactly offsets "
    "48-79) and one lamports value (0, differing at "
    "exactly offsets 80-82) for these inputs only: "
    "both executions take the signed-valid step count "
    "with identical logs, but no theorem here states "
    "owner or lamports independence for other values "
    "or inputs; the rent-epoch variant and the "
    "combined executable/data and owner/data variants "
    "remain undecided shapes, interpreter-exercised "
    "only in the differential ring",
    "runFastTraceFuel_append_three_running, "
    "runFastTraceFuel_checkpoint_overlay_congr_halted "
    "and runFastTraceFuel_checkpoint_overlay_congr_"
    "trace_length are model theorems: they state "
    "that two successive running segments compose "
    "with concatenating traces, that a halt decided "
    "from a compacted checkpoint is the abstracted "
    "halt of the unsegmented run, and that segment "
    "trace lengths add across a substituted boundary; "
    "they say nothing about whether a checkpoint or "
    "halted state is the right record of a real "
    "execution, and no decided path here faults, so "
    "the faulted branch of the iteration-16 dichotomy "
    "remains proved for the model but not exercised "
    "by a kernel-decided faulting execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its "
    "own Lean process, for the same measured "
    "kernel-cache reason as the signed leg; the "
    "boundary decides use the same history/compact "
    "literals the chunk decides pin, re-derived from "
    "the fixture in tests, so the compaction step "
    "between chunks is kernel-decided, but the "
    "checkpoints themselves are still interpreter "
    "snapshots; a fragment process killed silently "
    "(nonzero exit, no output -- an OOM kill, never a "
    "decide verdict, which always prints) is retried "
    "up to three attempts with the count recorded per "
    "chunk/boundary/mutant in the receipt",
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
    "a zero-lamport account survives to execution) "
    "is outside the decided facts",
    "the differential ring (long ASCII memo, "
    "rent-epoch signer, executable-plus-data signer, "
    "owner-plus-data signer, truncated UTF-8 at byte "
    "0) is interpreter-exercised only; those paths "
    "are not kernel-decided in this leg, and no abort "
    "syscall is reached on any decided path, so abort "
    "semantics remain a table lookup",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def account_fields_cases(elf):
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
        "runFastTraceFuel_append_three_running: two "
        "successive running fuel segments in the fast "
        "layer compose concretely -- if the first "
        "segment ends still running in s' and the "
        "second from s' ends still running in s'', "
        "the whole m + n + k run is the third segment "
        "from s'' with the three segment traces "
        "concatenating in order, composed from "
        "runFastTraceFuel_append_running at each "
        "boundary, so checkpoint states themselves, "
        "not only their abstractions, chain across "
        "more than two chunks (semantics model)",
        "runFastTraceFuel_checkpoint_overlay_congr_"
        "halted: under the checkpoint-substitution "
        "hypotheses of iteration 14, a continuation "
        "from the compacted checkpoint that halts "
        "with r0 makes the unsegmented run abstractly "
        "halt with the same r0 in the abstraction of "
        "the halted state, with the segment traces "
        "concatenating -- the final-chunk form of the "
        "boundary step, so the halt a last chunk "
        "decides from a compacted checkpoint is the "
        "halt of the whole execution (semantics "
        "model)",
        "runFastTraceFuel_checkpoint_overlay_congr_"
        "trace_length: under the same hypotheses, the "
        "whole run's trace length is the first "
        "segment's fuel plus the substituted "
        "continuation's trace length, composed from "
        "the checkpoint trace concatenation and the "
        "iteration-16 running-length lemma, so a "
        "boundary compaction neither drops nor "
        "duplicates a recorded pc and decided segment "
        "lengths add to the decided whole-execution "
        "length (semantics model)",
        "runFastTraceFuel_append_cases / "
        "runFastTraceFuel_trace_length_le / "
        "runFastTraceFuel_trace_length_eq_of_running "
        "(iteration 16), "
        "runFastTraceFuel_append_running / "
        "runFastTraceFuel_append_halted / "
        "runFastTraceFuel_append_fault / "
        "runFastTraceFuel_checkpoint_overlay_congr "
        "(iterations 14-15) and "
        "runFastTraceFuel_overlay_congr (iteration "
        "13): checkpointed chunk decides chain inside "
        "the kernel-executable representation, and "
        "continuing from a checkpoint whose write "
        "overlay was replaced by a form passing "
        "fOverlayEqBool gives the same abstracted "
        "outcome as the unsegmented run with the "
        "segment traces concatenating (semantics "
        "model)",
        "fOverlayEqBool_bounded / "
        "fOverlayEqBool_refl / fOverlayEqBool_symm "
        "/ fOverlayEqBool_trans (iteration 12), "
        "fOverlayEqBool_sound / "
        "fOverlayEqBool_complete / "
        "fOverlayEqBool_iff / "
        "fOverlayEqBool_false_exists (iterations "
        "10-11) and absState_overlay_congr: the "
        "overlay check is an equivalence relation on "
        "bounded overlays and decides byte-map "
        "equality exactly over every base memory and "
        "address (semantics model)",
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
        "iteration-9 whole-text scan kernel-decided, "
        "and packed trace segments are exact "
        "pc-trace equality (semantics model)",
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
        "the two-signers-invalid execution is the "
        "first kernel-decided input that rejects "
        "InvalidInstructionData after logging two "
        "signers (both Signed-by lines, in account "
        "order, then the Invalid UTF-8 line as a "
        "third sol_log_), on the first decided "
        "overlong UTF-8 encoding (c0 80); the "
        "owner-signer execution is the first "
        "kernel-decided input whose signer has a "
        "nonzero owner, differing from the "
        "signed-valid input at exactly the 32 owner "
        "bytes with the same step count and logs; "
        "the zero-lamport-signer execution is the "
        "first kernel-decided input whose signer "
        "carries zero lamports, differing at exactly "
        "the lamports bytes, again with the same "
        "step count and logs (these inputs, this "
        "fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = account_fields_cases(elf)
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
        "kind": "memo-account-fields",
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
                       "two-signers-invalid, "
                       "owner-signer and "
                       "zero-lamport-signer "
                       "executions, chunk by chunk, "
                       "and the overlay-compaction "
                       "equality at each chunk "
                       "boundary; equivalence for all "
                       "inputs is not proved",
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
        "# Memo two-signer invalid and account-field "
        "shapes in the Lean model",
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
        description="Build the Memo two-signer "
                    "invalid and account-field shapes "
                    "receipt.")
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
