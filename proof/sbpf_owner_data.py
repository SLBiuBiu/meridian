"""Owner-plus-data, surrogate and truncated-four-byte
shapes kernel-decided; four-segment and packed-trace
composition proved.

The kernel-decided Memo executions before this leg left
three neighbouring shapes only interpreter-exercised
(named as such in the iteration-18 limits): a signing
account that is both nonzero-owner and data-bearing,
a surrogate UTF-8 encoding, and a truncated four-byte
UTF-8 sequence. This leg kernel-decides all three in
the fast layer, chunk by chunk, with the
overlay-compaction check decided at every chunk
boundary:

  owner-data-signer
              one signing, writable account whose
              owner is 0x02 * 32 and which carries
              3 bytes of account data "xyz": accepts,
              r0 = 0, both sol_log_ lines, in 14,958
              steps -- two more than the signed-valid
              execution, the same step count as the
              data-only signer of iteration 16, so
              for this input neither the verdict nor
              the executed path length depends on the
              owner field once data is present. First
              kernel-decided execution combining a
              nonzero owner with account data; each
              feature alone was decided before
              (owner signer iteration 17, data signer
              iteration 16), the combination was not.
  signed-surrogate
              one signing account, memo bytes
              ed a0 80 (the UTF-8 encoding of the
              surrogate U+D800, which strict UTF-8
              forbids): logs "Signed by ..." then
              rejects InvalidInstructionData,
              r0 = 3 << 32, logging "Invalid UTF-8,
              from byte 0" as a second sol_log_, in
              13,937 steps. First kernel-decided
              surrogate-encoding input; earlier
              decided invalid inputs were overlong
              (c0 80), an invalid lead byte (0xFF),
              and truncated sequences.
  signed-truncated-four-byte
              one signing account, memo bytes
              68 69 f0 9f 92 ("hi" then the first
              three bytes of a four-byte UTF-8
              sequence, final continuation byte
              missing): rejects
              InvalidInstructionData, r0 = 3 << 32,
              logging the Signed-by line and
              "Invalid UTF-8, from byte 2", in
              13,984 steps. First kernel-decided
              truncated four-byte input; the
              iteration-16/18 truncated cases were
              two-byte leads, at byte 2 and byte 0.

proof/Sbpf.lean also gains three theorems:
runFastTraceFuel_append_four_running (three successive
running segments compose concretely: the whole
m + n + k + l run is the fourth segment from the
third checkpoint, traces concatenating),
packTrace_append_three (the packed trace of a
three-way concatenation is the three packed segments
at their exact length offsets, for every base) and
runFastTraceFuel_append_running_packTrace (across a
concrete running checkpoint, the packed whole trace
is the packed first segment plus base ^ m times the
packed continuation -- the concrete counterpart of
the iteration-18 substituted-checkpoint form).

Labels, plainly: proved is the Lean semantics model
(the three new theorems on top of the iteration
10-18 checker/congruence/composition/terminal-
stability/dichotomy/trichotomy theorems) plus
kernel-decided facts about these exact paged bytes:
three complete executions and the overlay equality
at each chunk boundary. Distinct kernel-decided
inputs across the bridge legs go from twenty-nine
to thirty-two. Not proved: model-to-ELF equivalence
for all inputs -- one owner-plus-data signer, one
surrogate encoding and one truncated four-byte
sequence appearing once each is not equivalence --
agreement with Agave, and that the paged literals
are the ELF / input bytes by a Lean theorem.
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
import sbpf_account_fields as af  # noqa: E402
import sbpf_dst_signer as ds  # noqa: E402
import sbpf_partial_log as pl  # noqa: E402
import sbpf_rent_epoch as re_  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

OWNER_DATA_SIGNER_ACCOUNTS = (
    af.OWNER_DATA_SIGNER_ACCOUNTS)

_BASE_ACCOUNT = pl._BASE_ACCOUNT

READONLY_DATA_SIGNER_ACCOUNTS = [{
    **_BASE_ACCOUNT, "is_writable": False,
    "data": b"xyz"}]
OWNER_RENT_EPOCH_SIGNER_ACCOUNTS = [{
    **_BASE_ACCOUNT, "owner": bytes([2]) * 32,
    "rent_epoch": 999}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("owner-data-signer", ("payer",), (True,), b"hi",
     OWNER_DATA_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner 0x02 * 32 "
     "lamports 1000000 writable signer true carrying "
     "3 bytes of account data \"xyz\"; memo data "
     "\"hi\""),
    ("signed-surrogate", ("payer",), (True,),
     b"\xed\xa0\x80", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data "
     "ed a0 80 (UTF-8 encoding of the surrogate "
     "U+D800, forbidden by strict UTF-8)"),
    ("signed-truncated-four-byte", ("payer",), (True,),
     b"hi\xf0\x9f\x92", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data "
     "68 69 f0 9f 92 (\"hi\" then a truncated "
     "four-byte UTF-8 sequence, final continuation "
     "byte missing)"),
]

# Interpreter-only ring: the combined-field and
# invalid-encoding variants that remain.
DIFFERENTIALS = [
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian", None),
    ("signed-overlong-three-byte", ("payer",), (True,),
     b"\xe0\x80\x80", None),
    ("signed-invalid-continuation", ("payer",),
     (True,), b"hi\xc3\x28", None),
    ("readonly-data-signer", ("payer",), (True,),
     b"hi", READONLY_DATA_SIGNER_ACCOUNTS),
    ("owner-rent-epoch-signer", ("payer",), (True,),
     b"hi", OWNER_RENT_EPOCH_SIGNER_ACCOUNTS),
]

AXIOM_THEOREMS = [
    *re_.AXIOM_THEOREMS,
    "runFastTraceFuel_append_four_running",
    "packTrace_append_three",
    "runFastTraceFuel_append_running_packTrace",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one nonzero-owner data-bearing "
    "signing account accepting memo data \"hi\", one "
    "signing account with a surrogate UTF-8 encoding "
    "rejecting InvalidInstructionData at byte 0, one "
    "signing account with a truncated four-byte "
    "UTF-8 sequence rejecting InvalidInstructionData "
    "at byte 2) and the overlay-compaction equality "
    "at each chunk boundary; whole-program "
    "model-to-ELF equivalence for the Memo "
    "acceptance rule is not proved -- these three "
    "shapes each appearing in one kernel-decided "
    "execution is still not equivalence for other "
    "account counts, keys, owners, lamports, rent "
    "epochs, flags, account data, memo data or "
    "serializations, and thirty-two kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the owner-data-signer case pins one combination "
    "(owner 0x02 * 32 plus 3 bytes of account data "
    "\"xyz\") for this input only: it takes the "
    "data-only signer's step count with identical "
    "logs, but no theorem here states owner or "
    "account-data independence for other owners, "
    "lengths, contents or combinations, and "
    "readonly-plus-data and owner-plus-rent-epoch "
    "variants remain undecided shapes, "
    "interpreter-exercised only in the differential "
    "ring",
    "the signed-surrogate case pins one surrogate "
    "encoding (ed a0 80, reported at byte 0) for "
    "this input only; overlong three-byte encodings "
    "and invalid continuation bytes remain "
    "undecided shapes, interpreter-exercised only "
    "in the differential ring, and no theorem here "
    "states where the program reports the invalid "
    "byte in general",
    "the signed-truncated-four-byte case pins one "
    "truncated sequence (68 69 f0 9f 92, reported "
    "at byte 2) for this input only; no theorem "
    "here states truncation handling for other "
    "widths, offsets or missing-byte counts",
    "runFastTraceFuel_append_four_running, "
    "packTrace_append_three and "
    "runFastTraceFuel_append_running_packTrace are "
    "model theorems: they state that three "
    "successive running segments compose to the "
    "fourth segment with concatenated traces, that "
    "a three-way packed trace splits at the "
    "segments' length offsets, and that the packed "
    "whole trace across a concrete running "
    "checkpoint is the packed first segment plus "
    "base ^ m times the packed continuation; they "
    "say nothing about whether a checkpoint is the "
    "right record of a real execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its "
    "own Lean process, for the same measured "
    "kernel-cache reason as the signed leg; the "
    "boundary decides use the same history/compact "
    "literals the chunk decides pin, re-derived "
    "from the fixture in tests, so the compaction "
    "step between chunks is kernel-decided, but "
    "the checkpoints themselves are still "
    "interpreter snapshots; a fragment process "
    "killed silently (nonzero exit, no output -- "
    "an OOM kill, never a decide verdict, which "
    "always prints) is retried up to three "
    "attempts with the count recorded per "
    "chunk/boundary/mutant in the receipt; the "
    "two owner-data-signer final-chunk mutants "
    "were OOM-killed silently on all three "
    "attempts of the first receipt run under "
    "parallel load and re-run with the same "
    "render/retry code, so their recorded "
    "attempt counts are cumulative across both "
    "runs and their rejection output is from "
    "the re-run",
    "that the paged natural literals are the "
    "pinned ELF / input bytes is not a Lean "
    "theorem: the paging is Python-side, "
    "re-derived from the checked-in fixture whose "
    "sha256 matches the pin (pages concatenate to "
    "the text/image/input bytes, asserted in "
    "tests), and cross-checked by the dst scan, "
    "outcome, trace and overlay facts decided "
    "from the same literals",
    "the serialized inputs are the bridge fixture, "
    "not validator transactions; LiteSVM/Agave "
    "agreement for these shapes is not re-run "
    "here, and how a real transaction's account "
    "metas merge into this serialization "
    "(including when a readonly or data-bearing "
    "account survives to execution) is outside "
    "the decided facts",
    "the differential ring (long ASCII memo, "
    "overlong three-byte encoding, invalid "
    "continuation byte, readonly-plus-data signer, "
    "owner-plus-rent-epoch signer) is "
    "interpreter-exercised only; those paths are "
    "not kernel-decided in this leg, and no abort "
    "syscall is reached on any decided path, so "
    "abort semantics remain a table lookup",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def owner_data_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for (label, layout, signers, data, accounts,
         account) in CASES:
        row = ss._run_case(loaded, program_key, layout,
                           signers, data, chunked=True,
                           accounts=accounts)
        cases.append({"label": label,
                      "account": account, **row})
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
        "runFastTraceFuel_append_four_running: if "
        "three successive fuel segments each end "
        "still running, the whole m + n + k + l run "
        "is the fourth segment from the third "
        "checkpoint, with the four segment traces "
        "concatenating in order, composed from the "
        "iteration-17 three-segment form and "
        "runFastTraceFuel_append_running "
        "(semantics model)",
        "packTrace_append_three / "
        "runFastTraceFuel_append_running_packTrace: "
        "the packed trace of a three-way "
        "concatenation is the three packed segments "
        "at their exact length offsets for every "
        "base, and across a concrete running "
        "checkpoint the packed whole trace is the "
        "packed first segment plus base ^ m times "
        "the packed continuation, so packed "
        "segments pinned at successive chunk "
        "boundaries sit at exactly their fuel "
        "offsets in the whole execution's packed "
        "trace (semantics model)",
        "runFastTraceFuel_checkpoint_overlay_congr_"
        "running / runFastTraceFuel_checkpoint_"
        "overlay_congr_fault / "
        "runFastTraceFuel_checkpoint_overlay_congr_"
        "packTrace (iteration 18), "
        "runFastTraceFuel_append_three_running / "
        "runFastTraceFuel_checkpoint_overlay_congr_"
        "halted / runFastTraceFuel_checkpoint_"
        "overlay_congr_trace_length (iteration 17), "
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
        "iteration-9 whole-text scan kernel-decided, "
        "and packed trace segments are exact "
        "pc-trace equality (semantics model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        outcome = (f"halts r0 = {interp['r0']}"
                   if interp["error_kind"] is None
                   else f"halts r0 = {interp['r0']} "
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
        "the owner-data-signer execution is the "
        "first kernel-decided input combining a "
        "nonzero owner with account data, taking "
        "the data-only signer's step count with "
        "identical logs; the signed-surrogate "
        "execution is the first kernel-decided "
        "surrogate-encoding input, rejecting at "
        "byte 0 after the Signed-by line; the "
        "signed-truncated-four-byte execution is "
        "the first kernel-decided truncated "
        "four-byte input, rejecting at byte 2 "
        "(these inputs, this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = owner_data_cases(elf)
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
        "kind": "memo-owner-data",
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
                       "owner-data-signer, "
                       "signed-surrogate and "
                       "signed-truncated-four-byte "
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
        "# Memo owner-plus-data, surrogate and "
        "truncated-four-byte shapes in the Lean model",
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
        description="Build the Memo owner-plus-data, "
                    "surrogate and truncated-four-byte "
                    "shapes receipt.")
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
