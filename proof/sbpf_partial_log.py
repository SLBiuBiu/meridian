"""Partial-log, data-bearing and truncated shapes
kernel-decided; unified fuel-append dichotomy proved.

The kernel-decided Memo executions before this leg left
three neighbouring shapes only interpreter-exercised or
undecided (named as such in the iteration-15 limits):
a third account unsigned after two signers have already
logged, a signing account carrying account data, and a
truncated multi-byte UTF-8 sequence after a valid ASCII
prefix. This leg kernel-decides all three in the fast
layer, chunk by chunk, with the overlay-compaction
check decided at every chunk boundary:

  three-third-unsigned
              three accounts, signers true/true/false,
              memo "hi": logs "Signed by ..." for the
              first two accounts (two sol_log_ calls),
              then rejects MissingRequiredSignature,
              r0 = 8 << 32, in 26,358 steps. First
              kernel-decided execution that rejects
              after emitting signer logs -- a partial
              log on a rejecting path; every earlier
              decided MissingRequiredSignature input
              logged nothing.
  data-signer one signing, writable account carrying
              3 bytes of account data ("xyz"): accepts,
              r0 = 0, both sol_log_ lines, in 14,958
              steps (two more than the data-free
              signed-valid execution, same logs). First
              kernel-decided execution whose signer
              carries account data; the serialized
              input is 8 bytes longer (data length
              field plus payload, padded).
  signed-truncated-late
              one signing account, memo bytes 68 69 c3
              ("hi" then a lone two-byte lead with its
              continuation byte missing): rejects
              InvalidInstructionData, r0 = 3 << 32,
              logging the Signed-by line and "Invalid
              UTF-8, from byte 2", in 13,961 steps.
              First kernel-decided truncated-sequence
              input; it differs from the iteration-15
              signed-invalid-late input at exactly one
              byte (0xC3 for 0xFF) and takes one step
              more, so the executed path distinguishes
              truncation from an invalid lead byte even
              though the verdict and reported offset
              agree for these inputs.

proof/Sbpf.lean also gains three theorems:
runFastTraceFuel_append_cases (the unified dichotomy:
every first fuel segment either ends still running and
the whole run is its continuation with concatenated
traces, or has halted/faulted and extra fuel changes
neither outcome nor trace -- no third behaviour),
runFastTraceFuel_trace_length_le (a segment never
records more pcs than its fuel) and
runFastTraceFuel_trace_length_eq_of_running (a segment
ending still running used every step, so its trace
length is exactly its fuel; a chunk deciding to a
running checkpoint pins the executed step count
exactly, the length half of the packed-trace equality).

Labels, plainly: proved is the Lean semantics model
(the three new theorems on top of the iteration 10-15
checker/congruence/composition/terminal-stability
theorems) plus kernel-decided facts about these exact
paged bytes: three complete executions and the overlay
equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
twenty to twenty-three. Not proved: model-to-ELF
equivalence for all inputs -- a partial log, one
data-bearing signer and one truncated sequence
appearing once each is not equivalence -- agreement
with Agave, and that the paged literals are the ELF /
input bytes by a Lean theorem.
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
import sbpf_flag_reject as fr  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

DATA_SIGNER_ACCOUNTS = fr.DATA_SIGNER_ACCOUNTS

_BASE_ACCOUNT = {
    "key": bytes([1]) * 32, "owner": bytes(32),
    "lamports": 1_000_000, "data": b"",
    "is_signer": True, "is_writable": True,
    "executable": False, "rent_epoch": 0}

OWNER_SIGNER_ACCOUNTS = [
    {**_BASE_ACCOUNT, "owner": bytes([2]) * 32}]
ZERO_LAMPORT_SIGNER_ACCOUNTS = [
    {**_BASE_ACCOUNT, "lamports": 0}]
RENT_EPOCH_SIGNER_ACCOUNTS = [
    {**_BASE_ACCOUNT, "rent_epoch": 999}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("three-third-unsigned", ("payer", "data", "extra"),
     (True, True, False), b"hi", None,
     "three accounts: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; key 0x02 * 32 owner "
     "the Memo program id lamports 1000000 readonly "
     "signer true; key 0x09 * 32 owner zero lamports "
     "1000000 readonly signer false; memo data \"hi\""),
    ("data-signer", ("payer",), (True,), b"hi",
     DATA_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true carrying 3 bytes of "
     "account data \"xyz\"; memo data \"hi\""),
    ("signed-truncated-late", ("payer",), (True,),
     b"hi\xc3", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data 68 69 c3 "
     "(\"hi\" then a truncated two-byte UTF-8 lead, "
     "continuation byte missing)"),
]

# Interpreter-only ring: the account-field variants that
# remain, plus the two-signer invalid neighbour.
DIFFERENTIALS = [
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80", None),
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian", None),
    ("owner-signer", ("payer",), (True,), b"hi",
     OWNER_SIGNER_ACCOUNTS),
    ("zero-lamport-signer", ("payer",), (True,), b"hi",
     ZERO_LAMPORT_SIGNER_ACCOUNTS),
    ("rent-epoch-signer", ("payer",), (True,), b"hi",
     RENT_EPOCH_SIGNER_ACCOUNTS),
]

AXIOM_THEOREMS = [
    *fr.AXIOM_THEOREMS,
    "runFastTraceFuel_append_cases",
    "runFastTraceFuel_trace_length_le",
    "runFastTraceFuel_trace_length_eq_of_running",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (two signers logging then a third "
    "unsigned account rejecting "
    "MissingRequiredSignature, one data-bearing "
    "signing account accepting memo data \"hi\", one "
    "signing account with a truncated UTF-8 sequence "
    "at byte 2 rejecting InvalidInstructionData) and "
    "the overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- "
    "these three shapes each appearing in one "
    "kernel-decided execution is still not equivalence "
    "for other account counts, keys, owners, lamports, "
    "account data, memo data or serializations, and "
    "twenty-three kernel-decided inputs across the "
    "bridge legs agreeing exactly does not prove it "
    "for any other input",
    "the three-third-unsigned case pins the partial "
    "log for this input only: two Signed-by lines are "
    "emitted before the rejection, in account order, "
    "for these keys; no theorem here states the log "
    "order or the reject-after-logging behaviour for "
    "other account counts, positions of the unsigned "
    "account, or duplicate slots among three accounts "
    "(the two-signers-invalid neighbour, which logs "
    "both signers before rejecting on the data, is "
    "interpreter-exercised only, in the differential "
    "ring)",
    "the data-signer case pins one account-data "
    "payload (3 bytes, \"xyz\") for this input only: "
    "the execution takes two steps more than the "
    "data-free signed-valid execution and logs "
    "identically, but no theorem here states "
    "account-data independence for other lengths or "
    "contents; owner, lamports and rent-epoch "
    "variants remain undecided shapes, "
    "interpreter-exercised only in the differential "
    "ring",
    "the signed-truncated-late case pins one "
    "truncated sequence (a lone 0xC3 lead at byte 2 "
    "after an ASCII prefix) for this input only; it "
    "differs from the decided signed-invalid-late "
    "input at exactly one byte and takes one step "
    "more, but other truncation points, lead bytes "
    "and truncated three/four-byte sequences remain "
    "undecided shapes, and no theorem here states "
    "where the program reports the invalid byte in "
    "general",
    "runFastTraceFuel_append_cases, "
    "runFastTraceFuel_trace_length_le and "
    "runFastTraceFuel_trace_length_eq_of_running are "
    "model theorems: they state that every first fuel "
    "segment either continues from its running "
    "checkpoint with concatenated traces or is final "
    "under extra fuel, and that a segment's trace "
    "length is at most its fuel and exactly its fuel "
    "when it ends still running; they say nothing "
    "about whether a checkpoint or halted state is "
    "the right record of a real execution, and no "
    "decided path here faults, so the faulted branch "
    "of the dichotomy is proved for the model but not "
    "exercised by a kernel-decided faulting execution",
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
    "merge into this serialization is outside the "
    "decided facts",
    "the differential ring (two signers with invalid "
    "data, long ASCII memo, owner / zero-lamport / "
    "rent-epoch signer variants) is "
    "interpreter-exercised only; those paths are not "
    "kernel-decided in this leg, and no abort syscall "
    "is reached on any decided path, so abort "
    "semantics remain a table lookup",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def partial_log_cases(elf):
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
        "runFastTraceFuel_append_cases: for every "
        "first fuel segment in the fast layer, either "
        "it ends still running and the whole m + n run "
        "is the continuation from that checkpoint "
        "with the segment traces concatenating, or it "
        "has halted or faulted and running it with "
        "any extra fuel gives exactly the same "
        "outcome and trace -- the unified dichotomy "
        "composed from the iteration-14 append_running "
        "and iteration-15 append_halted / append_fault "
        "lemmas, so a halted segment resuming or a "
        "running segment discarding its trace is "
        "impossible in the model (semantics model)",
        "runFastTraceFuel_trace_length_le / "
        "runFastTraceFuel_trace_length_eq_of_running: "
        "a fast-layer segment never records more pcs "
        "than its fuel, and a segment ending still "
        "running records exactly its fuel in pcs, so "
        "a chunk deciding to a running checkpoint "
        "pins the executed step count exactly, not "
        "only an upper bound -- the length half of "
        "the packed-trace equality each chunk decide "
        "states (semantics model)",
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
        "the three-third-unsigned execution is the "
        "first kernel-decided input that rejects "
        "MissingRequiredSignature after emitting "
        "signer logs (two Signed-by lines, in account "
        "order, before the rejection); the data-signer "
        "execution is the first kernel-decided input "
        "whose signer carries account data, taking "
        "two steps more than the data-free "
        "signed-valid execution with identical logs; "
        "the signed-truncated-late execution is the "
        "first kernel-decided truncated-UTF-8 input, "
        "differing from the decided "
        "signed-invalid-late input at exactly one "
        "byte (0xC3 for 0xFF) and taking one step "
        "more, with the same verdict and reported "
        "offset (these inputs, this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = partial_log_cases(elf)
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
        "kind": "memo-partial-log",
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
                       "three-third-unsigned, "
                       "data-signer and "
                       "signed-truncated-late "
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
        "# Memo partial-log, data-bearing and "
        "truncated shapes in the Lean model",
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
        description="Build the Memo partial-log, "
                    "data-bearing and truncated-shapes "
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
