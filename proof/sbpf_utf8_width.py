"""UTF-8 width and signer-precedence legs kernel-decided;
overlay congruence through execution proved.

The kernel-decided Memo executions before this leg covered
ASCII memo data ("hi", empty), one two-byte UTF-8 sequence
("héllo"), and invalid data c0 80 behind zero or one
signing account. Three shapes from the iteration-12
differential ring are decided here in the fast layer,
chunk by chunk, with the overlay-compaction check decided
at every chunk boundary of the multi-chunk cases:

  signed-valid-three-byte
              one signing account, memo "€uro" (6 bytes,
              the euro sign is a three-byte UTF-8
              sequence): accepts, r0 = 0, both sol_log_
              lines. First kernel-decided execution whose
              memo data contains a three-byte sequence.
  signed-valid-four-byte
              one signing account, memo "squid 🦑"
              (10 bytes, the squid is a four-byte UTF-8
              sequence): accepts, r0 = 0, both sol_log_
              lines. First kernel-decided execution whose
              memo data contains a four-byte sequence, so
              every UTF-8 sequence width (one, two, three
              and four bytes) now appears in a
              kernel-decided accepting execution.
  unsigned-invalid
              one unsigned account, memo bytes c0 80:
              rejects MissingRequiredSignature in 565
              steps with no logs, the same step count and
              the same packed pc trace as the
              unsigned-valid execution decided in
              iteration 12, so the signer check rejecting
              before the data is validated is
              kernel-decided for this input, not only
              interpreter-exercised.

proof/Sbpf.lean also gains runFastTraceFuel_overlay_congr:
two fast states that agree field by field and whose write
overlays pass fOverlayEqBool run to the same abstracted
outcome with the same pc trace at every fuel, under the
destination bound. Iterations 10-12 proved the checkpoint
forms abstract to the same state and that the check is an
equivalence relation; this corollary carries the
congruence through the rest of the execution, so the
overlay form chosen at a chunk boundary cannot change
the abstracted outcome or trace in the semantics model.
The concrete overlays of the two runs may still differ in
form.

Labels, plainly: proved is the Lean semantics model (the
overlay-congruence corollary on top of the iteration
10-12 checker theorems) plus kernel-decided facts about
these exact paged bytes: three complete executions and
the overlay equality at each chunk boundary of the
multi-chunk ones. Distinct kernel-decided inputs across
the bridge legs go from eleven to fourteen. Not proved:
model-to-ELF equivalence for all inputs -- every UTF-8
width appearing in a decided execution is not equivalence
-- agreement with Agave, and that the paged literals are
the ELF / input bytes by a Lean theorem.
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
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

# (label, layout, signers, data, account description):
# the kernel-decided cases.
CASES = [
    ("signed-valid-three-byte", ("payer",), (True,),
     "€uro".encode(),
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data \"€uro\" "
     "(6 bytes, three-byte UTF-8 euro sign)"),
    ("signed-valid-four-byte", ("payer",), (True,),
     "squid \U0001f991".encode(),
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data "
     "\"squid \\U0001f991\" (10 bytes, four-byte UTF-8 "
     "squid)"),
    ("unsigned-invalid", ("payer",), (False,),
     b"\xc0\x80",
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer false; memo data c0 80 "
     "(invalid UTF-8)"),
]

# Interpreter-only ring: what remains of the iteration-12
# differential ring, plus the long-ASCII case.
DIFFERENTIALS = [
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80"),
    ("signed-invalid-late", ("payer",), (True,),
     b"hi\xff"),
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian"),
]

AXIOM_THEOREMS = [
    *sm.AXIOM_THEOREMS,
    "runFastTraceFuel_overlay_congr",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one signing account with a three-byte "
    "UTF-8 sequence, one signing account with a "
    "four-byte sequence, one unsigned account with "
    "invalid data) and the overlay-compaction equality "
    "at each chunk boundary of the multi-chunk cases; "
    "whole-program model-to-ELF equivalence for the "
    "Memo acceptance rule is not proved -- every UTF-8 "
    "sequence width appearing in a kernel-decided "
    "accepting execution is still not equivalence for "
    "other account counts, keys, owners, lamports, data "
    "or serializations, and fourteen kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the unsigned-invalid case pins signer-before-data "
    "precedence for this input only: its packed pc "
    "trace equals the unsigned-valid trace decided in "
    "iteration 12 (asserted in tests from the "
    "interpreter traces), but no theorem here states "
    "the precedence for other inputs; the Memo model "
    "states it (memo_outcome_unsigned, earlier leg) "
    "and the ELF side of that statement is this one "
    "decided execution plus differentials",
    "runFastTraceFuel_overlay_congr is a model theorem: "
    "it needs the destination bound, equal fields and "
    "an accepted overlay check, and its conclusion is "
    "equality of the abstracted outcome and the pc "
    "trace; the concrete write overlays of the two "
    "runs may differ in form, and it says nothing "
    "about whether an overlay is the right record of "
    "a real execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its own "
    "Lean process, for the same measured kernel-cache "
    "reason as the signed leg; the boundary decides use "
    "the same history/compact literals the chunk "
    "decides pin, re-derived from the fixture in tests, "
    "so the compaction step between chunks is "
    "kernel-decided for the multi-chunk cases here "
    "(the single-chunk case has no boundary), but the "
    "checkpoints themselves are still interpreter "
    "snapshots",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the paging "
    "is Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, asserted "
    "in tests), and cross-checked by the dst scan, "
    "outcome, trace and overlay facts decided from the "
    "same literals",
    "the serialized inputs are the bridge fixture, not "
    "validator transactions; LiteSVM/Agave agreement "
    "for these inputs is not re-run here",
    "the differential ring (two signers invalid, "
    "invalid UTF-8 at byte 2, long ASCII memo) is "
    "interpreter-exercised only; those paths are not "
    "kernel-decided in this leg, and no abort syscall "
    "is reached on any decided path, so abort semantics "
    "remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def utf8_width_cases(elf):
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


def _proved(cases, kernel):
    proved = [
        "runFastTraceFuel_overlay_congr: two fast states "
        "that agree field by field (registers, pc, call "
        "stack, base memory, regions, logs, return data) "
        "and whose write overlays pass fOverlayEqBool "
        "run to the same abstracted outcome and the same "
        "pc trace at every fuel, under the destination "
        "bound fDstBoundOk, so the overlay form at a "
        "chunk boundary -- history or compacted -- "
        "cannot change what the rest of the execution "
        "does in the semantics model; the concrete "
        "overlays may still differ in form (semantics "
        "model)",
        "fOverlayEqBool_bounded / fOverlayEqBool_refl / "
        "fOverlayEqBool_symm / fOverlayEqBool_trans "
        "(iteration 12) and fOverlayEqBool_sound / "
        "fOverlayEqBool_complete / fOverlayEqBool_iff / "
        "fOverlayEqBool_false_exists (iterations 10-11) "
        "and absState_overlay_congr: the overlay check "
        "is an equivalence relation on bounded overlays "
        "and decides byte-map equality exactly over "
        "every base memory and address, and an accepted "
        "check chains a history-form chunk end to the "
        "compacted checkpoint the next chunk starts "
        "from as the same abstracted semantics state "
        "(semantics model)",
        "fDstBoundOk_sound / "
        "runFastTraceFuel_abs_of_dstBoundOk (iteration 9) "
        "and fStep_abs / runFastTraceFuel_abs / "
        "packTrace_inj / packTrace_append / "
        "runFuel_append / traceFuel_append_running / "
        "absState_fInitState (iteration 6): the "
        "kernel-executable representation steps, halts "
        "and traces exactly as the semantics model under "
        "the destination bound the iteration-9 whole-text "
        "scan kernel-decided, packed trace segments are "
        "exact pc-trace equality, and fuel segments "
        "compose across a still-running checkpoint, so "
        "the decided chunks chain into each whole "
        "execution (semantics model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        outcome = (f"halts r0 = {interp['r0']}"
                   if interp["error_kind"] is None else
                   f"halts r0 = {interp['r0']} "
                   f"({interp['error_kind']})")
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
            f"last chunk {outcome} with log byte lists "
            f"{interp['log_bytes']} and empty call stack; "
            f"{interp['steps']:,} steps in total (this "
            "input, this execution)")
        case_boundaries = [
            b for b in kernel.get("overlay", {})
            .get("boundaries", [])
            if b["case"] == case["label"]]
        if case_boundaries:
            proved.append(
                f"kernel decide at each of the "
                f"{len(case_boundaries)} chunk boundaries "
                f"of {case['label']}: fOverlayEqBool of "
                "the history-form end overlay against the "
                "compacted checkpoint overlay is true "
                "(history "
                f"{min(b['history_entries'] for b in case_boundaries)}"
                f"-{max(b['history_entries'] for b in case_boundaries)} "
                "entries compacting to "
                f"{min(b['compact_entries'] for b in case_boundaries)}"
                f"-{max(b['compact_entries'] for b in case_boundaries)} "
                "coalesced runs), so by "
                "fOverlayEqBool_sound and "
                "absState_overlay_congr each boundary's two "
                "overlay forms are the same byte map and "
                "the same abstracted semantics state, and "
                "by runFastTraceFuel_overlay_congr the "
                "rest of the execution from either form "
                "has the same abstracted outcome and pc "
                "trace (these boundaries, this execution)")
    proved.append(
        "with the earlier legs, every UTF-8 sequence "
        "width now appears in a kernel-decided accepting "
        "execution (one-byte ASCII, two-byte in the "
        "earlier multibyte leg, three- and four-byte "
        "here), and the unsigned-invalid execution "
        "kernel-decides signer-before-data precedence "
        "for that input: same 565 steps and same packed "
        "pc trace as unsigned-valid, rejecting "
        "MissingRequiredSignature with no logs although "
        "the data is also invalid (these inputs, this "
        "fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = utf8_width_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    overlay = sm.overlay_kernel_check(cases)
    kernel = {**kernel, "overlay": overlay,
              "ok": bool(kernel.get("ok"))
              and bool(overlay.get("ok"))}
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", AXIOM_THEOREMS)
    escapes = proofseat.audit_lean([HERE / "Sbpf.lean"])
    proved = _proved(cases, kernel) if (
        kernel.get("ok") and axioms.get("standard_only")
        and escapes["escapes"] == []
        and bound["bound_holds"]
        and all_slots["bound_holds"]
        and all(c["agree"] for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-utf8-width",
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
                       "three-byte, four-byte and "
                       "unsigned-invalid executions, chunk "
                       "by chunk, and the "
                       "overlay-compaction equality at "
                       "each chunk boundary of the "
                       "multi-chunk cases; equivalence "
                       "for all inputs is not proved",
        "exercised": [
            "interpreter differentials around the decided "
            "cases: "
            + "; ".join(
                f"{d['label']} {d['interpreter']['steps']} "
                f"steps ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "tamper mutants on each decided case's final "
            "chunk (packed trace segment + 1, halt r0 "
            "flipped) are rejected by the kernel "
            "decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", []))
            + "; the flipped-compact-byte mutant at the "
            "last boundary of each multi-chunk case "
            "decides fOverlayEqBool = false: "
            + ", ".join(
                f"{m['case']}/boundary{m['boundary']} "
                f"rejected={m['rejected']}"
                for m in overlay.get("mutants", [])),
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    lines = [
        "# Memo UTF-8 width and signer precedence in "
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
    overlay = receipt["kernel_check"]["overlay"]
    lines.append(
        f"- overlay boundaries: "
        f"{len(overlay.get('boundaries', []))} "
        "history-vs-compact fOverlayEqBool decides, ok "
        f"{overlay.get('ok')}.")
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
        description="Build the Memo UTF-8 width receipt.")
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
          "overlay ok "
          f"{receipt['kernel_check']['overlay'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
