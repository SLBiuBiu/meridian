"""Account shapes kernel-decided: duplicate signer,
three signers, readonly signer; checkpoint substitution
through a chunk boundary proved.

The kernel-decided Memo executions before this leg all
used distinct accounts, at most two of them, and the one
signing fixture account was always writable. Three
account shapes the acceptance model already speaks about
are decided here in the fast layer, chunk by chunk, with
the overlay-compaction check decided at every chunk
boundary:

  duplicate-signer
              the same signing account passed twice; the
              second occurrence serializes as an 8-byte
              duplicate slot (marker 0, duplicate of
              account 0, plus 7 pad bytes) carrying no
              flags of its own: accepts, r0 = 0, and the
              Signed-by line for the one key is logged
              twice before the memo line. First
              kernel-decided execution whose serialized
              input contains a duplicate-account slot, so
              the ELF side of the model's
              memo_accepts_duplicate is decided for this
              input, not only interpreter-exercised.
  three-signers
              three distinct signing accounts (the
              fixture payer, data and extra keys):
              accepts, r0 = 0, three Signed-by lines in
              account order before the memo line. First
              kernel-decided execution with more than two
              accounts.
  readonly-signer
              one signing account with the writable flag
              clear -- the serialized input differs from
              the writable signed-valid input decided in
              the signed leg at exactly one byte, the
              writable flag at offset 10: accepts,
              r0 = 0, both sol_log_ lines, in one more
              step than the writable case (14,957 vs
              14,956), so the flag byte is read on the
              executed path and does not change the
              verdict for this input. First
              kernel-decided execution whose signer is
              readonly.

proof/Sbpf.lean also gains
runFastTraceFuel_append_running (fast-layer chunk
composition: a still-running first segment plus the
continuation is the whole run, traces concatenating)
and runFastTraceFuel_checkpoint_overlay_congr, which
composes it with the iteration-13 overlay congruence:
continuing from a checkpoint whose overlay was replaced
by an accepted-equal form gives the same abstracted
outcome as the unsegmented run, segment traces
concatenating to the whole trace. That is the exact
step the chunked decides rely on at every boundary,
stated in one theorem.

Labels, plainly: proved is the Lean semantics model
(the two new theorems on top of the iteration 10-13
checker/congruence theorems) plus kernel-decided facts
about these exact paged bytes: three complete
executions and the overlay equality at each chunk
boundary. Distinct kernel-decided inputs across the
bridge legs go from fourteen to seventeen. Not proved:
model-to-ELF equivalence for all inputs -- duplicate,
three-account and readonly shapes each appearing once
is not equivalence -- agreement with Agave, and that
the paged literals are the ELF / input bytes by a Lean
theorem. One serialization fact bounds how the model
may be read: a duplicate slot carries no signer flag,
so per-meta flags for a duplicated account are not
representable in the serialized input (the (true,
false) and (true, true) duplicate inputs are byte
identical, asserted in tests); the model's signer list
is the effective, merged flags, which is what the
duplicate case states.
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
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_utf8_width as uw  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

READONLY_SIGNER_ACCOUNTS = [{
    "key": bytes([1]) * 32, "owner": bytes(32),
    "lamports": 1_000_000, "data": b"",
    "is_signer": True, "is_writable": False,
    "executable": False, "rent_epoch": 0}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("duplicate-signer", ("payer", "payer"), (True, True),
     b"hi", None,
     "two account slots for one account: key 0x01 * 32 "
     "owner zero lamports 1000000 writable signer true, "
     "then an 8-byte duplicate slot (marker 0 = duplicate "
     "of account 0, 7 pad bytes) with no flags of its "
     "own; memo data \"hi\""),
    ("three-signers", ("payer", "data", "extra"),
     (True, True, True), b"hi", None,
     "three accounts, all signer true, lamports 1000000 "
     "each: key 0x01 * 32 owner zero writable, key "
     "0x02 * 32 owner Memo program readonly, key "
     "0x09 * 32 owner zero readonly; memo data \"hi\""),
    ("readonly-signer", ("payer",), (True,), b"hi",
     READONLY_SIGNER_ACCOUNTS,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 readonly signer true; memo data \"hi\""),
]

# Interpreter-only ring: the rejecting neighbours of the
# decided shapes, plus what remains of the earlier
# differential rings.
DIFFERENTIALS = [
    ("duplicate-unsigned", ("payer", "payer"),
     (False, False), b"hi"),
    ("three-third-unsigned", ("payer", "data", "extra"),
     (True, True, False), b"hi"),
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80"),
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian"),
]

AXIOM_THEOREMS = [
    *uw.AXIOM_THEOREMS,
    "runFastTraceFuel_append_running",
    "runFastTraceFuel_checkpoint_overlay_congr",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one duplicated signing account, three "
    "distinct signing accounts, one readonly signing "
    "account; all accept memo data \"hi\") and the "
    "overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- the "
    "duplicate, three-account and readonly shapes each "
    "appearing in one kernel-decided accepting "
    "execution is still not equivalence for other "
    "account counts, keys, owners, lamports, data or "
    "serializations, and seventeen kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the duplicate case states the model's signer list "
    "as effective flags: a duplicate slot in the "
    "serialized input carries no signer or writable "
    "flag, so the (signer, not-signer) and (signer, "
    "signer) duplicate inputs are byte identical "
    "(asserted in tests) and the program necessarily "
    "treats the duplicate as the first occurrence; an "
    "equivalence statement over per-meta flags before "
    "merging is not what is decided here, and the "
    "rejecting duplicate shape (duplicated unsigned "
    "account) is interpreter-exercised only",
    "the readonly case pins the writable flag for this "
    "input only: the serialized input differs from the "
    "writable signed-valid input at exactly the flag "
    "byte (offset 10, asserted in tests) and the "
    "execution takes one more step, but no theorem "
    "here states flag-independence for other inputs; "
    "executable flag, owner, lamports and account-data "
    "variants remain undecided shapes",
    "runFastTraceFuel_append_running and "
    "runFastTraceFuel_checkpoint_overlay_congr are "
    "model theorems: the checkpoint corollary needs "
    "the destination bound, a still-running first "
    "segment, field-equal checkpoints and an accepted "
    "overlay check, and its conclusion is equality of "
    "the abstracted outcome and trace concatenation; "
    "the concrete write overlays may differ in form, "
    "and neither theorem says an overlay is the right "
    "record of a real execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its own "
    "Lean process, for the same measured kernel-cache "
    "reason as the signed leg; the boundary decides use "
    "the same history/compact literals the chunk "
    "decides pin, re-derived from the fixture in tests, "
    "so the compaction step between chunks is "
    "kernel-decided for these cases, but the "
    "checkpoints themselves are still interpreter "
    "snapshots; a fragment process killed silently "
    "(nonzero exit, no output -- an OOM kill, never a "
    "decide verdict, which always prints) is retried "
    "up to three attempts with the count recorded per "
    "chunk/boundary/mutant in the receipt",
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
    "for these account shapes is not re-run here, and "
    "how a real transaction's account metas merge into "
    "this serialization is outside the decided facts",
    "the differential ring (duplicated unsigned "
    "account, third of three accounts unsigned, two "
    "signers with invalid data, long ASCII memo) is "
    "interpreter-exercised only; those paths are not "
    "kernel-decided in this leg, and no abort syscall "
    "is reached on any decided path, so abort semantics "
    "remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def account_shape_cases(elf):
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
        "runFastTraceFuel_append_running: if the first "
        "fuel segment of a fast-layer run ends still "
        "running, the whole m + n run is the continuation "
        "from that checkpoint with the trace the "
        "concatenation of the segment traces, so "
        "checkpointed chunk decides chain inside the "
        "kernel-executable representation itself "
        "(semantics model)",
        "runFastTraceFuel_checkpoint_overlay_congr: "
        "continuing from a checkpoint whose write overlay "
        "was replaced by a form passing fOverlayEqBool "
        "(all other fields equal) gives the same "
        "abstracted outcome as the unsegmented run and "
        "the segment traces concatenate to the whole "
        "trace, under the destination bound -- the "
        "compaction substitution at a chunk boundary in "
        "one theorem, composing the append lemma with "
        "runFastTraceFuel_overlay_congr (iteration 13); "
        "the concrete overlays may still differ in form "
        "(semantics model)",
        "fOverlayEqBool_bounded / fOverlayEqBool_refl / "
        "fOverlayEqBool_symm / fOverlayEqBool_trans "
        "(iteration 12), fOverlayEqBool_sound / "
        "fOverlayEqBool_complete / fOverlayEqBool_iff / "
        "fOverlayEqBool_false_exists (iterations 10-11) "
        "and absState_overlay_congr: the overlay check "
        "is an equivalence relation on bounded overlays "
        "and decides byte-map equality exactly over "
        "every base memory and address (semantics model)",
        "fDstBoundOk_sound / "
        "runFastTraceFuel_abs_of_dstBoundOk (iteration 9) "
        "and fStep_abs / runFastTraceFuel_abs / "
        "packTrace_inj / packTrace_append / "
        "runFuel_append / traceFuel_append_running / "
        "absState_fInitState (iteration 6): the "
        "kernel-executable representation steps, halts "
        "and traces exactly as the semantics model under "
        "the destination bound the iteration-9 whole-text "
        "scan kernel-decided, and packed trace segments "
        "are exact pc-trace equality (semantics model)",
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
                "by runFastTraceFuel_checkpoint_overlay_"
                "congr continuing from the compacted form "
                "has the same abstracted outcome and "
                "concatenated trace as the unsegmented run "
                "(these boundaries, this execution)")
    proved.append(
        "the duplicate-signer execution is the first "
        "kernel-decided input whose serialization "
        "contains a duplicate-account slot: the program "
        "accepts and logs the one key's Signed-by line "
        "twice, the ELF side of the model's "
        "memo_accepts_duplicate for this input; the "
        "three-signers execution is the first "
        "kernel-decided input with more than two "
        "accounts; the readonly-signer execution differs "
        "from the writable signed-valid input at exactly "
        "the writable flag byte and still accepts, in "
        "one more step (these inputs, this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = account_shape_cases(elf)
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
        "kind": "memo-account-shapes",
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
                       "duplicate-signer, three-signers "
                       "and readonly-signer executions, "
                       "chunk by chunk, and the "
                       "overlay-compaction equality at "
                       "each chunk boundary; equivalence "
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
            "last boundary of each case decides "
            "fOverlayEqBool = false: "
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
        "# Memo account shapes in the Lean model",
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
        description="Build the Memo account-shapes "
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
          "overlay ok "
          f"{receipt['kernel_check']['overlay'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
