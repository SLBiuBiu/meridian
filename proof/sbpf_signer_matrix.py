"""Signer matrix completed in the fast layer; overlay
check is an equivalence relation on bounded overlays.

The kernel-decided Memo executions before this leg
covered, for the bridge fixture layouts with memo data
"hi", zero accounts, one signing account, and two
accounts signing both / first-only. The combinations
left were the rejecting signer shapes: one unsigned
account (decided earlier only as a packed trace replay,
not in the kernel-executable fast layer), two accounts
neither signing, and two accounts only the second
signing. This leg kernel-decides all three in the fast
layer, chunk by chunk, with the overlay-compaction
check decided at every chunk boundary of the
multi-chunk case, so every signer combination of the
zero-, one- and two-account fixture layouts with data
"hi" is now kernel-decided in the fast layer. All
three reject with MissingRequiredSignature
(r0 = 8 << 32): the unsigned and neither-signing cases
log nothing, the second-signs case logs the second
signer before rejecting, which pins that the signer
loop logs each signer it finds and still rejects when
any account does not sign.

proof/Sbpf.lean also gains the equivalence-relation
corollaries of the iteration-10/11 overlay checker:
fOverlayEqBool_bounded (acceptance carries
boundedness of both sides), fOverlayEqBool_refl
(bounded overlays pass against themselves; an
unbounded overlay is refused even against itself),
fOverlayEqBool_symm and fOverlayEqBool_trans, so
accepted checks chain across history, compaction and
re-chunking forms, not only between neighbours.

Labels, plainly: proved is the Lean semantics model
(the equivalence corollaries on top of the
iteration-10/11 soundness and completeness) plus
kernel-decided facts about these exact paged bytes:
three complete executions and the overlay equality at
each chunk boundary of the multi-chunk one. The
unsigned case is the same input an earlier leg decided
as a trace replay, so distinct kernel-decided inputs
across the bridge legs go from nine to eleven, not
twelve. Not proved: model-to-ELF equivalence for all
inputs -- a complete signer matrix for three fixture
layouts at one memo data value is not equivalence --
agreement with Agave, and that the paged literals are
the ELF / input bytes by a Lean theorem.
"""
import hashlib
import json
import os
import sys
import tempfile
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
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

# (label, layout, signers, data, account description):
# the kernel-decided cases completing the signer matrix.
CASES = [
    ("unsigned-valid", ("payer",), (False,),
     b"hi",
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer false; memo data \"hi\""),
    ("two-accounts-none-sign", ("payer", "data"),
     (False, False), b"hi",
     "two accounts: key 0x01 * 32 writable signer false, "
     "key 0x02 * 32 owner Memo program readonly signer "
     "false, lamports 1000000 each; memo data \"hi\""),
    ("second-signs-first-not", ("payer", "data"),
     (False, True), b"hi",
     "two accounts: key 0x01 * 32 writable signer false, "
     "key 0x02 * 32 owner Memo program readonly signer "
     "true, lamports 1000000 each; memo data \"hi\""),
]

# Interpreter-only ring: what remains of the earlier
# differential rings after this leg.
DIFFERENTIALS = [
    ("two-signers-invalid", ("payer", "data"),
     (True, True), b"\xc0\x80"),
    ("signed-valid-three-byte", ("payer",), (True,),
     "€uro".encode()),
    ("signed-valid-four-byte", ("payer",), (True,),
     "squid \U0001f991".encode()),
    ("signed-invalid-late", ("payer",), (True,),
     b"hi\xff"),
    ("unsigned-invalid", ("payer",), (False,),
     b"\xc0\x80"),
]

AXIOM_THEOREMS = [
    *ov.AXIOM_THEOREMS,
    "fOverlayEqBool_complete",
    "fOverlayEqBool_iff",
    "fOverlayEqBool_false_exists",
    "fOverlayEqBool_bounded",
    "fOverlayEqBool_refl",
    "fOverlayEqBool_symm",
    "fOverlayEqBool_trans",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one unsigned account, two accounts "
    "neither signing, two accounts only the second "
    "signing; all reject MissingRequiredSignature) and "
    "the overlay-compaction equality at each chunk "
    "boundary of the multi-chunk case; whole-program "
    "model-to-ELF equivalence for the Memo acceptance "
    "rule is not proved -- every signer combination of "
    "the zero-, one- and two-account fixture layouts "
    "with memo data \"hi\" being kernel-decided in the "
    "fast layer is still not equivalence for other "
    "account counts, keys, owners, lamports, data or "
    "serializations, and eleven kernel-decided inputs "
    "across the bridge legs agreeing exactly does not "
    "prove it for any other input",
    "the unsigned-valid case is the same input an "
    "earlier leg kernel-decided as a packed trace "
    "replay; this leg decides it in the "
    "kernel-executable fast layer instead, so distinct "
    "kernel-decided inputs go from nine to eleven (the "
    "two new two-account combinations), not twelve",
    "the overlay checker corollaries are model "
    "theorems: reflexivity needs the boundedness "
    "hypothesis (an unbounded overlay is refused even "
    "against itself, as the iteration-11 curated pairs "
    "decide), and symmetry/transitivity are stated for "
    "accepted checks, which carry boundedness of both "
    "sides by fOverlayEqBool_bounded; they say nothing "
    "about whether an overlay is the right record of a "
    "real execution",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its own "
    "Lean process, for the same measured kernel-cache "
    "reason as the signed leg; the boundary decides use "
    "the same history/compact literals the chunk "
    "decides pin, re-derived from the fixture in tests, "
    "so the compaction step between chunks is "
    "kernel-decided for the multi-chunk case here (the "
    "two single-chunk cases have no boundary), but the "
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
    "for these signer combinations is not re-run here",
    "the differential ring (two signers invalid, three- "
    "and four-byte UTF-8 sequences, invalid UTF-8 at "
    "byte 2, unsigned invalid data) is "
    "interpreter-exercised only; those paths are not "
    "kernel-decided in this leg, and no abort syscall "
    "is reached on any decided path, so abort semantics "
    "remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def signer_matrix_cases(elf):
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


def overlay_kernel_check(cases):
    """Kernel-decide every chunk-boundary overlay check
    in its own Lean process, plus the flipped-byte
    mutant at the last boundary of each case that has
    boundaries. Single-chunk cases have no boundary and
    contribute no rows. Same pattern as the
    iteration-10 overlay check, minus the synthetic
    mutants that leg already decided. Decides overlap
    in the same bounded pool of two as
    ss.kernel_check, against the same
    content-hash-cached Sbpf olean, so a receipt build
    compiles Sbpf.lean at most once across both
    checks (zero times on a cache hit)."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        olean_dir, cache = ss.ensure_sbpf_olean(lean, tmp)
        if olean_dir is None:
            return {"checked": True, "ok": False,
                    "stage": "Sbpf.lean olean build",
                    "stderr_tail": cache["stderr_tail"],
                    "olean_cache": cache}
        env = {**os.environ,
               "LEAN_PATH": str(olean_dir)}

        def run_fragment(name, text):
            path = tmp / name
            path.write_text(text)
            # Retry only a silent nonzero exit (a kill,
            # not a verdict), as in ss.kernel_check.
            return ss.run_lean_retry(lean, path, env, tmp)

        def boundary_job(case, boundary):
            def run_job():
                print(f"overlay boundary {case['label']} "
                      f"{boundary['boundary']} deciding",
                      flush=True)
                run, attempts = run_fragment(
                    f"{case['label']}-boundary"
                    f"{boundary['boundary']}.lean",
                    ov.render_boundary_fragment(
                        case, boundary))
                return {
                    "attempts": attempts,
                    "case": case["label"],
                    "boundary": boundary["boundary"],
                    "history_entries":
                        boundary["history_entries"],
                    "history_bytes":
                        boundary["history_bytes"],
                    "compact_entries":
                        boundary["compact_entries"],
                    "compact_bytes":
                        boundary["compact_bytes"],
                    "ok": run.returncode == 0,
                    "output_tail":
                        (run.stdout + run.stderr)[-500:],
                }
            return run_job

        def mutant_job(case, last):
            def run_job():
                run, attempts = run_fragment(
                    f"{case['label']}-boundary-mutant.lean",
                    ov.render_boundary_fragment(
                        case, last, tamper=True))
                return {
                    "attempts": attempts,
                    "case": case["label"],
                    "boundary": last["boundary"],
                    "tamper": "compact-first-byte",
                    # The mutant fragment decides the check
                    # is false, so a clean exit is the
                    # rejection; an OOM kill exits nonzero
                    # and cannot pass. By iteration-11
                    # completeness (fOverlayEqBool_false_
                    # exists) that rejection on bounded
                    # overlays proves the byte maps differ.
                    "rejected": run.returncode == 0,
                    "output_tail":
                        (run.stdout + run.stderr)[-500:],
                }
            return run_job

        boundary_jobs = []
        mutant_jobs = []
        for case in cases:
            case_boundaries = ov.boundaries(case)
            boundary_jobs += [
                boundary_job(case, boundary)
                for boundary in case_boundaries]
            if case_boundaries:
                mutant_jobs.append(
                    mutant_job(case, case_boundaries[-1]))
        results = ss.run_kernel_pool(boundary_jobs
                                     + mutant_jobs)
        rows = results[:len(boundary_jobs)]
        mutants = results[len(boundary_jobs):]
    return {
        "checked": True,
        "ok": all(r["ok"] for r in rows)
            and all(m["rejected"] for m in mutants),
        "workers": ss.KERNEL_WORKERS,
        "olean_cache": cache,
        "boundaries": rows,
        "mutants": mutants,
    }


def _proved(cases, kernel):
    proved = [
        "fOverlayEqBool_bounded / fOverlayEqBool_refl / "
        "fOverlayEqBool_symm / fOverlayEqBool_trans: the "
        "overlay check of iterations 10-11 is an "
        "equivalence relation on bounded overlays "
        "(reflexive given boundedness, symmetric and "
        "transitive for accepted checks, acceptance "
        "carrying boundedness of both sides), so history, "
        "compaction and re-chunking forms of one byte map "
        "pass against each other, not only against their "
        "neighbour (semantics model)",
        "fOverlayEqBool_sound / fOverlayEqBool_complete / "
        "fOverlayEqBool_iff / "
        "fOverlayEqBool_false_exists (iterations 10-11) "
        "and absState_overlay_congr: for bounded overlays "
        "the check decides byte-map equality exactly over "
        "every base memory and address, an accepted check "
        "chains a history-form chunk end to the compacted "
        "checkpoint the next chunk starts from as the "
        "same abstracted semantics state, and a rejected "
        "check on bounded overlays proves the maps differ "
        "somewhere (semantics model)",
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
            f"last chunk halts r0 = {interp['r0']} "
            f"({interp['error_kind']}) with log byte lists "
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
                "the same abstracted semantics state (these "
                "boundaries, this execution)")
    proved.append(
        "with the earlier legs, every signer combination "
        "of the zero-, one- and two-account bridge fixture "
        "layouts with memo data \"hi\" is kernel-decided "
        "in the fast layer: zero accounts and one signing "
        "account and two accounts both/first-only signing "
        "from earlier legs, one unsigned, two neither "
        "signing and two second-only signing here (these "
        "fixture layouts, this data)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = signer_matrix_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    overlay = overlay_kernel_check(cases)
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
        "kind": "memo-signer-matrix",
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
                       "three rejecting signer "
                       "executions, chunk by chunk, and "
                       "the overlay-compaction equality "
                       "at each chunk boundary of the "
                       "multi-chunk case; equivalence "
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
            "flipped to 0) are rejected by the kernel "
            "decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", []))
            + "; the flipped-compact-byte mutant at the "
            "last boundary of the multi-chunk case decides "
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
        "# Memo signer matrix completed in the Lean model",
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
        description="Build the Memo signer-matrix receipt.")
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
