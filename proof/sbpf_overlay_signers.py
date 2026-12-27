"""Overlay-compaction checker proved; two-signers trace
in the Lean model.

Every chunked leg since iteration 6 carried the same
labelled gap: a chunk ends with its write overlay in
history form and the next chunk starts from the overlay
compacted to coalesced byte runs, and that compaction
was checked in Python over every written address, not
proved in Lean. This leg closes it and decides the
both-signers execution iteration 9 left in the
differential ring:

  overlay checker
              proof/Sbpf.lean gains a byte-map trie
              (FTrie, depth 35) keyed by address bits,
              fTrieOf building it from an overlay with
              newest write winning, and fOverlayEqBool:
              both overlays bounded (size field is the
              byte-list length, covered range below
              2^35) and tries equal. Soundness is
              proved (fTrieLookup_insert /
              fTrieLookup_insertBytes /
              fTrieLookup_trieOf /
              fOverlayEqBool_sound): an accepted check
              is byte-map equality over every base
              memory and every address.
              absState_overlay_congr turns it into
              equality of the abstracted semantics
              states, which is what chains a
              history-form chunk end to the compacted
              checkpoint the next chunk starts from, and
              fMemByte_insertWrite_congr keeps the
              equality through later writes. A trie is
              used because the direct checker (scan both
              overlays at every covered address) is
              quadratic and the kernel OOMs on a real
              checkpoint, measured; trie insertion is
              linear in the written bytes. Completeness
              is not proved: equal byte maps whose tries
              differ in shape would be rejected, so a
              rejection alone does not prove maps differ.
              Synthetic mutants pin the checker: a
              shadowed history entry compacts away, a
              covered zero byte is not an uncovered
              address, a size/byte-length mismatch and
              an out-of-depth range are refused.
  two-signers-valid
              two accounts, both sign, memo "hi":
              27,885 steps in 12 chunks, sol_log_ three
              times (both "Signed by ..." lines, then
              the memo line), halts r0 = 0. First
              kernel-decided execution where the signer
              loop logs more than one signer and still
              accepts. At each of the 11 chunk
              boundaries the kernel also decides
              fOverlayEqBool history compact = true, so
              the compaction at every boundary of this
              execution is kernel-decided, and a flipped
              compact byte at the last boundary is
              decided false.

Chunking, checkpoints, packed trace segments and tamper
mutants are the iteration-6 machinery unchanged
(proof/sbpf_signed.py), and the destination bound is
the iteration-9 kernel-decided scan, relied on here
through runFastTraceFuel_abs_of_dstBoundOk.

Labels, plainly: proved is the Lean model (the overlay
checker soundness and state congruence on top of the
iteration-6 simulation, packing and append theorems and
the iteration-9 dst scan) plus kernel-decided facts
about these exact paged bytes: this one execution,
chunk by chunk, and the overlay equality at each of
its chunk boundaries. Exercised is the interpreter
differential ring around it (two signers invalid,
three- and four-byte UTF-8, neither account signing,
only the second signing, invalid UTF-8 at a later
byte). Not proved: model-to-ELF equivalence for all
inputs -- nine kernel-decided inputs across the legs
is still not equivalence -- checker completeness,
agreement with Agave, and that the paged literals are
the ELF / input bytes by a Lean theorem.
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
import sbpf_dst_signer as ds  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

# (label, layout, signers, data, account description):
# the kernel-decided case.
CASES = [
    ("two-signers-valid", ("payer", "data"), (True, True),
     b"hi",
     "two accounts: key 0x01 * 32 writable signer true, "
     "key 0x02 * 32 owner Memo program readonly signer "
     "true, lamports 1000000 each; memo data \"hi\""),
]

# Interpreter-only ring around the decided case: what is
# left of the iteration-9 differential ring.
DIFFERENTIALS = [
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

# Synthetic overlay-checker mutants: (label, history,
# compact, expected check). Entries are
# [addr, size, [bytes]] in newest-first order, as in the
# checkpoint literals.
OVERLAY_MUTANTS = [
    ("shadowed-compacts",
     [[10, 1, [9]], [10, 2, [1, 2]]],
     [[10, 2, [9, 2]]], True),
    ("flipped-byte",
     [[10, 1, [9]], [10, 2, [1, 2]]],
     [[10, 2, [9, 3]]], False),
    ("covered-zero-not-uncovered",
     [[10, 1, [0]]], [], False),
    ("size-length-mismatch",
     [[10, 5, [1]]], [[10, 1, [1]]], False),
    ("out-of-depth",
     [[2 ** 35, 1, [1]]], [[2 ** 35, 1, [1]]], False),
]

AXIOM_THEOREMS = [
    *ds.AXIOM_THEOREMS,
    "fTrieLookup_insert", "fTrieLookup_insertBytes",
    "fTrieLookup_trieOf", "fOverlayEqBool_sound",
    "fMemByte_insertWrite_congr",
    "absState_overlay_congr",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about one complete execution "
    "(two accounts, both signing, sol_log_ three times) "
    "and the overlay-compaction equality at each of its "
    "11 chunk boundaries; whole-program model-to-ELF "
    "equivalence for the Memo acceptance rule is not "
    "proved, and nine kernel-decided inputs across the "
    "bridge legs agreeing exactly does not prove it for "
    "any other input",
    "the overlay checker is proved sound (an accepted "
    "fOverlayEqBool is byte-map equality over every base "
    "memory and address, and absState_overlay_congr "
    "chains the history-form chunk end to the compacted "
    "checkpoint in the semantics model), but completeness "
    "is not proved: equal byte maps whose byte-map tries "
    "differ in shape would be rejected, so a rejection "
    "alone is not a proof two overlays differ; the "
    "flipped-byte boundary mutant and the synthetic "
    "mutants are kernel-decided facts about those exact "
    "literals, and the checker also refuses overlays "
    "whose size field is not the byte-list length or "
    "whose covered range reaches 2^35, which no decided "
    "checkpoint does",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its own "
    "Lean process, for the same measured kernel-cache "
    "reason as the signed leg; the boundary decides use "
    "the same history/compact literals the chunk "
    "decides pin, re-derived from the fixture in tests, "
    "so the compaction step between chunks is no longer "
    "Python-checked for this execution, but the "
    "checkpoints themselves are still interpreter "
    "snapshots and the earlier legs' boundaries were "
    "not re-decided here",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the paging "
    "is Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, asserted "
    "in tests), and cross-checked by the dst scan, "
    "outcome, trace and overlay facts decided from the "
    "same literals",
    "the serialized input is the bridge fixture (two "
    "signer accounts with data \"hi\"), not a validator "
    "transaction; LiteSVM/Agave agreement for this input "
    "class is not re-run here",
    "the differential ring (two signers invalid, three- "
    "and four-byte UTF-8 sequences, neither account "
    "signing, only the second account signing, invalid "
    "UTF-8 at byte 2) is interpreter-exercised only; "
    "those paths are not kernel-decided in this leg, "
    "and no abort syscall is reached on the decided "
    "path, so abort semantics remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def overlay_cases(elf):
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


def boundaries(case):
    """Chunk boundaries: history-form end overlay of one
    chunk against the compacted init overlay of the
    next, with entry/byte counts."""
    rows = []
    for prev, nxt in zip(case["chunks"], case["chunks"][1:],
                            strict=False):
        hist = prev["end"]["writes"]
        comp = nxt["init"]["writes"]
        rows.append({
            "case": case["label"],
            "boundary": prev["index"],
            "history_entries": len(hist),
            "history_bytes": sum(s for _a, s, _d in hist),
            "compact_entries": len(comp),
            "compact_bytes": sum(s for _a, s, _d in comp),
            "_hist": hist,
            "_comp": comp,
        })
    return rows


def _writes_literal(writes):
    return "[" + ", ".join(
        f"({addr}, {size}, {data})"
        for addr, size, data in writes) + "]"


def render_boundary_fragment(case, boundary, tamper=False):
    """Lean fragment deciding the overlay-compaction
    equality at one chunk boundary. tamper flips the
    first compact byte; the check must then decide
    false. Generated; tests re-render from the pinned
    fixture."""
    comp = boundary["_comp"]
    if tamper:
        comp = [[a, s, list(d)] for a, s, d in comp]
        comp[0][2][0] = (comp[0][2][0] + 1) % 256
    expected = "false" if tamper else "true"
    return "\n".join([
        "-- Generated by proof/sbpf_overlay_signers.py",
        "-- from the pinned Memo ELF; do not edit by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
        f"def boundaryHist : FWrites := "
        f"{_writes_literal(boundary['_hist'])}",
        "",
        f"def boundaryComp : FWrites := "
        f"{_writes_literal(comp)}",
        "",
        f"-- {case['label']} boundary "
        f"{boundary['boundary']}: history overlay "
        f"({boundary['history_entries']} entries) against "
        f"compacted checkpoint overlay "
        f"({boundary['compact_entries']} entries)"
        + ("; first compact byte flipped." if tamper
           else "."),
        "set_option maxRecDepth 100000 in",
        "example : fOverlayEqBool boundaryHist "
        f"boundaryComp = {expected}",
        "    := by decide +kernel",
        "",
        "end MeridianSbpf",
        "",
    ])


def render_mutant_fragment():
    """Lean fragment deciding the synthetic overlay
    mutants. Generated; tests re-render."""
    lines = [
        "-- Generated by proof/sbpf_overlay_signers.py;",
        "-- do not edit by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
    ]
    for label, hist, comp, expected in OVERLAY_MUTANTS:
        lines += [
            f"-- {label}: check is "
            f"{str(expected).lower()}.",
            "set_option maxRecDepth 100000 in",
            f"example : fOverlayEqBool "
            f"{_writes_literal(hist)} "
            f"{_writes_literal(comp)} = "
            f"{str(expected).lower()}",
            "    := by decide +kernel",
            "",
        ]
    lines += ["end MeridianSbpf", ""]
    return "\n".join(lines)


def overlay_kernel_check(cases):
    """Kernel-decide every chunk-boundary overlay check
    in its own Lean process (kernel cache does not
    accumulate across boundaries, same pattern as the
    chunk decides), the flipped-byte mutant at each
    case's last boundary, and the synthetic mutants in
    one fragment, importing Sbpf.lean compiled once to
    an olean."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    rows = []
    mutants = []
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
        env = {**os.environ, "LEAN_PATH": str(tmp)}

        def run_fragment(name, text):
            path = tmp / name
            path.write_text(text)
            run = subprocess.run(
                [lean, str(path)], capture_output=True,
                text=True, timeout=600, env=env, cwd=tmp)
            return run

        for case in cases:
            case_boundaries = boundaries(case)
            for boundary in case_boundaries:
                print(f"overlay boundary "
                      f"{boundary['boundary']} deciding",
                      flush=True)
                run = run_fragment(
                    f"{case['label']}-boundary"
                    f"{boundary['boundary']}.lean",
                    render_boundary_fragment(case, boundary))
                rows.append({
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
                })
            last = case_boundaries[-1]
            run = run_fragment(
                f"{case['label']}-boundary-mutant.lean",
                render_boundary_fragment(
                    case, last, tamper=True))
            mutants.append({
                "case": case["label"],
                "boundary": last["boundary"],
                "tamper": "compact-first-byte",
                # The mutant fragment decides the check
                # is false, so a clean exit is the
                # rejection; an OOM kill exits nonzero
                # and cannot pass.
                "rejected": run.returncode == 0,
                "output_tail":
                    (run.stdout + run.stderr)[-500:],
            })
        run = run_fragment("overlay-mutants.lean",
                           render_mutant_fragment())
        synthetic = {
            "ok": run.returncode == 0,
            "mutants": [
                {"label": label, "expected_check": expected}
                for label, _h, _c, expected
                in OVERLAY_MUTANTS],
            "output_tail": (run.stdout + run.stderr)[-500:],
        }
    return {
        "checked": True,
        "ok": all(r["ok"] for r in rows)
            and all(m["rejected"] for m in mutants)
            and synthetic["ok"],
        "boundaries": rows,
        "mutants": mutants,
        "synthetic": synthetic,
    }


def _proved(cases, kernel):
    proved = [
        "fTrieLookup_insert / fTrieLookup_insertBytes / "
        "fTrieLookup_trieOf / fOverlayEqBool_sound: the "
        "byte-map trie checker in proof/Sbpf.lean is sound "
        "for overlay byte-map equality over every base "
        "memory and every address (bounded overlays: size "
        "field is the byte-list length and the covered "
        "range stays below 2^35; newest write wins in "
        "both the scan and the trie), so an accepted check "
        "is not a sampling of covered addresses "
        "(semantics model)",
        "absState_overlay_congr / "
        "fMemByte_insertWrite_congr: fast states agreeing "
        "field by field whose overlays pass the check "
        "abstract to the same semantics state, and the "
        "byte-map equality survives the same later write "
        "on both sides, so the history-form end of a "
        "decided chunk and the compacted checkpoint the "
        "next chunk starts from are the same semantics "
        "state and stay so through subsequent stores; the "
        "compaction step between chunks is thereby "
        "model-proved given the kernel-decided boundary "
        "checks below, not Python-checked (semantics "
        "model)",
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
        "the decided chunks chain into the whole execution "
        "(semantics model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        case_boundaries = [
            b for b in kernel.get("overlay", {})
            .get("boundaries", [])
            if b["case"] == case["label"]]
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
        proved.append(
            f"kernel decide at each of the "
            f"{len(case_boundaries)} chunk boundaries of "
            f"{case['label']}: fOverlayEqBool of the "
            "history-form end overlay against the "
            "compacted checkpoint overlay is true (history "
            f"{min(b['history_entries'] for b in case_boundaries)}"
            f"-{max(b['history_entries'] for b in case_boundaries)} "
            "entries compacting to "
            f"{min(b['compact_entries'] for b in case_boundaries)}"
            f"-{max(b['compact_entries'] for b in case_boundaries)} "
            "coalesced runs), so by "
            "fOverlayEqBool_sound and "
            "absState_overlay_congr each boundary's two "
            "overlay forms are the same byte map and the "
            "same abstracted semantics state (these "
            "boundaries, this execution)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = overlay_cases(elf)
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
        "kind": "memo-overlay-signers",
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
                       "two-signers execution, chunk by "
                       "chunk, and the overlay-compaction "
                       "equality at each chunk boundary; "
                       "equivalence for all inputs is not "
                       "proved",
        "exercised": [
            "interpreter differentials around the decided "
            "case: "
            + "; ".join(
                f"{d['label']} {d['interpreter']['steps']} "
                f"steps ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "synthetic overlay-checker mutants decided in "
            "one fragment: "
            + ", ".join(
                f"{label} check={str(expected).lower()}"
                for label, _h, _c, expected
                in OVERLAY_MUTANTS)
            + " (shadowed entry compacts away, covered "
            "zero is not uncovered, size/byte-length "
            "mismatch and out-of-depth range refused)",
            "tamper mutants on the decided case's final "
            "chunk (packed trace segment + 1, halt r0 "
            "0 -> 3 << 32) are rejected by the kernel "
            "decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", []))
            + "; the flipped-compact-byte mutant at the "
            "last boundary decides fOverlayEqBool = false: "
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
        "# Memo overlay compaction and two-signers trace "
        "in the Lean model",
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
        f"{overlay.get('ok')}; synthetic mutants "
        + ", ".join(
            f"{m['label']}={str(m['expected_check']).lower()}"
            for m in overlay.get("synthetic", {})
            .get("mutants", []))
        + ".")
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
        description="Build the Memo overlay-compaction / "
                    "two-signers receipt.")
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
