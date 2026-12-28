"""Abort / sol_log_ equivalence-gap step: malformed-
serialization Memo executions that log a panic line via
sol_log_ then reach abort, kernel-decided; abort and
sol_log_ step lemmas proved in both Lean layers.

Every kernel-decided Memo execution before this leg
halted by exit: sol_log_ was reached (twice on the
accepting and invalid-data paths), but no abort syscall
was reached on any decided path, so abort semantics
remained a table lookup and the log step itself was
only exercised, never characterized by a theorem. The
pinned ELF carries 67 abort call sites and 5 sol_log_
call sites; the abort sites sit behind the Rust panic /
allocation-failure handlers, which a well-formed
serialization does not reach. A malformed serialization
does: the deserializer trusts the account count and the
duplicate markers, so lying about either panics inside
the program, logs the panic line through sol_log_, and
calls abort. This leg kernel-decides three such
executions in the fast layer, chunk by chunk, with the
overlay-compaction check decided at every chunk
boundary, the final chunk decided as an abort fault
(faultTag 1 in the chunk projection), not as a halt:

  abort-account-count-overrun
              well-formed base (one signing account,
              memo "hi") with the u64 account count at
              offset 0 rewritten 1 -> 2: the
              deserializer indexes a second account
              that was never serialized, panics
              "index out of bounds: the len is 1 but
              the index is 2", logs that line via
              sol_log_ once, then aborts at pc 1832
              in 4,099 steps, call stack depth 5.
  abort-duplicate-index
              same base with the duplicate marker at
              offset 8 rewritten 0xff -> 1 (duplicate
              of account index 1, with zero accounts
              deserialized so far): panics "index out
              of bounds: the len is 0 but the index
              is 1", logs via sol_log_ once, aborts
              at pc 1832 in 3,891 steps, stack
              depth 5.
  abort-capacity-overflow
              same base with the account count
              rewritten 1 -> 2^64 - 1: the account
              vector allocation panics "capacity
              overflow", logs via sol_log_ once,
              aborts at pc 1832 in 3,187 steps,
              stack depth 8.

proof/Sbpf.lean also gains thirteen theorems
characterizing the two syscall steps in both layers:
syscallStep_abort / fSyscallStep_abort (abort faults
in exactly the pre-step state), syscallStep_log_ok /
fSyscallStep_log_ok (a readable r1/r2 log appends
exactly the byte snapshot of length r2 after the
existing logs, zeroes r0, leaves stack/memory/overlay/
regions/return data unchanged, pc + 1),
syscallStep_log_unmapped / fSyscallStep_log_unmapped
(an unreadable range faults unmappedRead naming r1/r2
in place, no log appended), syscallStep_log_cases and
step_log_call_cases (the dichotomy: no third outcome),
step_abort_call / fStep_abort_call (a call site the
syscall table resolves to abort faults in place), and
runFuel_abort_terminal / traceFuel_abort_terminal /
runFastTraceFuel_abort_terminal (abort is terminal:
positive remaining fuel returns the same fault and the
trace segment is exactly the abort pc).

Labels, plainly: proved is the Lean semantics model
(the new step lemmas on top of the iteration 6-25
simulation/checker/congruence/composition theorems)
plus kernel-decided facts about these exact paged
bytes: three complete executions ending in abort and
the overlay equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
fifty to fifty-three. The three inputs are malformed
serializations: a real runtime writes the account
count and duplicate markers itself, so no validator
transaction produces these bytes, and the acceptance
model (which assumes a well-formed serialization)
disagrees with the interpreter on all three by design;
that disagreement is recorded, not hidden. Not proved:
model-to-ELF equivalence for all inputs -- three
malformed inputs reaching one abort site (pc 1832 of
67) and one sol_log_ panic line each is not
equivalence, the other abort/log sites and every
other malformed shape remain undecided -- agreement
with Agave (which never presents these bytes), and
that the paged literals are the ELF / input bytes by
a Lean theorem.
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_stacked_bidi as sb  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

FIXTURE = ss.FIXTURE

NEW_THEOREMS = [
    "syscallStep_abort",
    "syscallStep_log_ok",
    "syscallStep_log_unmapped",
    "syscallStep_log_cases",
    "step_abort_call",
    "step_log_call_cases",
    "runFuel_abort_terminal",
    "traceFuel_abort_terminal",
    "fSyscallStep_abort",
    "fSyscallStep_log_ok",
    "fSyscallStep_log_unmapped",
    "fStep_abort_call",
    "runFastTraceFuel_abort_terminal",
]

AXIOM_THEOREMS = [*sb.AXIOM_THEOREMS, *NEW_THEOREMS]

# (label, mutation of the well-formed base buffer,
# description): the kernel-decided cases. The base is
# one signing account (key 0x01 * 32, owner zero,
# lamports 1000000, writable, signer) and memo "hi",
# serialized by validator.serialize_input; each case
# rewrites exactly the named field and nothing else.
CASES = [
    ("abort-account-count-overrun",
     ("count", 2),
     "account count u64 at offset 0 rewritten 1 -> 2 "
     "over the one serialized signing account; memo "
     "data \"hi\""),
    ("abort-duplicate-index",
     ("dup", 1),
     "duplicate marker at offset 8 rewritten 0xff -> 1 "
     "(duplicate of account index 1, zero accounts "
     "deserialized so far); memo data \"hi\""),
    ("abort-capacity-overflow",
     ("count", 2 ** 64 - 1),
     "account count u64 at offset 0 rewritten "
     "1 -> 2^64 - 1 over the one serialized signing "
     "account; memo data \"hi\""),
]

# Interpreter-only ring: neighbouring malformed shapes
# that also abort (a larger count overrun, a larger
# duplicate index, an allocation-failure count that
# aborts at a different site) and the well-formed
# signed-valid control that logs twice and accepts.
DIFFERENTIALS = [
    ("abort-account-count-three", ("count", 3)),
    ("abort-duplicate-index-two", ("dup", 2)),
    ("abort-alloc-failure-count", ("count", 2 ** 32)),
    ("signed-valid-control", None),
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions ending in abort (account-count "
    "overrun, duplicate-index and capacity-overflow "
    "malformed serializations, each logging one panic "
    "line via sol_log_ then aborting at pc 1832) and "
    "the overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- "
    "these three malformed shapes each appearing in "
    "one kernel-decided execution is still not "
    "equivalence for other account counts, duplicate "
    "markers, keys, owners, lamports, rent epochs, "
    "flags, account data, memo data or "
    "serializations, and fifty-three kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the three decided inputs are malformed "
    "serializations a real runtime never presents: "
    "the runtime writes the account count and the "
    "duplicate markers itself, so no validator "
    "transaction reaches abort this way, and nothing "
    "here claims Agave agreement for these bytes; "
    "what is decided is that the pinned ELF, fed "
    "these exact bytes in the interpreter's region "
    "model, logs the panic line and aborts, and the "
    "Lean fast layer reproduces that execution "
    "exactly, chunk by chunk",
    "the acceptance model assumes a well-formed "
    "serialization and disagrees with the "
    "interpreter on all three decided cases (model "
    "accepts the signer and memo \"hi\"; the ELF "
    "aborts in the deserializer before the acceptance "
    "rule runs); the disagreement is recorded per "
    "case (agree false) and is a statement about the "
    "model's stated input domain, not a decided "
    "fact about well-formed inputs",
    "only one of the ELF's 67 abort call sites "
    "(pc 1832, the panic handler) and one sol_log_ "
    "panic line per case are exercised by the "
    "decided executions; the allocation-failure "
    "abort site (pc 1834) is interpreter-exercised "
    "only in the differential ring, the remaining "
    "abort sites and the other sol_log_ sites on "
    "other paths remain undecided, and no theorem "
    "here states that every reachable abort or log "
    "site in the ELF behaves as modelled",
    "the abort/sol_log_ step lemmas are model "
    "theorems: they characterize the syscall steps "
    "as defined in proof/Sbpf.lean (abort faults in "
    "place; log appends exactly the r1/r2 snapshot "
    "or faults unmappedRead in place; abort is "
    "terminal under fuel in both layers); they say "
    "nothing by themselves about whether the "
    "interpreter, LiteSVM or Agave implement those "
    "syscalls the same way, which is exercised "
    "(interpreter) or unchecked (Agave), not proved",
    "the panic log lines embed the program author's "
    "build-machine source paths from the pinned "
    "ELF's own strings; the exact log bytes are "
    "decided as byte lists, and no claim is made "
    "about how any runtime renders or truncates "
    "them",
    "each execution chunk is decided in 2,500-step "
    "chunks and each boundary overlay check in its "
    "own Lean process, for the same measured "
    "kernel-cache reason as the signed leg; the "
    "boundary decides use the same history/compact "
    "literals the chunk decides pin, re-derived "
    "from the fixture in tests, so the compaction "
    "step between chunks is kernel-decided, but "
    "the checkpoints themselves are still "
    "interpreter snapshots; chunk and boundary "
    "decides run in a bounded pool of two Lean "
    "processes against a content-hash-keyed "
    "olean cache (a changed Sbpf.lean hash is "
    "never reused), and a fragment process "
    "killed silently (nonzero exit, no output -- "
    "an OOM kill, never a decide verdict, which "
    "always prints) is retried up to three "
    "attempts with the count recorded per "
    "chunk/boundary/mutant in the receipt",
    "the final chunk of each decided case is "
    "decided as an abort fault (faultTag 1, exact "
    "pre-abort state: registers, pc 1832, non-empty "
    "call stack, write overlay, the one panic log "
    "entry, return data) with the exact pc-trace "
    "segment ending at the abort pc; the r0 "
    "tamper mutant flips the expected pre-abort r0 "
    "and the packed mutant adds one to the packed "
    "trace segment, and both must be rejected",
    "that the paged natural literals are the "
    "pinned ELF / input bytes is not a Lean "
    "theorem: the paging is Python-side, "
    "re-derived from the checked-in fixture whose "
    "sha256 matches the pin (pages concatenate to "
    "the text/image/input bytes, asserted in "
    "tests), and cross-checked by the dst scan, "
    "outcome, trace and overlay facts decided "
    "from the same literals",
    "the differential ring (account count three, "
    "duplicate index two, allocation-failure count "
    "2^32 aborting at pc 1834, and the well-formed "
    "signed-valid control logging twice and "
    "accepting) is interpreter-exercised only; "
    "those paths are not kernel-decided in this "
    "leg",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def _base_buf(program_key):
    accounts = mb._interp_accounts(("payer",), (True,),
                                   {}, None)
    return validator.serialize_input(program_key,
                                     accounts, b"hi")


def mutated_buf(program_key, mutation):
    """Well-formed base with exactly one field rewritten:
    ("count", n) rewrites the u64 account count at
    offset 0, ("dup", i) rewrites the duplicate marker
    at offset 8. Returns (buf, diff_offsets_vs_base)."""
    base = _base_buf(program_key)
    if mutation is None:
        return base, []
    kind, value = mutation
    buf = bytearray(base)
    if kind == "count":
        buf[0:8] = struct.pack("<Q", value)
    elif kind == "dup":
        buf[8] = value
    else:
        raise ValueError(f"unknown mutation {mutation!r}")
    diffs = [i for i in range(len(base))
             if base[i] != buf[i]]
    return bytes(buf), diffs


def abort_log_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, mutation, account in CASES:
        buf, diffs = mutated_buf(program_key, mutation)
        row = ss._run_case(loaded, program_key,
                           ("payer",), (True,), b"hi",
                           chunked=True, buf_override=buf)
        cases.append({"label": label, "account": account,
                      "mutation": list(mutation),
                      "input_diff_offsets_vs_base": diffs,
                      **row})
    return cases


def differentials(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, mutation in DIFFERENTIALS:
        buf, diffs = mutated_buf(program_key, mutation)
        row = ss._run_case(loaded, program_key,
                           ("payer",), (True,), b"hi",
                           buf_override=buf)
        interp = row.pop("interpreter")
        row.pop("_buf")
        rows.append({
            "label": label,
            "mutation": (list(mutation)
                         if mutation else None),
            "input_diff_offsets_vs_base": diffs,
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
        "syscallStep_abort / fSyscallStep_abort: the "
        "abort syscall step faults with .abort in "
        "exactly the pre-step state in both layers, "
        "and step_abort_call / fStep_abort_call: a "
        "call site the syscall table resolves to "
        "abort steps to that fault whatever immediate "
        "the call carries (semantics model)",
        "syscallStep_log_ok / fSyscallStep_log_ok: a "
        "sol_log_ step on a readable r1/r2 range "
        "appends exactly the byte snapshot "
        "readList mem (regs 1) (regs 2), of length "
        "r2, after the existing logs, zeroes r0 "
        "(register list set 0 0 in the fast layer), "
        "leaves the other registers, stack, memory / "
        "write overlay, regions and return data "
        "unchanged, and advances pc by one "
        "(semantics model)",
        "syscallStep_log_unmapped / "
        "fSyscallStep_log_unmapped and "
        "syscallStep_log_cases / step_log_call_cases: "
        "a sol_log_ step on an unreadable r1/r2 range "
        "faults unmappedRead naming exactly r1/r2 in "
        "the pre-step state with no log appended, "
        "and every log step is one of those two "
        "outcomes, no partial log and no halt "
        "(semantics model)",
        "runFuel_abort_terminal / "
        "traceFuel_abort_terminal / "
        "runFastTraceFuel_abort_terminal: abort is "
        "terminal under fuel in both layers, "
        "positive remaining fuel returns the same "
        "abort fault in the same state and the trace "
        "segment is exactly the abort pc "
        "(semantics model)",
        "runFastTraceFuel_append_seven_running / "
        "runFastTraceFuel_append_seven_running_"
        "trace_length (iteration 25) and the "
        "iteration 6-24 simulation, overlay-checker, "
        "congruence, composition and trace-length "
        "theorems: the kernel-executable "
        "representation steps, faults and traces "
        "exactly as the semantics model under the "
        "destination bound, checkpointed chunk "
        "decides chain with concatenated traces, "
        "and the overlay check decides byte-map "
        "equality exactly (semantics model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        proved.append(
            f"kernel decide over the {case['label']} "
            f"execution in {len(case['chunks'])} "
            f"chunk(s) of at most "
            f"{ss.CHUNK_STEPS:,} steps: "
            "runFastTraceFuel of the paged whole "
            "text on the paged malformed serialized "
            f"input ({case['account']}) ends each "
            "chunk in exactly the interpreter "
            "checkpoint state (registers, pc, call "
            "stack, write overlay, logs, return "
            "data) with the exact interpreter "
            "pc-trace segment, and the last chunk "
            "faults abort (faultTag 1) at pc "
            f"{interp['final_pc']} with log byte "
            f"lists {interp['log_bytes']} and call "
            "stack depth "
            f"{len(case['chunks'][-1]['end']['stack'])}; "
            f"{interp['steps']:,} steps in total, "
            f"syscalls {interp['syscalls']} "
            "(this input, this execution)")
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
        "the three decided executions are the first "
        "kernel-decided Memo executions reaching the "
        "abort syscall: each logs exactly one panic "
        "line via sol_log_ and then aborts at "
        "pc 1832, where every previously decided "
        "execution halted by exit with abort "
        "unreached; the decided inputs differ from "
        "the well-formed signed-valid base only at "
        "the rewritten count/marker offsets "
        + ", ".join(
            f"{c['label']} "
            f"{c['input_diff_offsets_vs_base']}"
            for c in cases)
        + " (these inputs, this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = sb.ds.all_slot_dst_bound(elf)
    cases = abort_log_cases(elf)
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
    # The acceptance model disagrees on the malformed
    # cases by design (see LIMITS); the gate is the
    # interpreter outcome itself: abort fault, one
    # sol_log_ and one abort syscall each.
    proved = _proved(cases, kernel) if (
        kernel.get("ok") and axioms.get("standard_only")
        and escapes["escapes"] == []
        and bound["bound_holds"]
        and all_slots["bound_holds"]
        and all(c["interpreter"]["fault"] == "abort"
                and c["interpreter"]["syscalls"] == {
                    "sol_log_": 1, "abort": 1}
                for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-abort-log",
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
                       "abort-account-count-overrun, "
                       "abort-duplicate-index and "
                       "abort-capacity-overflow "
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
                f"halt={d['interpreter']['halt']} "
                f"fault={d['interpreter']['fault']} "
                f"syscalls={d['interpreter']['syscalls']} "
                f"final_pc={d['interpreter']['final_pc']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "tamper mutants on each decided case's "
            "final chunk (packed trace segment + 1, "
            "pre-abort r0 flipped) are rejected by the "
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
        "# Memo abort / sol_log_ paths in the Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), "
        f"pinned ELF sha256 `{receipt['elf_sha256']}`, "
        f"pin match {receipt['elf_pin_matches']}.",
        "",
    ]
    for case in receipt["cases"]:
        interp = case["interpreter"]
        logs = [line if len(line) <= 90
                else line[:87] + "..."
                for line in interp["logs"]]
        lines.append(
            f"- {case['label']}: data "
            f"{case['data_hex']}, {interp['steps']} "
            f"steps in {len(case['chunks'])} chunks, "
            f"{interp['trace_distinct_pcs']} distinct "
            f"pcs, halt {interp['halt']}, fault "
            f"{interp['fault']}, final pc "
            f"{interp['final_pc']}, logs {logs}, "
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
        description="Build the Memo abort / sol_log_ "
                    "paths receipt.")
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
              f"halt {interp['halt']}, fault "
              f"{interp['fault']}, agree "
              f"{case['agree']}")
    print(f"proved {len(receipt['proved'])} theorem "
          f"groups, kernel ok "
          f"{receipt['kernel_check'].get('ok')}, "
          "overlay ok "
          f"{receipt['kernel_check']['overlay'].get('ok')}")
    ok = (receipt["elf_pin_matches"]
          and receipt["proved"]
          and all(c["interpreter"]["fault"] == "abort"
                  for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
