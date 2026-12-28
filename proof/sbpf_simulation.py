"""Abstract/fast simulation relation proved; three more
malformed-serialization executions kernel-decided.

The earlier bridge legs proved the layer agreement as
equations: fStep_abs (one fast step abstracts to the
semantics step), runFastTraceFuel_abs (bounded fast
execution abstracts to runFuel / traceFuel), the
iteration-27 arbitrary checkpoint induction in the fast
layer, and the iteration-28 sol_log_ outcome
classification in both layers. What none of them stated
is the simulation as a relation that is preserved:
which semantics states a fast state simulates, that a
running successor stays related so the simulation can
be resumed at any fuel or chunk boundary, that the
abstract layer reaches no running / halted / fault
outcome the fast layer does not reach, and that a
checkpoint chain (including one whose first segment is
a readable sol_log_ step) transfers to a decomposition
of the semantics execution. proof/Sbpf.lean now defines
that relation and proves those statements:

  AbsSim / AbsOutcomeSim
              AbsSim s a: s has 11 registers and a is
              exactly absState s (registers by list
              index, memory the overlay scan over the
              base memory, pc / stack / regions / logs /
              return data carried across).
              AbsOutcomeSim relates running outcomes by
              AbsSim, halted outcomes by equal halt
              value and abstracted final state, fault
              outcomes by equal fault and abstracted
              final state; mismatched kinds do not
              relate.
  absSim_absState / absSim_fields / absSim_of_fields /
  absSim_fInitState
              the relation holds of the abstraction,
              reads out field by field, is implied by
              field agreement (no hidden condition), and
              holds between the fast and semantics entry
              states at any entry pc.
  absOutcomeSim_iff
              related outcomes are exactly
              a = absOutcome o plus, in the running
              case only, the 11-register invariant;
              halted and fault outcomes carry no
              register-length claim.
  fStep_absSim / fStep_absSim_of_dstBoundOk
              one-step simulation from related states,
              destination bound per presented
              instruction or discharged by the
              kernel-decidable whole-text checker
              fDstBoundOk; running successors stay
              AbsSim-related.
  runFastTraceFuel_absSim /
  runFastTraceFuel_absSim_of_dstBoundOk
              fuel simulation by induction through the
              relation: related outcomes and identical
              pc traces at every fuel, resumable at any
              still-running outcome.
  absSim_runFuel_running_iff /
  absSim_runFuel_halted_iff / absSim_runFuel_fault_iff
              two-way outcome transfer: the semantics
              execution ends running / halted / faulted
              in a' iff the fast execution ends in the
              matching kind (same halt value / fault)
              in a state related to / abstracting to a'.
  runningCheckpoints_absSim /
  runningCheckpoints_absSim_decomp
              an arbitrary fast checkpoint chain
              transfers: semantics execution over the
              chain fuel ends running in the abstracted
              chain-end state (again related), trace is
              the fast chain trace of length exactly the
              chain fuel, every continuation fuel gives
              related outcomes with identical traces and
              packed traces, and the semantics execution
              splits at the boundary into a fixed prefix
              trace plus the continuation.
  absSim_log_step_cases / absSim_abort_step /
  runningCheckpoints_log_absSim
              the sol_log_ step as related outcomes with
              its readable/unreadable classification,
              the abort step faulting in place on both
              sides, and a readable sol_log_ segment
              prepended to an arbitrary checkpoint chain
              transferring across the simulation with
              trace prefix length 1 + ms.sum.

This leg also kernel-decides the three abort shapes
the iteration-28 leg left interpreter-exercised in its
differential ring, same machinery, chunk by chunk,
overlay-compaction check at every chunk boundary,
final chunk decided as an abort fault. Each logs
exactly one line via sol_log_ first:

  abort-account-count-five
              well-formed base (one signing account,
              memo "hi") with the u64 account count at
              offset 0 rewritten 1 -> 5: panics "index
              out of bounds: the len is 1 but the index
              is 2", logs via sol_log_ once, aborts at
              pc 1832 in 4,099 steps, stack depth 5.
  abort-duplicate-index-four
              same base with the duplicate marker at
              offset 8 rewritten 0xff -> 4: panics
              "index out of bounds: the len is 0 but
              the index is 4", logs via sol_log_ once,
              aborts at pc 1832 in 3,891 steps, stack
              depth 5.
  abort-alloc-failure-count-three
              same base with the account count
              rewritten 1 -> 2^34: the account vector
              allocation fails, logs "Error: memory
              allocation failed, out of memory" via
              sol_log_ once, aborts at pc 1834, the
              allocation-failure abort site, in 103
              steps, stack depth 5, in a single chunk.

Labels, plainly: proved is the Lean semantics model
(the abstract/fast simulation relation on top of the
iteration 6-28 simulation/checker/congruence/
composition/step/checkpoint/classification theorems)
plus kernel-decided facts about these exact paged
bytes: three complete executions ending in abort and
the overlay equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
fifty-nine to sixty-two. The simulation is between
the two Lean layers under the destination bound; it
does not prove that either layer matches the ELF, the
interpreter or Agave on any input. The three inputs
are malformed serializations a real runtime never
presents (it writes the account count and duplicate
markers itself), and the acceptance model disagrees
with the interpreter on all three by design; that
disagreement is recorded, not hidden. Not proved:
model-to-ELF equivalence for all inputs -- a preserved
simulation relation between the Lean layers and three
more malformed inputs reaching two abort sites is
still not equivalence; agreement with Agave, which
never presents these bytes, is not claimed.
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
import sbpf_abort_log as al  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_sol_log as sl  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

NEW_THEOREMS = [
    "absSim_absState",
    "absSim_fields",
    "absSim_of_fields",
    "absSim_fInitState",
    "absOutcomeSim_iff",
    "fStep_absSim",
    "fStep_absSim_of_dstBoundOk",
    "runFastTraceFuel_absSim",
    "runFastTraceFuel_absSim_of_dstBoundOk",
    "absSim_runFuel_running_iff",
    "absSim_runFuel_halted_iff",
    "absSim_runFuel_fault_iff",
    "runningCheckpoints_absSim",
    "runningCheckpoints_absSim_decomp",
    "absSim_log_step_cases",
    "absSim_abort_step",
    "runningCheckpoints_log_absSim",
]

AXIOM_THEOREMS = [*sl.AXIOM_THEOREMS, *NEW_THEOREMS]

# (label, mutation of the well-formed base buffer,
# description): the kernel-decided cases, promoted from
# the iteration-28 differential ring. The base is one
# signing account (key 0x01 * 32, owner zero, lamports
# 1000000, writable, signer) and memo "hi", serialized
# by validator.serialize_input; each case rewrites
# exactly the named field and nothing else.
CASES = [
    ("abort-account-count-five",
     ("count", 5),
     "account count u64 at offset 0 rewritten 1 -> 5 "
     "over the one serialized signing account; memo "
     "data \"hi\""),
    ("abort-duplicate-index-four",
     ("dup", 4),
     "duplicate marker at offset 8 rewritten 0xff -> 4 "
     "(duplicate of account index 4, zero accounts "
     "deserialized so far); memo data \"hi\""),
    ("abort-alloc-failure-count-three",
     ("count", 2 ** 34),
     "account count u64 at offset 0 rewritten "
     "1 -> 2^34 over the one serialized signing "
     "account; memo data \"hi\""),
]

# Interpreter-only ring: neighbouring malformed shapes
# that also abort (a larger count overrun, a larger
# duplicate index, a larger allocation-failure count)
# and the well-formed signed-valid control that logs
# twice and accepts.
DIFFERENTIALS = [
    ("abort-account-count-six", ("count", 6)),
    ("abort-duplicate-index-five", ("dup", 5)),
    ("abort-alloc-failure-count-four", ("count", 2 ** 35)),
    ("signed-valid-control", None),
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions ending in abort (account-count-five "
    "and duplicate-index-four malformed serializations "
    "aborting at pc 1832, and the allocation-failure "
    "count-three aborting at pc 1834, each logging one "
    "line via sol_log_ first) and the "
    "overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- "
    "the abstract/fast simulation relation states that "
    "the two Lean layers step, run, checkpoint and "
    "log/abort in lockstep under the destination "
    "bound, not that either layer matches the ELF on "
    "any input, these three malformed shapes each "
    "appearing in one kernel-decided execution is "
    "still not equivalence for other account counts, "
    "duplicate markers, keys, owners, lamports, rent "
    "epochs, flags, account data, memo data or "
    "serializations, and sixty-two kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the simulation relation is conditional: step and "
    "fuel simulation need the destination bound on "
    "every instruction the fast program can present "
    "(discharged in the theorems by the "
    "kernel-decidable fDstBoundOk whole-text checker; "
    "for the pinned text this receipt records the "
    "Python-side dst_bound / all-slot bound checks, "
    "not a fresh kernel decide of fDstBoundOk), and "
    "AbsSim needs the 11-register fast state; running "
    "outcomes preserve that invariant, halted and "
    "fault outcomes deliberately carry no "
    "register-length claim, and no theorem here "
    "relates a semantics state that is not the "
    "abstraction of a fast state to any execution",
    "the three decided inputs are malformed "
    "serializations a real runtime never presents: "
    "the runtime writes the account count and the "
    "duplicate markers itself, so no validator "
    "transaction reaches abort this way, and nothing "
    "here claims Agave agreement for these bytes; "
    "what is decided is that the pinned ELF, fed "
    "these exact bytes in the interpreter's region "
    "model, logs the panic/allocation line and "
    "aborts, and the Lean fast layer reproduces that "
    "execution exactly, chunk by chunk",
    "the acceptance model assumes a well-formed "
    "serialization and disagrees with the "
    "interpreter on all three decided cases (model "
    "accepts the signer and memo \"hi\"; the ELF "
    "aborts in the deserializer before the acceptance "
    "rule runs); the disagreement is recorded per "
    "case (agree false) and is a statement about the "
    "model's stated input domain, not a decided "
    "fact about well-formed inputs",
    "two of the ELF's 67 abort call sites are "
    "exercised by decided executions (pc 1832, the "
    "panic handler, and pc 1834, the "
    "allocation-failure handler) and one sol_log_ "
    "line per case; the remaining abort sites and "
    "the other sol_log_ sites on other paths remain "
    "undecided, and no theorem here states that "
    "every reachable abort or log site in the ELF "
    "behaves as modelled",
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
    "pre-abort state: registers, final pc, non-empty "
    "call stack, write overlay, the one log entry, "
    "return data) with the exact pc-trace segment "
    "ending at the abort pc; the r0 tamper mutant "
    "flips the expected pre-abort r0 and the packed "
    "mutant adds one to the packed trace segment, "
    "and both must be rejected",
    "that the paged natural literals are the "
    "pinned ELF / input bytes is not a Lean "
    "theorem: the paging is Python-side, "
    "re-derived from the checked-in fixture whose "
    "sha256 matches the pin (pages concatenate to "
    "the text/image/input bytes, asserted in "
    "tests), and cross-checked by the dst scan, "
    "outcome, trace and overlay facts decided "
    "from the same literals",
    "the differential ring (account count six, "
    "duplicate index five, allocation-failure "
    "count 2^35 aborting at pc 1834, and the "
    "well-formed signed-valid control logging twice "
    "and accepting) is interpreter-exercised only; "
    "those paths are not kernel-decided in this "
    "leg",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def simulation_cases(elf):
    loaded = wt.whole_text(elf)["_loaded"]
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, mutation, account in CASES:
        buf, diffs = al.mutated_buf(program_key, mutation)
        row = ss._run_case(loaded, program_key,
                           ("payer",), (True,), b"hi",
                           chunked=True, buf_override=buf)
        cases.append({"label": label, "account": account,
                      "mutation": list(mutation),
                      "input_diff_offsets_vs_base": diffs,
                      **row})
    return cases


def differentials(elf):
    loaded = wt.whole_text(elf)["_loaded"]
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, mutation in DIFFERENTIALS:
        buf, diffs = al.mutated_buf(program_key, mutation)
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
        "AbsSim / AbsOutcomeSim with absSim_absState, "
        "absSim_fields, absSim_of_fields and "
        "absSim_fInitState: the abstract/fast simulation "
        "relation (11-register fast state, semantics "
        "state exactly its abstraction) holds of the "
        "abstraction, reads out field by field "
        "(registers by list index, memory the overlay "
        "scan, pc/stack/regions/logs/return data "
        "carried across), is implied by field "
        "agreement with no hidden condition, and holds "
        "between the entry states at any entry pc; "
        "absOutcomeSim_iff: related outcomes are "
        "exactly a = absOutcome o plus, running only, "
        "the 11-register invariant (semantics model)",
        "fStep_absSim / fStep_absSim_of_dstBoundOk "
        "(one-step simulation from related states, "
        "running successors stay related, destination "
        "bound per presented instruction or discharged "
        "by the fDstBoundOk whole-text checker) and "
        "runFastTraceFuel_absSim / "
        "runFastTraceFuel_absSim_of_dstBoundOk (fuel "
        "simulation by induction through the relation: "
        "related outcomes and identical pc traces at "
        "every fuel, resumable at any still-running "
        "outcome) (semantics model)",
        "absSim_runFuel_running_iff / "
        "absSim_runFuel_halted_iff / "
        "absSim_runFuel_fault_iff: two-way outcome "
        "transfer -- the semantics execution ends "
        "running, halted with value r, or faulted "
        "with f in a' iff the fast execution ends in "
        "the matching kind in a state related to / "
        "abstracting to a', so neither layer reaches "
        "an outcome kind or final state the other "
        "does not (semantics model)",
        "runningCheckpoints_absSim / "
        "runningCheckpoints_absSim_decomp: an "
        "arbitrary fast checkpoint chain transfers "
        "across the simulation -- semantics execution "
        "over the chain fuel ends running in the "
        "abstracted chain-end state, again related, "
        "trace the fast chain trace of length exactly "
        "the chain fuel, every continuation fuel "
        "related outcomes with identical traces and "
        "packed traces, and the semantics execution "
        "splits at the boundary into a fixed prefix "
        "plus the continuation (semantics model)",
        "absSim_log_step_cases / absSim_abort_step / "
        "runningCheckpoints_log_absSim: the sol_log_ "
        "step as related outcomes with its readable "
        "(snapshot appended, pc + 1, r0 zeroed) / "
        "unreadable (unmappedRead in place) "
        "classification, the abort step faulting in "
        "place on both sides, and a readable sol_log_ "
        "segment prepended to an arbitrary checkpoint "
        "chain transferring with trace prefix length "
        "1 + ms.sum (semantics model)",
        "the iteration 6-28 simulation, "
        "overlay-checker, congruence, composition, "
        "trace-length, abort/sol_log_ step, "
        "arbitrary-checkpoint and sol_log_ "
        "classification theorems: the "
        "kernel-executable representation steps, "
        "faults and traces exactly as the semantics "
        "model under the destination bound, "
        "checkpointed chunk decides chain with "
        "concatenated traces, the overlay check "
        "decides byte-map equality exactly, and the "
        "abort/log syscall steps are characterized "
        "in both layers (semantics model)",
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
        "each decided execution logs exactly one line "
        "via sol_log_ before aborting (log count "
        "0 -> 1, the readable branch of the "
        "classification, decided as the exact "
        "log byte list in the final chunk state), at "
        "the panic-handler abort site pc 1832 for the "
        "count-five and duplicate-index-four cases "
        "and the allocation-failure site pc 1834 for "
        "the count-three case; the decided inputs "
        "differ from the well-formed signed-valid "
        "base only at the rewritten count/marker "
        "offsets "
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
    all_slots = al.sb.ds.all_slot_dst_bound(elf)
    cases = simulation_cases(elf)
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
        "kind": "memo-simulation",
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
                       "abort-account-count-five, "
                       "abort-duplicate-index-four and "
                       "abort-alloc-failure-count-three "
                       "executions, chunk by chunk, "
                       "and the overlay-compaction "
                       "equality at each chunk "
                       "boundary; the abstract/fast "
                       "simulation relation is a model "
                       "theorem between the two Lean "
                       "layers and equivalence for all "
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
        "# Memo abstract/fast simulation relation "
        "and further abort paths in the Lean model",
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
        description="Build the Memo abstract/fast "
                    "simulation receipt.")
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
