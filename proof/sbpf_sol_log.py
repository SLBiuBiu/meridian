"""sol_log_ outcome characterization proved; three more
malformed-serialization executions kernel-decided.

The iteration-26 leg characterized the abort and
sol_log_ steps in both Lean layers (readable log
appends the r1/r2 snapshot, unreadable log faults
unmappedRead in place, abort faults in place and is
terminal), and iteration 27 proved arbitrary
checkpoint composition by induction. What neither
stated is the exact outcome classification of a log
step: the converses (running only from a readable
range, the unmappedRead fault only from an unreadable
one), that a log step never halts, the exact equation
with the full post-state in both layers, the log
count / prefix / last-entry facts, the snapshot byte
bounds, the zero-length snapshot, two successive log
steps, log calls under fuel and trace, and a readable
log step as a checkpoint segment. proof/Sbpf.lean now
proves those:

  syscallStep_log_eq / fSyscallStep_log_eq
              exact step equations: the outcome is
              definitionally the readable/unreadable
              branch on accessOk of the r1/r2 range,
              full post-state named, no other branch.
  syscallStep_log_running_iff /
  fSyscallStep_log_running_iff and
  syscallStep_log_fault_iff /
  fSyscallStep_log_fault_iff
              running iff readable; the unmappedRead
              fault in place iff unreadable.
  syscallStep_log_ne_halted /
  fSyscallStep_log_ne_halted
              a log step never halts.
  readList_mem_lt / readList_getD
              snapshot bytes are below 256 and entry
              i is the memory byte at r1 + i mod 256.
  syscallStep_log_ok_logs /
  fSyscallStep_log_ok_logs
              a readable log grows the log by exactly
              one entry, previous entries as prefix,
              snapshot as last entry (fast layer: write
              overlay and base memory unchanged).
  syscallStep_log_zero
              r2 = 0 with a readable empty range still
              appends exactly one entry, the empty
              byte list; r2 = 0 alone does not make an
              out-of-region address readable.
  syscallStep_log_twice
              two successive readable log steps append
              the same snapshot twice (only r0, pc and
              the log change, so r1/r2/memory/regions
              facing the second step are the original
              ones), pc + 2, everything else unchanged:
              the two-log shape of the accepting Memo
              path, stated for the model.
  step_log_call_ok / step_log_call_unmapped /
  fStep_log_call_ok / fStep_log_call_unmapped /
  fSyscallStep_log_cases / fStep_log_call_cases
              exact call-site outcomes in both layers,
              including the fast-layer dichotomy the
              earlier leg stated only for the semantics
              layer.
  runFuel_log_unmapped_terminal /
  runFastTraceFuel_log_unmapped_terminal
              an unreadable log call is terminal under
              fuel like abort: same fault, same state,
              trace segment exactly the log pc, no log
              entry appended.
  runFuel_log_ok_succ / runFastTraceFuel_log_ok_succ
              a readable log call spends the first
              fuel unit on exactly the log step and
              runs the rest from the post-log state,
              log pc at the head of the trace.
  runningCheckpoints_log /
  runningCheckpoints_log_cons
              a readable log step is a one-fuel
              RunningCheckpoints segment and prepends
              to an arbitrary checkpoint chain, whole
              outcome the final segment's by the
              iteration-27 induction.
  syscallStep_log_abs
              the two layers agree on sol_log_ exactly
              under the 11-register bound.

This leg also kernel-decides the three abort shapes
the iteration-27 leg left interpreter-exercised in
its differential ring, same machinery, chunk by
chunk, overlay-compaction check at every chunk
boundary, final chunk decided as an abort fault.
Each logs exactly one line via sol_log_ first, which
is the outcome the new classification characterizes
(one readable log step, log count 0 -> 1, then abort):

  abort-account-count-four
              well-formed base (one signing account,
              memo "hi") with the u64 account count at
              offset 0 rewritten 1 -> 4: panics "index
              out of bounds: the len is 1 but the index
              is 2", logs via sol_log_ once, aborts at
              pc 1832 in 4,099 steps, stack depth 5.
  abort-duplicate-index-three
              same base with the duplicate marker at
              offset 8 rewritten 0xff -> 3: panics
              "index out of bounds: the len is 0 but
              the index is 3", logs via sol_log_ once,
              aborts at pc 1832 in 3,891 steps, stack
              depth 5.
  abort-alloc-failure-count-two
              same base with the account count
              rewritten 1 -> 2^33: the account vector
              allocation fails, logs "Error: memory
              allocation failed, out of memory" via
              sol_log_ once, aborts at pc 1834, the
              allocation-failure abort site, in 103
              steps, stack depth 5, in a single chunk.

Labels, plainly: proved is the Lean semantics model
(the sol_log_ outcome classification on top of the
iteration 6-27 simulation/checker/congruence/
composition/step/checkpoint theorems) plus
kernel-decided facts about these exact paged bytes:
three complete executions ending in abort and the
overlay equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
fifty-six to fifty-nine. The three inputs are
malformed serializations a real runtime never
presents (it writes the account count and duplicate
markers itself), and the acceptance model disagrees
with the interpreter on all three by design; that
disagreement is recorded, not hidden. Not proved:
model-to-ELF equivalence for all inputs --
characterizing the sol_log_ outcome in the model
does not prove every reachable log site in the ELF
behaves as modelled, and three more malformed inputs
reaching two abort sites is still not equivalence;
agreement with Agave, which never presents these
bytes, is not claimed.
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
import sbpf_checkpoint_induction as ci  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

NEW_THEOREMS = [
    "syscallStep_log_eq",
    "fSyscallStep_log_eq",
    "syscallStep_log_running_iff",
    "syscallStep_log_fault_iff",
    "syscallStep_log_ne_halted",
    "readList_mem_lt",
    "readList_getD",
    "syscallStep_log_ok_logs",
    "syscallStep_log_zero",
    "syscallStep_log_twice",
    "step_log_call_ok",
    "step_log_call_unmapped",
    "runFuel_log_unmapped_terminal",
    "runFuel_log_ok_succ",
    "fSyscallStep_log_cases",
    "fSyscallStep_log_running_iff",
    "fSyscallStep_log_fault_iff",
    "fSyscallStep_log_ne_halted",
    "fSyscallStep_log_ok_logs",
    "fStep_log_call_ok",
    "fStep_log_call_unmapped",
    "fStep_log_call_cases",
    "runFastTraceFuel_log_unmapped_terminal",
    "runFastTraceFuel_log_ok_succ",
    "runningCheckpoints_log",
    "runningCheckpoints_log_cons",
    "syscallStep_log_abs",
]

AXIOM_THEOREMS = [*ci.AXIOM_THEOREMS, *NEW_THEOREMS]

# (label, mutation of the well-formed base buffer,
# description): the kernel-decided cases, promoted from
# the iteration-26 differential ring. The base is one
# signing account (key 0x01 * 32, owner zero, lamports
# 1000000, writable, signer) and memo "hi", serialized
# by validator.serialize_input; each case rewrites
# exactly the named field and nothing else.
CASES = [
    ("abort-account-count-four",
     ("count", 4),
     "account count u64 at offset 0 rewritten 1 -> 4 "
     "over the one serialized signing account; memo "
     "data \"hi\""),
    ("abort-duplicate-index-three",
     ("dup", 3),
     "duplicate marker at offset 8 rewritten 0xff -> 3 "
     "(duplicate of account index 3, zero accounts "
     "deserialized so far); memo data \"hi\""),
    ("abort-alloc-failure-count-two",
     ("count", 2 ** 33),
     "account count u64 at offset 0 rewritten "
     "1 -> 2^33 over the one serialized signing "
     "account; memo data \"hi\""),
]

# Interpreter-only ring: neighbouring malformed shapes
# that also abort (a larger count overrun, a larger
# duplicate index, a larger allocation-failure count)
# and the well-formed signed-valid control that logs
# twice and accepts.
DIFFERENTIALS = [
    ("abort-account-count-five", ("count", 5)),
    ("abort-duplicate-index-four", ("dup", 4)),
    ("abort-alloc-failure-count-three", ("count", 2 ** 34)),
    ("signed-valid-control", None),
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions ending in abort (account-count-four "
    "and duplicate-index-three malformed serializations "
    "aborting at pc 1832, and the allocation-failure "
    "count-two aborting at pc 1834, each logging one "
    "line via sol_log_ first) and the "
    "overlay-compaction equality at each chunk "
    "boundary; whole-program model-to-ELF equivalence "
    "for the Memo acceptance rule is not proved -- "
    "the sol_log_ outcome classification states what "
    "the modelled log step does for every state, not "
    "that the model matches the ELF on any input, "
    "these three malformed shapes each appearing in "
    "one kernel-decided execution is still not "
    "equivalence for other account counts, duplicate "
    "markers, keys, owners, lamports, rent epochs, "
    "flags, account data, memo data or "
    "serializations, and fifty-nine kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "the classification quantifies over model states: "
    "running iff accessOk of the r1/r2 range, the "
    "unmappedRead fault in place iff not, never "
    "halted, log count up by exactly one with the "
    "snapshot as last entry on a readable step; it "
    "does not state that any particular ELF call site "
    "reaches sol_log_ with a readable range, that the "
    "interpreter, LiteSVM or Agave implement sol_log_ "
    "the same way (exercised for the interpreter, "
    "unchecked for Agave), or how a runtime renders, "
    "truncates or charges for the logged bytes; the "
    "zero-length case still needs accessOk of the "
    "empty range, so an out-of-region r1 with r2 = 0 "
    "faults in the model and no decided execution "
    "exercises that branch",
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
    "the differential ring (account count five, "
    "duplicate index four, allocation-failure "
    "count 2^34 aborting at pc 1834, and the "
    "well-formed signed-valid control logging twice "
    "and accepting) is interpreter-exercised only; "
    "those paths are not kernel-decided in this "
    "leg",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def sol_log_cases(elf):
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
        "syscallStep_log_eq / fSyscallStep_log_eq: "
        "the sol_log_ step in both layers is exactly "
        "the readable/unreadable branch on accessOk "
        "of the r1/r2 range with the full post-state "
        "named (snapshot appended, r0 zeroed, pc + 1) "
        "or the unmappedRead fault in place, no other "
        "branch; syscallStep_log_running_iff / "
        "fSyscallStep_log_running_iff (running iff "
        "readable) and syscallStep_log_fault_iff / "
        "fSyscallStep_log_fault_iff (the unmappedRead "
        "fault in place iff unreadable) are the exact "
        "outcome classification, and "
        "syscallStep_log_ne_halted / "
        "fSyscallStep_log_ne_halted: a log step never "
        "halts (semantics model)",
        "readList_mem_lt / readList_getD (snapshot "
        "bytes below 256, entry i the memory byte at "
        "r1 + i mod 256), syscallStep_log_ok_logs / "
        "fSyscallStep_log_ok_logs (a readable log "
        "grows the log by exactly one entry, previous "
        "entries as prefix, snapshot as last entry; "
        "fast layer overlay and base memory "
        "unchanged), syscallStep_log_zero (r2 = 0 "
        "with a readable empty range appends exactly "
        "the empty entry) and syscallStep_log_twice "
        "(two successive readable log steps append "
        "the same snapshot twice, pc + 2, stack, "
        "memory, regions and return data unchanged) "
        "(semantics model)",
        "step_log_call_ok / step_log_call_unmapped / "
        "fStep_log_call_ok / fStep_log_call_unmapped "
        "and fSyscallStep_log_cases / "
        "fStep_log_call_cases: exact sol_log_ "
        "call-site outcomes in both layers, including "
        "the fast-layer dichotomy; "
        "runFuel_log_unmapped_terminal / "
        "runFastTraceFuel_log_unmapped_terminal (an "
        "unreadable log call is terminal under fuel, "
        "trace segment exactly the log pc, no entry "
        "appended) and runFuel_log_ok_succ / "
        "runFastTraceFuel_log_ok_succ (a readable log "
        "call spends the first fuel unit on exactly "
        "the log step) (semantics model)",
        "runningCheckpoints_log / "
        "runningCheckpoints_log_cons: a readable "
        "sol_log_ step is a one-fuel "
        "RunningCheckpoints segment and prepends to "
        "an arbitrary checkpoint chain with the whole "
        "outcome the final segment's, by the "
        "iteration-27 arbitrary checkpoint induction; "
        "syscallStep_log_abs: the two layers agree on "
        "sol_log_ exactly under the 11-register bound "
        "(semantics model)",
        "the iteration 6-27 simulation, "
        "overlay-checker, congruence, composition, "
        "trace-length, abort/sol_log_ step and "
        "arbitrary-checkpoint theorems: the "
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
        "classification above, decided as the exact "
        "log byte list in the final chunk state), at "
        "the panic-handler abort site pc 1832 for the "
        "count-four and duplicate-index-three cases "
        "and the allocation-failure site pc 1834 for "
        "the count-two case; the decided inputs "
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
    cases = sol_log_cases(elf)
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
        "kind": "memo-sol-log",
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
                       "abort-account-count-four, "
                       "abort-duplicate-index-three and "
                       "abort-alloc-failure-count-two "
                       "executions, chunk by chunk, "
                       "and the overlay-compaction "
                       "equality at each chunk "
                       "boundary; the sol_log_ outcome "
                       "classification is a model "
                       "theorem about the log step and "
                       "equivalence for all inputs is "
                       "not proved",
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
        "# Memo sol_log_ outcome characterization "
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
        description="Build the Memo arbitrary "
                    "checkpoint induction receipt.")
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
