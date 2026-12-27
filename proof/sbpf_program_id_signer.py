"""Tab/CRLF, combining-mark and program-id-signer
shapes kernel-decided; four-checkpoint trace-length
composition proved.

The kernel-decided Memo executions before this leg left
three neighbouring shapes only interpreter-exercised or
unrun: a memo carrying tab and CRLF control bytes, a
memo carrying a combining mark, and a signing account
whose key is the Memo program id itself. This leg
kernel-decides all three in the fast layer, chunk by
chunk, with the overlay-compaction check decided at
every chunk boundary:

  signed-tab-crlf-memo
              one signing account, memo bytes
              68 69 09 0d 0a 62 79 65 ("hi" TAB CR LF
              "bye"): accepts, r0 = 0, logging the
              Signed-by line and the memo with the
              controls escaped, in 17,252 steps. First
              kernel-decided memo containing tab/CR/LF
              bytes; the decided embedded-NUL and DEL
              shapes do not cover the whitespace
              controls a real memo is likeliest to
              carry.
  signed-combining-memo
              one signing account, memo bytes
              65 cc 81 ("e" + U+0301 combining acute,
              two code points, one grapheme):
              accepts, r0 = 0, logging the Signed-by
              line and the memo with the combining
              mark escaped, in 15,352 steps. First
              kernel-decided combining-mark input;
              the decided multibyte and maximum
              code points are single code points, so
              no decided input yet separates code
              points from graphemes.
  program-id-signer
              one signing account whose key is the
              Memo program id itself
              (MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr),
              memo data "hi": accepts, r0 = 0,
              logging "Signed by" that same program
              id, in 15,100 steps. First
              kernel-decided execution whose signer
              key equals the executing program's id;
              earlier legs decided that id as an
              owner, never as the signing key. This
              is a serialized-input shape only: it
              says nothing about whether a real
              transaction can produce it, since a
              program id has no private key to sign
              with.

proof/Sbpf.lean also gains two theorems:
runFastTraceFuel_append_five_running and
runFastTraceFuel_append_five_running_trace_length
(across four concrete running checkpoints, the five
segment traces concatenate in order and the whole
m + n + k + l + p trace length is exactly
m + n + k + l plus the continuation trace length: no
boundary drops or duplicates a pc, and each running
segment contributes its full fuel). This extends the
iteration-22 three-checkpoint trace-length composition
by one checkpoint.

Labels, plainly: proved is the Lean semantics model
(the new theorems on top of the iteration 10-22
checker/congruence/composition/terminal-stability/
dichotomy/trichotomy/packed-trace/trace-length
theorems) plus kernel-decided facts about these
exact paged bytes: three complete executions and the
overlay equality at each chunk boundary. Distinct
kernel-decided inputs across the bridge legs go from
forty-one to forty-four. Not proved:
model-to-ELF equivalence for all inputs -- one
tab/CRLF memo, one combining-mark memo and one
program-id signer appearing once each is not
equivalence -- agreement with Agave, and that the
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
import sbpf_max_lamport as ml  # noqa: E402
import sbpf_partial_log as pl  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402

FIXTURE = ss.FIXTURE

OWNER_RENT_EPOCH_SIGNER_ACCOUNTS = (
    ml.OWNER_RENT_EPOCH_SIGNER_ACCOUNTS)
PROGRAM_ID_SIGNER_ACCOUNTS = [{
    **pl._BASE_ACCOUNT,
    "key": chain.b58decode(mb.MEMO_PROGRAM_ID)}]

# (label, layout, signers, data, accounts override or
# None, account description): the kernel-decided cases.
CASES = [
    ("signed-tab-crlf-memo", ("payer",), (True,),
     b"hi\t\r\nbye", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data "
     "68 69 09 0d 0a 62 79 65 (\"hi\" TAB CR LF "
     "\"bye\")"),
    ("signed-combining-memo", ("payer",), (True,),
     b"e\xcc\x81", None,
     "one account: key 0x01 * 32 owner zero lamports "
     "1000000 writable signer true; memo data "
     "65 cc 81 (\"e\" + U+0301 combining acute)"),
    ("program-id-signer", ("payer",), (True,),
     b"hi", PROGRAM_ID_SIGNER_ACCOUNTS,
     "one account: key the Memo program id itself "
     "owner zero lamports 1000000 writable signer "
     "true; memo data \"hi\""),
]

# Interpreter-only ring: the BOM, ZWJ-emoji,
# embedded-DEL and owner-plus-rent-epoch variants that
# remain undecided.
DIFFERENTIALS = [
    ("signed-bom-memo", ("payer",), (True,),
     b"\xef\xbb\xbfhi", None),
    ("signed-zwj-memo", ("payer",), (True,),
     "\U0001f468\u200d\U0001f4bb".encode(), None),
    ("signed-del-memo", ("payer",), (True,),
     b"hi\x7fbye", None),
    ("owner-rent-epoch-signer", ("payer",), (True,),
     b"hi", OWNER_RENT_EPOCH_SIGNER_ACCOUNTS),
]

AXIOM_THEOREMS = [
    *ml.AXIOM_THEOREMS,
    "runFastTraceFuel_append_four_running_trace_length",
    "runFastTraceFuel_append_five_running",
    "runFastTraceFuel_append_five_running_trace_length",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about three complete "
    "executions (one signing account with a "
    "tab/CRLF memo accepting, one signing account "
    "with a combining-mark memo accepting, one "
    "signing account whose key is the Memo "
    "program id itself accepting memo data "
    "\"hi\") and the overlay-compaction "
    "equality at each chunk boundary; "
    "whole-program model-to-ELF equivalence for "
    "the Memo acceptance rule is not proved -- "
    "these three shapes each appearing in one "
    "kernel-decided execution is still not "
    "equivalence for other account counts, keys, "
    "owners, lamports, rent epochs, flags, "
    "account data, memo data or serializations, "
    "and forty-four kernel-decided inputs across "
    "the bridge legs agreeing exactly does not "
    "prove it for any other input",
    "the signed-tab-crlf-memo case pins one "
    "control sequence (TAB CR LF at bytes 2-4 of "
    "eight) for this input only; other control "
    "bytes, orders and positions remain "
    "undecided shapes (a BOM prefix and an "
    "embedded DEL byte are interpreter-exercised "
    "only in the differential ring), and no "
    "theorem here states how the program logs "
    "control bytes in general",
    "the signed-combining-memo case pins one "
    "combining sequence (e + U+0301) for this "
    "input only; other combining marks, stacked "
    "marks and ZWJ sequences remain undecided "
    "shapes (a ZWJ emoji sequence is "
    "interpreter-exercised only in the "
    "differential ring), and no theorem here "
    "states grapheme handling in general",
    "the program-id-signer case pins one signer "
    "key (the Memo program id) for this "
    "serialized input only; it says nothing "
    "about whether a real transaction can "
    "produce a signer with that key (a program "
    "id has no private key), and other "
    "program-id-shaped keys, owners and account "
    "combinations remain undecided shapes",
    "runFastTraceFuel_append_five_running and "
    "runFastTraceFuel_append_five_running_"
    "trace_length are model theorems: they state "
    "that across four concrete running "
    "checkpoints the five segment traces "
    "concatenate in order and the whole "
    "m + n + k + l + p trace length is exactly "
    "m + n + k + l plus the continuation trace "
    "length, so no pc is dropped or duplicated "
    "at any boundary; they say nothing about "
    "whether a checkpoint is the right record "
    "of a real execution",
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
    "(including whether a program-id signer can "
    "survive to execution) is outside the "
    "decided facts",
    "the differential ring (BOM-prefixed memo, "
    "ZWJ emoji memo, memo with an embedded DEL "
    "byte, owner-plus-rent-epoch signer) is "
    "interpreter-exercised only; those paths are "
    "not kernel-decided in this leg, and no abort "
    "syscall is reached on any decided path, so "
    "abort semantics remain a table lookup",
    "agreement with Agave is not claimed; "
    "compute-unit and heap limits, CPI and every "
    "input not run are unchecked",
]


def program_id_signer_cases(elf):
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
        "runFastTraceFuel_append_five_running / "
        "runFastTraceFuel_append_five_running_"
        "trace_length: if the first four fuel "
        "segments each end still running, the whole "
        "m + n + k + l + p run is the fifth segment "
        "from the fourth checkpoint with the five "
        "segment traces concatenating in order, and "
        "its trace length is exactly m + n + k + l "
        "plus the continuation trace length from "
        "the fourth checkpoint, composed from "
        "runFastTraceFuel_append_four_running, "
        "runFastTraceFuel_append_running, "
        "List.length_append and "
        "runFastTraceFuel_trace_length_eq_of_running, "
        "so successive chunk step counts add up to "
        "the whole execution trace length with every "
        "boundary counted once (semantics model)",
        "runFastTraceFuel_append_four_running_"
        "trace_length (iteration 22): across three "
        "concrete running checkpoints the whole "
        "m + n + k + l trace length is exactly "
        "m + n + k plus the continuation trace "
        "length (semantics model)",
        "runFastTraceFuel_append_three_running_"
        "trace_length (iteration 21): across two "
        "concrete running checkpoints the whole "
        "m + n + k trace length is exactly m + n "
        "plus the continuation trace length "
        "(semantics model)",
        "runFastTraceFuel_append_running_trace_length "
        "(iteration 20): across one concrete running "
        "checkpoint the whole m + n trace length is "
        "exactly m plus the continuation trace "
        "length (semantics model)",
        "runFastTraceFuel_append_four_running / "
        "packTrace_append_three / "
        "runFastTraceFuel_append_running_packTrace "
        "(iteration 19): three successive running "
        "segments compose to the fourth segment with "
        "concatenated traces, a three-way packed "
        "trace splits at the segments' length "
        "offsets, and the packed whole trace across "
        "a concrete running checkpoint is the packed "
        "first segment plus base ^ m times the packed "
        "continuation (semantics model)",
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
        "the signed-tab-crlf-memo execution is the "
        "first kernel-decided memo containing "
        "tab/CR/LF bytes, accepting and logging "
        "them escaped; the signed-combining-memo "
        "execution is the first kernel-decided "
        "combining-mark input (e + U+0301), "
        "accepting; the program-id-signer "
        "execution is the first kernel-decided "
        "input whose signer key is the Memo "
        "program id itself, accepting and logging "
        "that id as the signer (these inputs, "
        "this fixture)")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = ds.all_slot_dst_bound(elf)
    cases = program_id_signer_cases(elf)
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
        "kind": "memo-program-id-signer",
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
                       "signed-tab-crlf-memo, "
                       "signed-combining-memo and "
                       "program-id-signer "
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
        "# Memo tab/CRLF, combining-mark and "
        "program-id-signer shapes in the Lean "
        "model",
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
        description="Build the Memo tab/CRLF, "
                    "combining-mark and "
                    "program-id-signer shapes "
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
