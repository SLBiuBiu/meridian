"""Signed-path trace agreement in Lean (valid + invalid).

Iteration 5 kernel-decided one complete execution: the
unsigned-account case, 565 steps, no syscall reached
(proof/sbpf_whole_text.py). The paths that actually accept
or reject on the data were only exercised there. This leg
kernel-decides both of them:

  valid    one signer account, memo "hi": 14,956 steps,
           sol_log_ reached twice ("Signed by ..." and the
           memo line), halts r0 = 0.
  invalid  the same signer account, memo bytes c0 80
           (overlong NUL, not UTF-8): 13,921 steps,
           sol_log_ reached twice ("Signed by ..." and
           "Invalid UTF-8, from byte 0"), halts
           r0 = 3 << 32 (InvalidInstructionData).

Why not one decide per case, like the unsigned leg: kernel
reduction of a fifteen-thousand-step execution over the
packed whole text OOMs (measured: signed-valid in the
packed representation is killed past 6 GB, and its first
1,000 steps alone take ~45 s of kernel time; the fast
representation below still retains ~0.5 MB of kernel cache
per step). So each case is decided in 2,500-step chunks
over the kernel-executable representation in
proof/Sbpf.lean (paged text/image/input, register list,
memory-write overlay), whose step/outcome/trace are proved
equivalent to the semantics model (fStep_abs /
runFastTraceFuel_abs, under a destination-register bound
checked over the whole decoded text). Chunk checkpoints
are interpreter snapshots (pc/regs/call stack/logs/
return data/memory writes), with the write overlay
compacted to coalesced byte runs (~37 entries instead of
~1,590 history entries; an uncompacted late chunk OOMs
the kernel checker on overlay scans). Each chunk decide
proves the chunk ends in exactly the next checkpoint
state -- every state field, write overlay in history
form -- with the exact pc-trace segment (packed form,
packTrace_inj) of the interpreter segment. The compact
form of the next checkpoint is byte-map-equal to that
history form, checked in Python over every written
address; that compaction step is Python-side, labelled
in the receipt limits, not a Lean theorem. runFuel_append /
traceFuel_append_running / packTrace_append chain the
chunks into the whole execution. Each chunk is a separate
Lean process so kernel cache does not accumulate across
chunks; Sbpf.lean is compiled once to an olean the chunk
files import.

Labels, plainly: proved is the Lean model (fast-layer
simulation, packing and append theorems) plus
kernel-decided facts about these exact paged bytes, these
two inputs and these checkpoints. Exercised is the
interpreter differential ring around them (empty memo,
longer memo, two signers, zero accounts, the signer-byte
flip back to the unsigned case) and the Python-side
encoding checks (pages concatenate to the fixture bytes,
destination bound over the decoded text, checkpoint chain
field equality). Not proved: model-to-ELF equivalence for
all inputs, agreement with Agave, and that the paged
literals are the ELF / input bytes by a Lean theorem --
that encoding is Python-side, re-derived from the pinned
fixture in tests and cross-checked by the outcome and
trace facts the kernel decides from the same literals.
Two inputs agreeing exactly is still not equivalence.
"""
import concurrent.futures
import hashlib
import json
import os
import shutil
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
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

FIXTURE = HERE / "fixtures" / "memo-v2.so"
TRACE_BASE = 8192
PAGE_SIZE = 1024
CHUNK_STEPS = 2500
# Bounded pool for chunk/mutant/boundary decides: two
# Lean processes at once. Each decide is a separate
# process (kernel cache does not accumulate across
# chunks) and a silent kill is retried by
# run_lean_retry, so the pool only overlaps wall time;
# it never changes a verdict.
KERNEL_WORKERS = 2
OLEAN_CACHE_ENV = "MERIDIAN_LEAN_CACHE"

# (label, layout, signers, data): the kernel-decided pair.
CASES = [
    ("signed-valid", ("payer",), (True,), b"hi"),
    ("signed-invalid", ("payer",), (True,), b"\xc0\x80"),
]

# Interpreter-only ring around the decided pair.
DIFFERENTIALS = [
    ("signed-empty", ("payer",), (True,), b""),
    ("signed-valid-long", ("payer",), (True,),
     b"hello meridian"),
    ("signed-valid-multibyte", ("payer",), (True,),
     "héllo".encode()),
    ("two-signers-valid", ("payer", "data"), (True, True),
     b"hi"),
    ("zero-accounts-valid", (), (), b"hi"),
    ("zero-accounts-invalid", (), (), b"\xc0\x80"),
    ("unsigned-valid", ("payer",), (False,), b"hi"),
]

LEAN_THEOREMS = [
    "fStep_abs / runFastTraceFuel_abs: the kernel-executable "
    "representation (paged text, register list, write "
    "overlay) steps, halts and traces exactly as the "
    "semantics model (step / runFuel / traceFuel on the "
    "abstracted program and state), for every program and "
    "state with an 11-register list whose presented "
    "instructions write only registers below 11 (semantics "
    "model)",
    "packTrace_inj / packTrace_append: traces of equal "
    "length with every pc below the packing base that pack "
    "to the same natural are the same trace, and packing "
    "concatenated traces composes, so the decided packed "
    "segment equalities, lengths and pc bounds together "
    "are exact pc-trace equality for each chunk and for "
    "the whole execution, not a digest (semantics model)",
    "runFuel_append / traceFuel_append_running: fuel "
    "segments compose, outcome and trace, across a "
    "still-running checkpoint state, so the decided chunks "
    "chain into the whole execution (semantics model)",
    "absState_fInitState / fInitState_regs_length: the "
    "fast entry state abstracts to the semantics entry "
    "state at the entry pc (semantics model)",
    "kernel decide over the signed-valid execution in 6 "
    "chunks of at most 2,500 steps: runFastTraceFuel of "
    "the paged whole text on the paged serialized input "
    "(one signer, memo \"hi\") ends each chunk in exactly "
    "the interpreter checkpoint state (registers, pc, "
    "call stack, write overlay, logs, return data) with "
    "the exact interpreter pc-trace segment, and the last "
    "chunk halts r0 = 0 with both sol_log_ byte lists and "
    "empty call stack; 14,956 steps in total (this input, "
    "this execution)",
    "kernel decide over the signed-invalid execution in 6 "
    "chunks of at most 2,500 steps: the same signer with "
    "memo bytes c0 80 ends each chunk in exactly the "
    "interpreter checkpoint state with the exact "
    "interpreter pc-trace segment, and the last chunk "
    "halts r0 = 3 << 32 (InvalidInstructionData) with "
    "both sol_log_ byte lists (including \"Invalid "
    "UTF-8, from byte 0\") and empty call stack; 13,921 "
    "steps in total (this input, this execution)",
]

LIMITS = [
    "proved is the Lean semantics model plus "
    "kernel-decided facts about two complete signed "
    "executions (valid and invalid data, sol_log_ "
    "reached in both); whole-program model-to-ELF "
    "equivalence for the Memo acceptance rule is not "
    "proved, and two inputs agreeing exactly does not "
    "prove it for any other input",
    "each execution is decided in 2,500-step chunks "
    "because a single kernel decide over ~15,000 steps "
    "OOMs in both the packed and the fast representation "
    "(measured), and late chunks OOM on write-overlay "
    "scans unless the checkpoint overlay is compacted; "
    "every chunk decide pins the full end state, write "
    "overlay in history form included, to the next "
    "checkpoint, and the append theorems compose outcome "
    "and trace, but the checkpoints themselves are "
    "interpreter snapshots re-derived from the fixture "
    "in tests, and the compaction of the history overlay "
    "to coalesced byte runs between chunks is checked "
    "in Python over every written address, not proved "
    "in Lean",
    "the fast-layer simulation needs every presented "
    "instruction to write only registers below 11; that "
    "bound is checked in Python over the whole decoded "
    "text (field-exact decode mirror from the whole-text "
    "leg), not kernel-decided over the paged text",
    "that the paged natural literals are the pinned "
    "ELF / input bytes is not a Lean theorem: the paging "
    "is Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, asserted "
    "in tests), and cross-checked by the outcome and "
    "trace facts decided from the same literals",
    "the serialized inputs are the bridge fixture (one "
    "account, key 0x01 * 32, writable, signer true; data "
    "\"hi\" and c0 80), not validator transactions; "
    "LiteSVM/Agave agreement for signed valid/invalid "
    "memos is the signer-matrix and curated legs of the "
    "bridge receipts, not re-run here",
    "log byte lists are the UTF-8 encoding of the "
    "interpreter's log strings; both decided cases log "
    "pure ASCII, asserted in tests, so no replacement-"
    "character loss is hidden in that encoding here",
    "the differential ring (empty and longer memos, "
    "multibyte data, two signers, zero accounts, the "
    "unsigned flip) is interpreter-exercised only; "
    "those paths are not kernel-decided in this leg, "
    "and no abort syscall is reached on either decided "
    "path, so abort semantics remain a table lookup",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]

SBPF_AXIOM_THEOREMS = [
    "fStep_abs", "runFastTraceFuel_abs", "packTrace_inj",
    "packTrace_append", "traceFuel_append_running",
    "absState_fInitState", "runTraceFuel_fst",
    "runTraceFuel_snd",
]


def pack_trace(trace, base=TRACE_BASE):
    """Python mirror of Lean packTrace: p :: ps packs to
    p + base * pack ps, so Horner from the last pc."""
    packed = 0
    for pc in reversed(trace):
        packed = packed * base + pc
    return packed


def pages_of(data):
    """1024-byte pages as packed naturals (Lean pagedByte /
    pagedSlot encoding); concatenating the page bytes
    reproduces data exactly."""
    return [data[i:i + PAGE_SIZE]
            for i in range(0, len(data), PAGE_SIZE)]


def dst_bound(elf):
    """Destination-register bound the fast-layer simulation
    needs, checked over every decoded instruction start of
    the whole text."""
    loaded = sbpf.load_program(elf)
    text = loaded["text"]
    slots = [text[i * 8:i * 8 + 8]
             for i in range(len(text) // 8)]
    decoded = sbpf_slice.decode_slots(slots)
    worst = {}
    for insn in decoded:
        if insn["kind"] in ("alu", "load", "lddw"):
            kind = insn["kind"]
            worst[kind] = max(worst.get(kind, 0), insn["dst"])
    return {
        "instruction_starts": len(decoded),
        "max_dst_by_kind": dict(sorted(worst.items())),
        "bound_holds": all(v < 11 for v in worst.values()),
    }


def compact_writes(writes):
    """History writes (execution order [addr, bytes]) ->
    coalesced overlay entries [addr, size, bytes]: current
    byte per written address, contiguous runs merged,
    disjoint ranges. Byte-map-equal to the history overlay
    over base memory; tests check that over every written
    address."""
    byte_map = {}
    for addr, data in writes:
        for i, b in enumerate(data):
            byte_map[addr + i] = b
    entries = []
    for addr in sorted(byte_map):
        if entries and entries[-1][0] + entries[-1][1] == addr:
            entries[-1][1] += 1
            entries[-1][2].append(byte_map[addr])
        else:
            entries.append([addr, 1, [byte_map[addr]]])
    return entries


def _checkpoint(snapshot):
    """Interpreter snapshot -> checkpoint state fields in
    Lean order: stack top-first, write overlay compacted
    to coalesced runs, logs as byte lists."""
    return {
        "pc": snapshot["pc"],
        "regs": snapshot["regs"],
        "stack": [list(frame)
                  for frame in reversed(snapshot["stack"])],
        "writes": compact_writes(snapshot["writes"]),
        "logs": [list(line.encode())
                 for line in snapshot["logs"]],
        "return_data": snapshot["return_data"],
    }


def _run_case(loaded, program_key, layout, signers, data,
              chunked=False, accounts=None, buf_override=None,
              chunk_steps=None):
    # accounts overrides the fixture layout accounts (for
    # flag variants the layout cannot express, e.g. a
    # readonly signer); signers still states the model's
    # effective signer flags for the agreement check.
    # buf_override replaces the serialized input outright
    # (malformed-serialization shapes the serializer cannot
    # produce, e.g. an account count that lies about the
    # accounts present); signers/data then describe the
    # well-formed base the override was mutated from, and
    # the acceptance-model agreement check is expected to
    # disagree on those shapes, labelled by the caller.
    # chunk_steps overrides CHUNK_STEPS for this case
    # only (a case whose 2,500-step chunk decide does
    # not fit the memory ceiling is decided in smaller
    # chunks; the size is recorded on the row).
    if accounts is None:
        accounts = mb._interp_accounts(layout, signers, {},
                                       None)
    buf = (buf_override if buf_override is not None
           else validator.serialize_input(
               program_key, accounts, data))
    out = sbpf.run_program(loaded, buf, trace=True)
    ok, kind = mb.interpreter_error_kind(out)
    model = mb.memo_model_full(signers, data)
    row = {
        "signers": list(signers),
        "data_hex": data.hex(),
        "input_len": len(buf),
        "input_sha256": hashlib.sha256(buf).hexdigest(),
        "model": model,
        "interpreter": {
            "ok": ok,
            "error_kind": kind,
            "halt": out["halt"],
            "fault": out["fault"],
            "r0": out["r0"],
            "regs": out["regs"],
            "logs": out["logs"],
            "log_bytes": [list(line.encode())
                          for line in out["logs"]],
            "syscalls": out["syscalls"],
            "steps": out["steps"],
            "trace": out["trace"],
            "trace_sha256": hashlib.sha256(
                json.dumps(out["trace"]).encode()).hexdigest(),
            "trace_distinct_pcs": len(set(out["trace"])),
            "pc_min": min(out["trace"]),
            "pc_max": max(out["trace"]),
            "final_pc": out["trace"][-1],
            "packed_trace_hex": hex(pack_trace(out["trace"])),
        },
        "agree": (model["ok"] == ok
                  and model["error_kind"] == kind),
        "_buf": buf,
    }
    if chunked:
        steps = out["steps"]
        if chunk_steps is None:
            chunk_steps = CHUNK_STEPS
        boundaries = list(range(0, steps, chunk_steps))
        # A faulting final step (abort) leaves the state
        # exactly as it was before that step, so the final
        # checkpoint is the snapshot one step before the
        # end: same pc (the faulting call site), registers,
        # call stack, logs and writes as the fault outcome.
        want = list(boundaries)
        if out["fault"] is not None and steps > 0:
            want.append(steps - 1)
        snap = sbpf.run_program(
            loaded, buf, trace=True, snapshots=want)
        assert snap["trace"] == out["trace"]
        assert snap["steps"] == steps
        chunks = []
        for index, start in enumerate(boundaries):
            end = min(start + chunk_steps, steps)
            init = _checkpoint(snap["snapshots"][start])
            start_writes = snap["snapshots"][start]["writes"]
            fault_tag, fault = 0, None
            if end < steps:
                end_snapshot = snap["snapshots"][end]
                end_state = _checkpoint(end_snapshot)
                halted, r0 = False, 0
            elif out["fault"] is not None:
                end_snapshot = snap["snapshots"][steps - 1]
                assert end_snapshot["pc"] == out["trace"][-1]
                assert end_snapshot["regs"] == out["regs"]
                assert end_snapshot["logs"] == out["logs"]
                assert (end_snapshot["writes"]
                        == snap["writes"])
                end_state = _checkpoint(end_snapshot)
                halted, r0 = False, out["r0"]
                fault = out["fault"]
                fault_tag = 1 if fault == "abort" else 2
            else:
                end_snapshot = {
                    "pc": out["trace"][-1],
                    "regs": out["regs"],
                    "stack": [],
                    "logs": out["logs"],
                    "return_data": list(out["return_data"]),
                    "writes": snap["writes"],
                }
                end_state = _checkpoint(end_snapshot)
                halted, r0 = True, out["r0"]
            # Kernel end state carries the overlay in history
            # form: this chunk's writes newest-first over the
            # compact checkpoint overlay it started from.
            chunk_writes = end_snapshot["writes"][
                len(start_writes):]
            end_state["writes"] = (
                [[addr, len(data), list(data)]
                 for addr, data in reversed(chunk_writes)]
                + init["writes"])
            segment = out["trace"][start:end]
            chunks.append({
                "index": index,
                "start_step": start,
                "steps": end - start,
                "init": init,
                "end": {**end_state, "halted": halted,
                        "r0": r0, "fault": fault,
                        "fault_tag": fault_tag},
                "trace_segment_sha256": hashlib.sha256(
                    json.dumps(segment).encode()).hexdigest(),
                "packed_segment_hex": hex(pack_trace(segment)),
                "pc_max": max(segment),
            })
        row["chunks"] = chunks
        row["chunk_steps"] = chunk_steps
    return row


def signed_cases(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, layout, signers, data in CASES:
        row = _run_case(loaded, program_key, layout, signers,
                        data, chunked=True)
        row = {"label": label,
               "account": "one account, key 0x01 * 32, owner "
                          "zero, lamports 1000000, writable, "
                          "signer true",
               **row}
        cases.append(row)
    # The pair differs only in the two memo data bytes:
    # same signer, same serialization length.
    valid, invalid = cases
    diffs = [i for i in range(len(valid["_buf"]))
             if valid["_buf"][i] != invalid["_buf"][i]]
    for row in cases:
        row["input_diff_offsets_vs_pair"] = diffs
    return cases


def differentials(elf):
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, layout, signers, data in DIFFERENTIALS:
        row = _run_case(loaded, program_key, layout, signers,
                        data)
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


def _page_list_literal(name, data):
    lines = [f"def {name} : List Nat := ["]
    for page in pages_of(data):
        lines.append(f"  {wt.packed_literal(page)},")
    lines.append("]")
    return lines


def _frame_literal(frame):
    return "⟨" + ", ".join(str(x) for x in frame) + "⟩"


def _state_literal(name, state, whole, case_name, input_len):
    writes = ", ".join(
        f"({addr}, {size}, {data})"
        for addr, size, data in state["writes"])
    stack = ", ".join(_frame_literal(f)
                      for f in state["stack"])
    return [
        f"def {name} : FState where",
        f"  regs := {state['regs']}",
        f"  pc := {state['pc']}",
        f"  stack := [{stack}]",
        f"  writes := [{writes}]",
        f"  baseMem := pagedMem signedImagePages "
        f"{case_name}InputPages {PAGE_SIZE} "
        f"{whole['image_len']} {input_len}",
        f"  regions := [(programBase, {whole['image_len']}, "
        f"false),",
        "    (stackBase, stackFrame + maxCallDepth * "
        "(stackFrame + stackGap), true),",
        "    (heapBase, heapSize, true),",
        f"    (inputBase, {input_len}, true)]",
        f"  logs := {state['logs']}",
        f"  returnData := {state['return_data']}",
    ]


def render_chunk_fragment(elf, whole, case, chunk,
                          tamper=None):
    """Lean fragment for one chunk, importing the compiled
    Sbpf module: paged text/image/input literals, the
    checkpoint init state, and one kernel decide that the
    chunk ends in exactly the next checkpoint state with
    the exact interpreter trace segment. Generated; tests
    re-render from the pinned fixture, so fragment and
    receipt cannot drift apart. tamper="packed" adds 1 to
    the expected packed trace segment and tamper="r0"
    flips the expected halt r0 (0 -> 3 << 32, any error
    code -> 0); both mutants must be rejected by the
    kernel decide."""
    loaded = whole["_loaded"]
    case_name = case["label"].replace("-", "_")
    init_name = f"{case_name}Chunk{chunk['index']}Init"
    end = chunk["end"]
    lines = [
        "-- Generated by proof/sbpf_signed.py from the",
        "-- pinned Memo ELF; do not edit by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
    ]
    lines += _page_list_literal("signedTextPages",
                                loaded["text"])
    lines.append("")
    lines += _page_list_literal("signedImagePages",
                                loaded["image"])
    lines.append("")
    lines += _page_list_literal(f"{case_name}InputPages",
                                case["_buf"])
    lines += [
        "",
        "def signedSyscalls : List (Nat \u00d7 Syscall) := [",
    ]
    for pc, name in whole["syscalls"].items():
        lines.append(
            f"  ({pc}, {sbpf_slice.lean_syscall(name)}),")
    stack = ", ".join(_frame_literal(f) for f in end["stack"])
    writes = ", ".join(
        f"({addr}, {size}, {data})"
        for addr, size, data in end["writes"])
    expected_r0 = end["r0"]
    if tamper == "r0":
        # Flip acceptance: a halting r0 = 0 becomes the
        # InvalidInstructionData code, any error code
        # (3 << 32, 8 << 32, ...) becomes 0.
        expected_r0 = (3 << 32) if end["r0"] == 0 else 0
    expected_packed = chunk["packed_segment_hex"]
    if tamper == "packed":
        expected_packed = hex(
            int(chunk["packed_segment_hex"], 16) + 1)
    lines += [
        "]",
        "",
        "def signedFProg : FProg where",
        "  textPages := signedTextPages",
        f"  slotsPerPage := {PAGE_SIZE // 8}",
        f"  slotCount := {whole['slots']}",
        "  syscalls := signedSyscalls",
        f"  textOffset := {whole['text_offset']}",
        f"  imageLen := {whole['image_len']}",
        f"  textLen := {whole['text_len']}",
        "",
    ]
    lines += _state_literal(init_name, chunk["init"], whole,
                            case_name, case["input_len"])
    lines += [
        "",
        "private structure SignedChunkProj where",
        "  halted : Bool",
        "  r0 : Nat",
        # 0 running/halted, 1 abort fault, 2 other fault:
        # a faulting final chunk (abort) is decided as a
        # fault, not as a halt or a still-running chunk.
        "  faultTag : Nat",
        "  regs : List Nat",
        "  pc : Nat",
        "  stack : List Frame",
        "  writes : FWrites",
        "  logs : List (List Nat)",
        "  returnData : List Nat",
        "  traceLen : Nat",
        "  packed : Nat",
        "  bound : Bool",
        "deriving DecidableEq",
        "",
        "private def signedChunkProj",
        "    (r : FOutcome \u00d7 List Nat) : SignedChunkProj :=",
        "  match r.1 with",
        "  | .running s => ⟨false, 0, 0, s.regs, s.pc,",
        "      s.stack, s.writes, s.logs, s.returnData,",
        "      r.2.length,",
        f"      packTrace {TRACE_BASE} r.2,",
        f"      r.2.all (· < {TRACE_BASE})⟩",
        "  | .halted r0 s => ⟨true, r0, 0, s.regs, s.pc,",
        "      s.stack, s.writes, s.logs, s.returnData,",
        "      r.2.length,",
        f"      packTrace {TRACE_BASE} r.2,",
        f"      r.2.all (· < {TRACE_BASE})⟩",
        "  | .fault f s => ⟨false, s.regs.getD 0 0,",
        "      match f with | .abort => 1 | _ => 2,",
        "      s.regs, s.pc, s.stack, s.writes, s.logs,",
        "      s.returnData, r.2.length,",
        f"      packTrace {TRACE_BASE} r.2,",
        f"      r.2.all (· < {TRACE_BASE})⟩",
        "",
        f"-- {case['label']} chunk {chunk['index']}: steps "
        f"{chunk['start_step']}.."
        f"{chunk['start_step'] + chunk['steps']}, exact end "
        "state and packed pc-trace segment.",
        "set_option maxRecDepth 100000 in",
        f"example : signedChunkProj (runFastTraceFuel "
        f"signedFProg {chunk['steps']} {init_name})",
        f"    = ⟨{str(end['halted']).lower()}, "
        f"{expected_r0}, {end.get('fault_tag', 0)}, "
        f"{end['regs']}, {end['pc']}, [{stack}], [{writes}], "
        f"{end['logs']}, {end['return_data']}, "
        f"{chunk['steps']}, {expected_packed}, "
        "true⟩",
        "    := by decide +kernel",
        "",
        "end MeridianSbpf",
        "",
    ]
    return "\n".join(lines)


def run_lean_retry(lean, path, env, cwd, attempts=3):
    """Run one Lean fragment, retrying only a silent
    nonzero exit: a genuine decide verdict always prints
    (success is silent at exit 0, rejection prints a
    kernel error), so nonzero with no output is a kill
    (OOM under parallel load), not a verdict. Returns
    (run, attempts used)."""
    run = None
    for attempt in range(1, attempts + 1):
        run = subprocess.run(
            [lean, str(path)], capture_output=True,
            text=True, timeout=600, env=env, cwd=cwd)
        if run.returncode == 0 or (
                run.stdout + run.stderr).strip():
            return run, attempt
    return run, attempts


def olean_cache_root():
    """Workspace-local olean cache root (gitignored
    .cache/ at the repo root), overridable with
    MERIDIAN_LEAN_CACHE so several worktrees can share
    one cache."""
    override = os.environ.get(OLEAN_CACHE_ENV)
    if override:
        return Path(override)
    return HERE.parent / ".cache" / "meridian-lean"


def olean_cache_key(source_bytes, lean_version):
    """Cache key for one Sbpf.lean build: sha256 of the
    Lean version string and the exact source bytes, so
    any source change (or toolchain change) is a
    different entry and a stale olean is never reused
    across a changed hash."""
    return hashlib.sha256(
        lean_version.encode() + b"\0"
        + source_bytes).hexdigest()


def _lean_version(lean):
    run = subprocess.run(
        [lean, "--version"], capture_output=True,
        text=True, timeout=60)
    return (run.stdout + run.stderr).strip() or str(lean)


def _cache_entry_valid(entry, key):
    """A cache entry is reusable only if its marker
    names exactly this key and the olean is present
    and non-empty; a partial or foreign entry is
    rebuilt, never trusted."""
    try:
        return (
            (entry / "Sbpf.olean").is_file()
            and (entry / "Sbpf.olean").stat().st_size > 0
            and (entry / "key.txt").read_text().strip()
            == key)
    except OSError:
        return False


def _build_olean(lean, source_bytes, dest):
    (dest / "Sbpf.lean").write_bytes(source_bytes)
    return subprocess.run(
        [lean, "-o", str(dest / "Sbpf.olean"),
         str(dest / "Sbpf.lean")],
        capture_output=True, text=True, timeout=600,
        cwd=dest)


def ensure_sbpf_olean(lean, fallback_dir,
                      source_bytes=None, cache_root=None,
                      lean_version=None, build=None):
    """Directory holding Sbpf.olean for the current
    proof/Sbpf.lean, from the content-hash cache when
    possible. Returns (directory, info); directory is
    None when the olean build itself fails (info then
    carries stderr_tail). A cache that cannot be
    written falls back to building in fallback_dir
    (the caller's temp dir), exactly the pre-cache
    behaviour. build(lean, source_bytes, dest) is
    injectable for tests."""
    if source_bytes is None:
        source_bytes = (HERE / "Sbpf.lean").read_bytes()
    if lean_version is None:
        lean_version = _lean_version(lean)
    if build is None:
        build = _build_olean
    key = olean_cache_key(source_bytes, lean_version)
    info = {"key": key, "hit": False, "cached": False}
    root = (Path(cache_root) if cache_root is not None
            else olean_cache_root())
    entry = root / key
    if _cache_entry_valid(entry, key):
        return entry, {**info, "hit": True,
                       "cached": True}
    staging = None
    try:
        root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(
            dir=root, prefix=".build-"))
    except OSError:
        staging = None
    if staging is None:
        run = build(lean, source_bytes, fallback_dir)
        if run.returncode != 0:
            return None, {**info,
                          "stderr_tail":
                              run.stderr[-500:]}
        return fallback_dir, info
    try:
        run = build(lean, source_bytes, staging)
        if run.returncode != 0:
            return None, {**info,
                          "stderr_tail":
                              run.stderr[-500:]}
        (staging / "key.txt").write_text(key + "\n")
        if _cache_entry_valid(entry, key):
            # Another process published this exact key
            # while we built; use theirs.
            return entry, {**info, "hit": True,
                           "cached": True}
        if entry.exists():
            # Present but invalid (partial/foreign):
            # never reuse it.
            shutil.rmtree(entry)
        os.rename(staging, entry)
        staging = None
        return entry, {**info, "cached": True}
    except OSError:
        # Cache publish failed; the staging build is
        # still a correct olean for this hash, so use
        # it in place rather than rebuilding.
        if staging is not None and _cache_entry_valid(
                staging, key):
            keep, staging = staging, None
            return keep, info
        raise
    finally:
        if staging is not None:
            shutil.rmtree(staging, ignore_errors=True)


def _row_killed(row):
    """A decide row that failed silently: nonzero exit
    with no output is a kill (OOM under parallel load),
    never a verdict -- a genuine decide rejection
    always prints. Such rows are rescued sequentially
    after the pool drains, when the job has the whole
    machine to itself."""
    return (isinstance(row, dict)
            and not (row.get("ok")
                     or row.get("rejected"))
            and not row.get("output_tail", "").strip())


def run_kernel_pool(jobs):
    """Run decide jobs in a bounded pool of
    KERNEL_WORKERS Lean processes, results in job
    order. Jobs are callables returning one row each;
    ordering of rows/mutants in receipts is therefore
    identical to the sequential version. A job killed
    silently in the pool (see _row_killed) is rerun
    once sequentially after the pool drains, attempts
    summed, so two heavy decides colliding on memory
    cannot fail a check the sequential version would
    pass."""
    if len(jobs) <= 1:
        results = [job() for job in jobs]
    else:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=KERNEL_WORKERS) as pool:
            results = list(
                pool.map(lambda job: job(), jobs))
    for i, (job, row) in enumerate(zip(jobs, results,
                                       strict=True)):
        if _row_killed(row):
            retry = job()
            if "attempts" in row and "attempts" in retry:
                retry["attempts"] += row["attempts"]
            results[i] = retry
    return results


def kernel_check(elf, whole, cases):
    """Kernel-decide every chunk in its own Lean process
    (kernel cache does not accumulate across chunks),
    importing Sbpf.lean compiled once to a
    content-hash-cached olean, chunk and mutant
    decides overlapping in a bounded pool of two."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        olean_dir, cache = ensure_sbpf_olean(lean, tmp)
        if olean_dir is None:
            return {"checked": True, "ok": False,
                    "stage": "Sbpf.lean olean build",
                    "stderr_tail": cache["stderr_tail"],
                    "olean_cache": cache}
        env = {**os.environ,
               "LEAN_PATH": str(olean_dir)}

        def chunk_job(case, chunk):
            def run_job():
                path = tmp / (f"{case['label']}-chunk"
                              f"{chunk['index']}.lean")
                path.write_text(render_chunk_fragment(
                    elf, whole, case, chunk))
                run, attempts = run_lean_retry(
                    lean, path, env, tmp)
                return {
                    "case": case["label"],
                    "chunk": chunk["index"],
                    "steps": chunk["steps"],
                    "attempts": attempts,
                    "ok": run.returncode == 0,
                    "output_tail": (run.stdout
                                    + run.stderr)[-500:],
                }
            return run_job

        # Tamper mutants on each case's final chunk: a
        # packed trace segment off by one and a flipped
        # halt r0 must both be rejected by the decide.
        def mutant_job(case, tamper):
            chunk = case["chunks"][-1]

            def run_job():
                path = tmp / (f"{case['label']}-mutant-"
                              f"{tamper}.lean")
                path.write_text(render_chunk_fragment(
                    elf, whole, case, chunk,
                    tamper=tamper))
                run, attempts = run_lean_retry(
                    lean, path, env, tmp)
                return {
                    "attempts": attempts,
                    "case": case["label"],
                    "chunk": chunk["index"],
                    "tamper": tamper,
                    # A genuine decide rejection prints a
                    # kernel error (Lean reports it on
                    # stdout); an OOM kill is silent and
                    # must not count as rejection.
                    "rejected": run.returncode != 0
                    and bool((run.stdout
                              + run.stderr).strip()),
                    "output_tail": (run.stdout
                                    + run.stderr)[-500:],
                }
            return run_job

        chunk_jobs = [chunk_job(case, chunk)
                      for case in cases
                      for chunk in case["chunks"]]
        mutant_jobs = [mutant_job(case, tamper)
                       for case in cases
                       for tamper in ("packed", "r0")]
        results = run_kernel_pool(chunk_jobs
                                  + mutant_jobs)
        rows = results[:len(chunk_jobs)]
        mutants = results[len(chunk_jobs):]
    return {"checked": True,
            "ok": all(r["ok"] for r in rows) and all(
                m["rejected"] for m in mutants),
            "workers": KERNEL_WORKERS,
            "olean_cache": cache,
            "chunks": rows,
            "mutants": mutants}


def _public(obj):
    return {k: v for k, v in obj.items()
            if not k.startswith("_")}


def _public_case(case):
    row = _public(case)
    row["chunks"] = [{
        "index": c["index"],
        "start_step": c["start_step"],
        "steps": c["steps"],
        "init": {
            "pc": c["init"]["pc"],
            "regs": c["init"]["regs"],
            "stack_depth": len(c["init"]["stack"]),
            "writes_count": len(c["init"]["writes"]),
            "writes_sha256": hashlib.sha256(json.dumps(
                c["init"]["writes"]).encode()).hexdigest(),
            "logs": c["init"]["logs"],
            "return_data": c["init"]["return_data"],
        },
        "end": {
            "halted": c["end"]["halted"],
            "r0": c["end"]["r0"],
            "pc": c["end"]["pc"],
            "regs": c["end"]["regs"],
            "stack_depth": len(c["end"]["stack"]),
            "writes_count": len(c["end"]["writes"]),
            "writes_sha256": hashlib.sha256(json.dumps(
                c["end"]["writes"]).encode()).hexdigest(),
            "logs": c["end"]["logs"],
            "return_data": c["end"]["return_data"],
            # Fault fields only on a faulting final chunk,
            # so halted/running chunk receipts from earlier
            # legs re-derive byte-identically.
            **({"fault": c["end"].get("fault"),
                "fault_tag": c["end"].get("fault_tag", 0)}
               if c["end"].get("fault_tag") else {}),
        },
        "trace_segment_sha256": c["trace_segment_sha256"],
        "packed_segment_hex": c["packed_segment_hex"],
        "pc_max": c["pc_max"],
    } for c in case["chunks"]]
    return row


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = dst_bound(elf)
    cases = signed_cases(elf)
    diffs = differentials(elf)
    kernel = kernel_check(elf, whole, cases)
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", SBPF_AXIOM_THEOREMS)
    proved = list(LEAN_THEOREMS) if (
        kernel.get("ok") and axioms.get("standard_only")
        and bound["bound_holds"]
        and all(c["agree"] for c in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-signed-trace",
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
        "trace_base": TRACE_BASE,
        "page_size": PAGE_SIZE,
        "chunk_steps": CHUNK_STEPS,
        "cases": [_public_case(c) for c in cases],
        "differentials": diffs,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "proved": proved,
        "proved_note": "proved is the Lean model plus "
                       "kernel-decided facts about the two "
                       "signed executions, chunk by chunk; "
                       "equivalence for all inputs is not "
                       "proved",
        "exercised": [
            "interpreter differentials around the decided "
            "pair: "
            + "; ".join(
                f"{d['label']} {d['interpreter']['steps']} "
                f"steps ok={d['interpreter']['ok']} "
                f"kind={d['interpreter']['error_kind']} "
                f"model-agrees={d['agree']}"
                for d in diffs),
            "the decided pair's serialized inputs differ "
            "only at the memo data offsets "
            f"{cases[0]['input_diff_offsets_vs_pair']}: "
            "same signer account, same length, valid vs "
            "invalid data is the only change",
            f"destination-register bound over the whole "
            f"decoded text: max dst by kind "
            f"{bound['max_dst_by_kind']} over "
            f"{bound['instruction_starts']} instruction "
            f"starts, bound holds {bound['bound_holds']}",
            "tamper mutants on each decided case's final "
            "chunk (packed trace segment + 1, halt r0 "
            "flipped 0 <-> 3 << 32) are rejected by the "
            "kernel decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", [])),
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    lines = [
        "# Memo signed valid/invalid traces in the Lean model",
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
        description="Build the Memo signed-trace receipt.")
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
          f"kernel ok {receipt['kernel_check'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and all(c["agree"] for c in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
