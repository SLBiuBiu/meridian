"""Whole-text decode + interpreter-trace agreement in Lean.

Iteration 4 checked the first 512 relocated Memo slots from
the entrypoint (proof/sbpf_slice.py). This leg goes past that
slice in both directions the slice receipt left open:

  whole   every instruction start in the pinned Memo .text
          (7,233 slots, 7,024 starts) decoded by the Python
          mirror, and the packed whole text kernel-decided in
          Lean: allSupportedPacked accepts, the decoded length
          and the per-kind census match. The text, image and
          input are packed little-endian into single natural
          numbers (proof/Sbpf.lean packedSlot / packedMem);
          a list literal of that size exhausts elaborator
          recursion, a hex natural does not.
  trace   one complete bounded execution kernel-decided
          against the interpreter: the unsigned-account case
          (one account, signer flag false, memo "hi") halts
          in 565 interpreter steps with
          MissingRequiredSignature and no syscall reached.
          The Lean fragment decides traceFuel equals the
          interpreter pc trace exactly, and replayTrace of
          that trace halts with the same r0, registers, logs
          and empty call stack. replayTrace_sound /
          replayTrace_traceFuel tie replay, generated trace
          and runFuel together in the model.
  mutate  opcode-to-0xD4 decode mutants at every whole-text
          instruction start, immediate flips counted, one
          flipped pc in the trace kernel-rejected by replay,
          an entrypoint-call immediate mutant kernel-decided
          to the interpreter's fault, and signer/data
          differentials in the interpreter.

Labels, plainly: proved is the Lean model (packed decode /
trace theorems) plus kernel-decided facts about these exact
packed bytes and this one input. Exercised is the Python
field-exact decode, the interpreter differentials and the
mutation counts. Not proved: model-to-ELF equivalence for
all inputs (the signer and valid/invalid-data paths are not
kernel-executed here), agreement with Agave, and that the
packed literals are the ELF bytes by a Lean theorem -- that
encoding is Python-side, re-derived from the pinned fixture
in tests and cross-checked by the census, entry, syscall
and trace facts the kernel decides from the same literals.
"""
import collections
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import sbpf  # noqa: E402
import sbpf_slice  # noqa: E402
import validator  # noqa: E402

FIXTURE = HERE / "fixtures" / "memo-v2.so"
TRACE_MUTANT_INDEX = 100
# Lean insnKind order (proof/Sbpf.lean).
KIND_ORDER = ["alu", "jump", "load", "storeImm", "storeReg",
              "lddw", "callImm", "callx", "exit", "unsupported"]

LEAN_THEOREMS = [
    "traceFuel_length_le / replayTrace_traceFuel: the pc "
    "trace the Lean semantics generates replays to exactly "
    "the fuel-bounded outcome, so generated trace, replay "
    "checker and runFuel are one convention (semantics "
    "model)",
    "progOfPacked_insnAt / progOfPacked_insnAt_none / "
    "progOfPacked_syscallAt: the packed whole-text program's "
    "instruction at pc is the decode of the packed slot "
    "there, there is no instruction at or past the slot "
    "count, and syscall lookup is the relocation table "
    "(semantics model)",
    "allSupportedPacked_sound / decodePackedFuel_length_le "
    "/ kindCounts_length / packedCensus_fst / "
    "packedCensus_length / packedCensus_kinds: an accepted "
    "packed text has no unsupported instruction at any "
    "instruction start, the decode walk is fuel-bounded, "
    "the kind census has ten entries, and the one-pass "
    "census projections are the all-supported flag, decoded "
    "length and kind counts (semantics model)",
    "packedSlot_length / packedMem_image / packedMem_input "
    "/ packedMem_zero: packed slots are 8 bytes and packed "
    "initial memory reads image bytes at programBase, input "
    "bytes at inputBase and zero elsewhere (semantics "
    "model)",
    "kernel decide over the packed pinned Memo text: "
    "packedCensus accepts all 7,233 slots as supported, "
    "with 7,024 instruction starts and the "
    "stated per-kind census, entry instruction, end-of-text "
    "and syscall lookups match (these exact bytes)",
    "kernel decide over the unsigned-account execution: "
    "traceFuel of the packed program on the packed "
    "serialized input equals the interpreter's 565-pc trace "
    "exactly, replayTrace of that trace halts with "
    "r0 = 8 << 32 (MissingRequiredSignature), the "
    "interpreter's final registers, no logs and an empty "
    "call stack, and the same trace with pc 100 flipped is "
    "rejected by replay (this input, this execution)",
    "kernel decide on mutants: the entrypoint slot with its "
    "opcode byte set to 0xD4 decodes unsupported, and the "
    "entrypoint call with its immediate raised by one "
    "faults unmappedRead 0 8 at the interpreter's fault pc "
    "within 6 steps (these mutant bytes)",
]

LIMITS = [
    "proved is the Lean semantics model plus kernel-decided "
    "facts about the packed whole text and one complete "
    "565-step unsigned-account execution; whole-program "
    "model-to-ELF equivalence for the Memo acceptance rule "
    "is not proved",
    "only the unsigned path is kernel-executed: the signer, "
    "valid-data and invalid-data paths (thousands of steps, "
    "sol_log_ reached) are exercised against the "
    "interpreter and LiteSVM in the bridge receipts, not "
    "kernel-decided here; no syscall is reached on the "
    "unsigned path, so syscall semantics are checked only "
    "as table lookups in this leg",
    "whole-text field-exact decode is the Python mirror "
    "(hash-pinned in the receipt); the kernel decides "
    "all-supported, decoded length and kind census over "
    "the whole text, and field-exact decode for the "
    "512-slot entrypoint slice in the slice receipt",
    "that the packed natural literals are the pinned ELF / "
    "input bytes is not a Lean theorem: the packing is "
    "Python-side, re-derived from the checked-in fixture "
    "whose sha256 matches the pin, and cross-checked by "
    "the census, entry, syscall and trace facts decided "
    "from the same literals",
    "the serialized input is the bridge fixture (one "
    "unsigned account, key 0x01 * 32, writable, memo "
    "\"hi\"), not a validator transaction; LiteSVM/Agave "
    "agreement for unsigned accounts is the signer-matrix "
    "leg of the bridge receipt, not re-run here",
    "mutants are decode mutants over the whole text, one "
    "kernel-rejected trace flip, one kernel-decided "
    "call-immediate mutant and interpreter signer/data "
    "differentials; they are sensitivity checks, not "
    "branch mutants of the deployed program, and the "
    "endian opcode mutant is outside the modelled subset "
    "(the interpreter faults it as endian-width, the model "
    "as unsupported)",
    "agreement with Agave is not claimed; compute-unit and "
    "heap limits, CPI and every input not run are "
    "unchecked",
]

SBPF_AXIOM_THEOREMS = [
    "traceFuel_length_le", "replayTrace_traceFuel",
    "packedSlot_length", "progOfPacked_insnAt",
    "progOfPacked_insnAt_none", "progOfPacked_syscallAt",
    "allSupportedPacked_sound", "decodePackedFuel_length_le",
    "kindCounts_length", "packedCensus_fst",
    "packedCensus_length", "packedCensus_kinds", "packedMem_image",
    "packedMem_input", "packedMem_zero",
]


def packed_literal(data):
    """Little-endian packed natural as a Lean hex literal."""
    return hex(int.from_bytes(data, "little"))


def unsigned_case(elf):
    """The bounded complete execution: one unsigned account,
    memo "hi", serialized exactly as the bridge's
    interpreter leg serializes it."""
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    accounts = mb._interp_accounts(("payer",), (False,), {}, None)
    buf = validator.serialize_input(program_key, accounts, b"hi")
    out = sbpf.run_program(loaded, buf, trace=True)
    ok, kind = mb.interpreter_error_kind(out)
    model = mb.memo_model_full((False,), b"hi")
    return {
        "label": "unsigned-account",
        "signers": [False],
        "data_hex": b"hi".hex(),
        "account": "one account, key 0x01 * 32, owner zero, "
                   "lamports 1000000, writable, signer false",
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
            "syscalls": out["syscalls"],
            "steps": out["steps"],
            "trace": out["trace"],
            "trace_sha256": hashlib.sha256(
                json.dumps(out["trace"]).encode()).hexdigest(),
            "trace_distinct_pcs": len(set(out["trace"])),
            "pc_min": min(out["trace"]),
            "pc_max": max(out["trace"]),
            "final_pc": out["trace"][-1],
        },
        "agree": (model["ok"] == ok
                  and model["error_kind"] == kind),
        "_buf": buf,
    }


def whole_text(elf):
    loaded = sbpf.load_program(elf)
    text = loaded["text"]
    slots = [text[i * 8:i * 8 + 8]
             for i in range(len(text) // 8)]
    decoded = sbpf_slice.decode_slots(slots)
    kinds = collections.Counter(d["kind"] for d in decoded)
    return {
        "entry_pc": loaded["entry_pc"],
        "slots": len(slots),
        "text_offset": loaded["text_offset"],
        "text_len": len(text),
        "image_len": len(loaded["image"]),
        "text_sha256": hashlib.sha256(text).hexdigest(),
        "instruction_starts": len(decoded),
        "decoded_kinds": dict(sorted(kinds.items())),
        "kind_counts": [kinds.get(k, 0) for k in KIND_ORDER],
        "unsupported_starts": kinds.get("unsupported", 0),
        "decoded_sha256": hashlib.sha256(json.dumps(
            decoded, sort_keys=True).encode()).hexdigest(),
        "syscalls": {str(pc): name for pc, name
                     in sorted(loaded["syscalls"].items())},
        "syscall_counts": dict(sorted(collections.Counter(
            loaded["syscalls"].values()).items())),
        "entry_decoded": decoded[
            sbpf_slice.instruction_starts(slots).index(
                loaded["entry_pc"])],
        "_slots": slots,
        "_loaded": loaded,
    }


def differentials(elf, case):
    """Interpreter differentials around the kernel case."""
    loaded = sbpf.load_program(elf)
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []

    def run_buf(buf):
        out = sbpf.run_program(loaded, buf, trace=True)
        ok, kind = mb.interpreter_error_kind(out)
        return {"ok": ok, "error_kind": kind,
                "steps": out["steps"], "r0": out["r0"],
                "halt": out["halt"], "fault": out["fault"],
                "logs": out["logs"],
                "trace_sha256": hashlib.sha256(json.dumps(
                    out["trace"]).encode()).hexdigest()}

    # Signer flip: the one serialized byte that differs.
    signer_accounts = mb._interp_accounts(
        ("payer",), (True,), {}, None)
    signer_buf = validator.serialize_input(
        program_key, signer_accounts, b"hi")
    diffs = [i for i in range(len(case["_buf"]))
             if case["_buf"][i] != signer_buf[i]]
    row = run_buf(signer_buf)
    row.update({"label": "signer-flag-flipped",
                "input_diff_offsets": diffs,
                "model": mb.memo_model_full((True,), b"hi")})
    rows.append(row)
    # Data mutants while unsigned: signer kind comes first,
    # trace is unchanged.
    for label, data in (("unsigned-invalid-data", b"\xc0\x80"),
                        ("unsigned-empty-data", b"")):
        accounts = mb._interp_accounts(
            ("payer",), (False,), {}, None)
        buf = validator.serialize_input(
            program_key, accounts, data)
        row = run_buf(buf)
        row.update({
            "label": label,
            "model": mb.memo_model_full((False,), data),
            "trace_unchanged": (
                row["trace_sha256"]
                == case["interpreter"]["trace_sha256"]),
        })
        rows.append(row)
    # Entrypoint-call immediate +1: faults in 6 steps. The
    # kernel fragment decides the same fault in Lean.
    entry = loaded["entry_pc"]
    call_pc = entry + 3
    off = loaded["text_offset"] + call_pc * 8
    mutant = bytearray(elf)
    imm = struct.unpack_from("<i", elf, off + 4)[0]
    struct.pack_into("<i", mutant, off + 4, imm + 1)
    out = sbpf.run_program(
        sbpf.load_program(bytes(mutant)), case["_buf"],
        trace=True)
    rows.append({
        "label": "entrypoint-call-imm-plus-one",
        "call_pc": call_pc,
        "imm_before": imm,
        "imm_after": imm + 1,
        "steps": out["steps"],
        "halt": out["halt"],
        "fault": out["fault"],
        "fault_pc": out["trace"][-1],
        "trace": out["trace"],
    })
    # Entrypoint opcode to endian: outside the subset.
    mutant = bytearray(elf)
    mutant[loaded["text_offset"] + entry * 8] = 0xD4
    out = sbpf.run_program(
        sbpf.load_program(bytes(mutant)), case["_buf"],
        trace=True)
    rows.append({
        "label": "entrypoint-opcode-to-0xd4",
        "steps": out["steps"],
        "halt": out["halt"],
        "fault": out["fault"],
        "note": "interpreter endian semantics are outside "
                "the Lean subset, which decodes 0xD4 as "
                "unsupported; fault kinds differ by design",
    })
    return rows


def render_lean_fragment(elf, whole, case, diffs):
    """Lean fragment appended to Sbpf.lean: packed bytes as
    literals plus kernel decide checks. Generated; tests
    re-render it from the pinned fixture and the checked-in
    receipt, so fragment and receipt cannot drift apart."""
    loaded = whole["_loaded"]
    interp = case["interpreter"]
    trace = interp["trace"]
    call_row = next(r for r in diffs
                    if r["label"]
                    == "entrypoint-call-imm-plus-one")
    entry = whole["entry_pc"]
    lines = [
        "",
        "-- Generated by proof/sbpf_whole_text.py from the",
        "-- pinned Memo ELF; do not edit by hand.",
        "namespace MeridianSbpf",
        "",
        f"def wholeTextPacked : Nat := "
        f"{packed_literal(loaded['text'])}",
        "",
        f"def wholeImagePacked : Nat := "
        f"{packed_literal(loaded['image'])}",
        "",
        f"def wholeInputPacked : Nat := "
        f"{packed_literal(case['_buf'])}",
        "",
        "def wholeSyscalls : List (Nat \u00d7 Syscall) := [",
    ]
    for pc, name in whole["syscalls"].items():
        lines.append(
            f"  ({pc}, {sbpf_slice.lean_syscall(name)}),")
    lines += [
        "]",
        "",
        "def wholeProg : Prog :=",
        f"  progOfPacked wholeTextPacked {whole['slots']} "
        f"wholeSyscalls {whole['text_offset']} "
        f"{whole['image_len']} {whole['text_len']}",
        "",
        "def wholeInit : State :=",
        f"  {{ initState {whole['image_len']} "
        f"{case['input_len']}",
        f"      (packedMem wholeImagePacked wholeInputPacked "
        f"{whole['image_len']} {case['input_len']}) with",
        f"    pc := {entry} }}",
        "",
        "-- Whole text: every instruction start supported,",
        "-- decoded length and kind census exact.",
        "example : packedCensus wholeTextPacked "
        f"{whole['slots']} = (true, "
        f"{whole['instruction_starts']}, "
        f"{whole['kind_counts']}) := by decide",
        "",
        f"example : wholeProg.insnAt {entry} = some "
        f"({sbpf_slice.lean_insn(whole['entry_decoded'])}) "
        ":= by decide",
        "",
        f"example : wholeProg.insnAt {whole['slots']} "
        "= none := by decide",
    ]
    log_pcs = [int(pc) for pc, name
               in whole["syscalls"].items()
               if name == "sol_log_"]
    abort_pcs = [int(pc) for pc, name
                 in whole["syscalls"].items()
                 if name == "abort"]
    if log_pcs:
        lines += ["", f"example : wholeProg.syscallAt "
                      f"{log_pcs[0]} = some .log := by decide"]
    if abort_pcs:
        lines += ["", f"example : wholeProg.syscallAt "
                      f"{abort_pcs[0]} = some .abort "
                      ":= by decide"]
    lines += [
        "",
        f"example : wholeProg.syscallAt {entry + 3} "
        "= none := by decide",
        "",
        "-- Interpreter pc trace of the unsigned case.",
        "set_option maxRecDepth 8192 in",
        "def wholeTrace : List Nat := [",
    ]
    for i in range(0, len(trace), 16):
        lines.append(
            "  " + ", ".join(str(pc) for pc in trace[i:i + 16])
            + ",")
    lines += [
        "]",
        "",
        "private def replayProj (o : Option Outcome) :",
        "    Nat \u00d7 List Nat \u00d7 List (List Nat) \u00d7 Nat \u00d7 Nat :=",
        "  match o with",
        "  | some (.halted r0 s) =>",
        "      (r0, (List.range 11).map s.regs, s.logs,",
        "        s.stack.length, s.pc)",
        "  | _ => (999999, [], [[999]], 999, 999)",
        "",
        "-- Lean-generated trace equals the interpreter trace.",
        f"example : traceFuel wholeProg {interp['steps']} "
        "wholeInit = wholeTrace := by decide",
        "",
        "-- Replay of the interpreter trace halts with the",
        "-- interpreter's r0, registers, logs and stack.",
        "example : replayProj (replayTrace wholeProg "
        "wholeInit wholeTrace)",
        f"    = ({interp['r0']}, {interp['regs']}, [], 0, "
        f"{interp['final_pc']}) := by decide",
        "",
        "-- One flipped pc is rejected by replay.",
        f"example : replayTrace wholeProg wholeInit "
        f"(wholeTrace.set {TRACE_MUTANT_INDEX} "
        f"{trace[TRACE_MUTANT_INDEX] + 1}) = none "
        ":= by decide",
        "",
        "-- Entrypoint opcode byte set to endian 0xD4 "
        "decodes",
        "-- unsupported (entry opcode is 0xBF, delta 21).",
        f"example : decodeSlot (packedSlot "
        f"(wholeTextPacked + (21 <<< (64 * {entry}))) "
        f"{entry}) (packedSlot wholeTextPacked {entry + 1}) "
        "= .unsupported 212 := by decide",
        "",
        "-- Entrypoint call immediate raised by one faults",
        "-- as the interpreter faults, at the same pc.",
        "example : (match runFuel",
        f"    (progOfPacked (wholeTextPacked + "
        f"(1 <<< (64 * {call_row['call_pc']} + 32))) "
        f"{whole['slots']} wholeSyscalls "
        f"{whole['text_offset']} {whole['image_len']} "
        f"{whole['text_len']})",
        f"    {call_row['steps']} wholeInit with",
        "  | .fault (.unmappedRead 0 8) s => s.pc",
        "  | _ => 999999)",
        f"    = {call_row['fault_pc']} := by decide",
        "",
        "end MeridianSbpf",
        "",
    ]
    out = []
    for line in lines:
        if line.startswith("example :"):
            out.append("set_option maxRecDepth 100000 in")
        out.append(line)
    return "\n".join(out)


def kernel_check(elf, whole, case, diffs):
    src = (HERE / "Sbpf.lean").read_text()
    return sbpf_slice._run_lean(
        src + render_lean_fragment(elf, whole, case, diffs))


def _public(obj):
    return {k: v for k, v in obj.items()
            if not k.startswith("_")}


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = whole_text(elf)
    case = unsigned_case(elf)
    diffs = differentials(elf, case)
    mutations = sbpf_slice.mutation_check(whole["_slots"])
    kernel = kernel_check(elf, whole, case, diffs)
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", SBPF_AXIOM_THEOREMS)
    proved = list(LEAN_THEOREMS) if (
        kernel.get("ok") and axioms.get("standard_only")
        and case["agree"]
        and whole["unsupported_starts"] == 0) else []
    interp = case["interpreter"]
    return {
        "kind": "memo-whole-text-trace",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_len": len(elf),
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean"],
        "whole_text": _public(whole),
        "mutations": mutations,
        "case": _public(case),
        "differentials": diffs,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "proved": proved,
        "proved_note": "proved is the Lean model plus "
                       "kernel-decided facts about the packed "
                       "whole text and the one unsigned "
                       "execution; equivalence for all inputs "
                       "is not proved",
        "exercised": [
            f"Python field-exact decode over all "
            f"{whole['slots']} relocated .text slots: "
            f"{whole['instruction_starts']} instruction "
            f"starts, kinds {whole['decoded_kinds']}, "
            f"{whole['unsupported_starts']} unsupported, "
            f"decoded sha256 {whole['decoded_sha256']}; "
            f"kernel decide confirms all-supported, length "
            f"and kind census from the packed bytes",
            f"single-byte mutants at every instruction start: "
            f"opcode-to-0xD4 rejected "
            f"{mutations['opcode_mutants_to_0xd4_rejected']}/"
            f"{mutations['instruction_starts']}, "
            f"immediate-byte flip changes decode "
            f"{mutations['imm_byte_flip_changed_decode']}/"
            f"{mutations['instruction_starts']} (unchanged by "
            f"kind "
            f"{mutations['imm_byte_flip_unchanged_by_kind']})",
            f"interpreter unsigned case: {interp['steps']} "
            f"steps, {interp['trace_distinct_pcs']} distinct "
            f"pcs, halt {interp['halt']}, error kind "
            f"{interp['error_kind']}, model agrees "
            f"{case['agree']}; kernel decide confirms the "
            f"Lean trace, replay outcome and one flipped-pc "
            f"rejection",
            "differentials: signer-flag flip accepts in the "
            "interpreter (the one differing serialized byte "
            "is recorded), unsigned invalid/empty data keeps "
            "MissingRequiredSignature with an unchanged "
            "trace, entrypoint-call immediate +1 faults, "
            "entrypoint opcode 0xD4 faults outside the subset",
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    w = receipt["whole_text"]
    c = receipt["case"]
    interp = c["interpreter"]
    m = receipt["mutations"]
    lines = [
        "# Memo whole text + unsigned trace in the Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), pinned "
        f"ELF sha256 `{receipt['elf_sha256']}`, pin match "
        f"{receipt['elf_pin_matches']}. Whole text: "
        f"{w['slots']} relocated slots from pc 0, entrypoint "
        f"pc {w['entry_pc']}, {w['instruction_starts']} "
        f"instruction starts, kinds {w['decoded_kinds']}, "
        f"{w['unsupported_starts']} unsupported, syscalls "
        f"{w['syscall_counts']} over "
        f"{len(w['syscalls'])} call sites. Unsigned case: "
        f"{interp['steps']} steps, "
        f"{interp['trace_distinct_pcs']} distinct pcs, "
        f"error kind {interp['error_kind']}, logs "
        f"{interp['logs']}.",
        "",
        "## Proved (Lean model + kernel-decided facts)",
        "",
    ]
    lines += [f"- {item}" for item in receipt["proved"]] or [
        "- nothing: kernel or axiom audit did not pass"]
    lines += ["", "## Exercised", ""]
    lines += [f"- {item}" for item in receipt["exercised"]]
    lines += [
        "",
        f"Mutations: opcode-to-0xD4 rejected "
        f"{m['opcode_mutants_to_0xd4_rejected']}/"
        f"{m['instruction_starts']}; immediate-byte flip "
        f"changes decode {m['imm_byte_flip_changed_decode']}/"
        f"{m['instruction_starts']}, unchanged by kind "
        f"{m['imm_byte_flip_unchanged_by_kind']}.",
        "",
        "## Unchecked / limits",
        "",
    ]
    lines += [f"- {item}" for item in receipt["unchecked"]]
    lines += ["", "Not an audit. Whole-program model-to-ELF "
              "equivalence is not proved.", ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the Memo whole-text trace receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(render_summary(receipt))
    w = receipt["whole_text"]
    interp = receipt["case"]["interpreter"]
    print(f"proved {len(receipt['proved'])} theorem groups, "
          f"{w['slots']} slots, "
          f"{w['instruction_starts']} starts, unsupported "
          f"{w['unsupported_starts']}, trace "
          f"{interp['steps']} steps, kernel ok "
          f"{receipt['kernel_check'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and w["unsupported_starts"] == 0
          and receipt["case"]["agree"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
