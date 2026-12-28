"""Entrypoint-slice checker: real Memo ELF bytes into the Lean model.

proof/Sbpf.lean now has a byte-level entry point (decodeSlot /
decodeSlots / allSupportedSlots / progOfSlice) with the decode
classification proved exact (decode_supported_iff) and a
restriction lemma (runFuel_congr: programs agreeing at every
visited pc execute identically). This module connects that to
the pinned deployed Memo ELF:

  slice    the first 512 relocated .text slots from the
           entrypoint pc, plus the relocation-bound syscall
           call sites inside the slice
  decode   every instruction start decoded field-exactly by a
           Python mirror of Lean decodeSlot (lddw second slots
           are consumed, not decoded as instructions)
  kernel   the slot bytes and the expected decoded instruction
           list are rendered as a Lean fragment appended to
           Sbpf.lean; the kernel decides decodeSlots equality,
           allSupportedSlots, the entry instruction, syscall
           lookups, and a 4-step entrypoint-prefix execution
           (mov r2,r1; mov r1,r10; add r1,-48; internal call)
           under progOfSlice
  mutate   single-byte mutants of the slice: opcode byte set
           to the endian opcode 0xD4 must decode unsupported at
           every instruction start (checker sensitivity), and
           immediate-byte flips are counted by whether the
           decoded instruction changes

Labels, plainly: proved is the Lean model (decode
classification, checker soundness, restriction lemma, Memo
error-kind outcome in proof/Memo.lean) plus the kernel-decided
facts about these exact slice bytes. Exercised is the Python
mirror agreeing with the kernel on the slice and the mutation
counts. Not proved: whole-program model-to-ELF equivalence,
execution past the 4-step prefix under the Lean semantics,
agreement with Agave. The slice program faults pcOutOfText
outside the slice by construction; runFuel_congr is the
statement that would lift slice execution to the full program
while pcs stay inside, and its instantiation for all inputs
is not proved.
"""
import collections
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import receipt as receipt_mod  # noqa: E402
import sbpf  # noqa: E402

SLICE_LENGTH = 512

# Relocation symbol name -> Lean Syscall constructor. Anything
# else is `unknown` with its murmur hash, which faults by name
# in the model exactly as in the interpreter.
LEAN_SYSCALLS = {
    "abort": "abort",
    "sol_log_": "log",
    "sol_log_64_": "log64",
    "sol_log_pubkey": "logPubkey",
    "sol_memcpy_": "memcpy",
    "sol_memmove_": "memmove",
    "sol_memset_": "memset",
    "sol_memcmp_": "memcmp",
    "sol_set_return_data": "setReturnData",
    "sol_get_return_data": "getReturnData",
}

LEAN_THEOREMS = [
    "decode_supported_iff / decodeSlot_supported_iff: decode "
    "classification is exact, an instruction is inside the "
    "subset exactly when its opcode byte is a supported opcode "
    "(semantics model)",
    "allSupportedSlots_sound: a slot list accepted by the "
    "slice checker has no unsupported instruction at any "
    "instruction start (semantics model)",
    "progOfSlice_insnAt: the slice program's instruction at "
    "basePc + i is the decode of slot i, lddw completed by "
    "slot i + 1 (semantics model)",
    "step_congr / runFuel_congr: programs agreeing on "
    "instruction and syscall at every visited pc, with equal "
    "image geometry, execute identically for any fuel "
    "(semantics model)",
    "memo_outcome_none_iff / memo_outcome_unsigned / "
    "memo_outcome_invalid_data / memo_outcome_cases: the "
    "error-kind outcome refines acceptance without changing "
    "the verdict, unsigned accounts report "
    "MissingRequiredSignature before data is looked at, "
    "invalid data past the signer check reports "
    "InvalidInstructionData, and the three outcomes are "
    "exhaustive (Memo model)",
    "kernel decide over the real entrypoint slice bytes: "
    "decodeSlots of the 512 relocated slots equals the "
    "field-exact expected instruction list, allSupportedSlots "
    "accepts, entry instruction and syscall lookups match, "
    "and the 4-step entrypoint prefix under progOfSlice lands "
    "on the internal-call target with r1/r2/r10 and one call "
    "frame as stated (these exact bytes, this prefix)",
]

LIMITS = [
    "proved is the Lean semantics/Memo model plus "
    "kernel-decided facts about the 512-slot entrypoint slice "
    "bytes and its 4-step prefix; whole-program model-to-ELF "
    "equivalence for the Memo acceptance rule is not proved",
    "execution under the Lean semantics past the 4-step "
    "prefix is not kernel-checked here; runFuel_congr lifts "
    "slice execution to a full program only under its "
    "agreement/preservation hypotheses, whose instantiation "
    "for all inputs is exercised via interpreter traces, not "
    "proved",
    "the slice is contiguous from the entrypoint; pcs the "
    "program actually visits outside it (most of .text) are "
    "covered by the opcode census and three-way legs, not by "
    "this checker",
    "error-kind agreement between memoOutcome and the ELF is "
    "exercised on the three-way/curated/signer-matrix rows; "
    "the Lean theorems fix the model's boundary, they do not "
    "prove the ELF reports those kinds",
    "mutation counts are decode-level sensitivity of the "
    "checker on this slice, not branch mutants of the ELF and "
    "not evidence about deployed behavior",
    "agreement with Agave is not claimed; LiteSVM/interpreter "
    "agreement is the bridge receipt's three-way leg",
]

SBPF_AXIOM_THEOREMS = [
    "decode_supported_iff", "decodeSlot_supported_iff",
    "allSupportedSlots_sound", "progOfSlice_insnAt",
    "step_congr", "runFuel_congr",
]
MEMO_AXIOM_THEOREMS = [
    "memo_outcome_none_iff", "memo_outcome_unsigned",
    "memo_outcome_invalid_data", "memo_outcome_cases",
]
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def decode_slot(slot, next_slot=b"\0" * 8):
    """Field-exact mirror of Sbpf.lean decodeSlot."""
    op, regs_b, off, imm = struct.unpack_from(
        "<BBhi", slot.ljust(8, b"\0"))
    dst, src = regs_b & 0xF, regs_b >> 4
    if op == 0x95:
        return {"kind": "exit"}
    if op == 0x85:
        return {"kind": "callImm", "imm": imm}
    if op == 0x8D:
        return {"kind": "callx",
                "reg": imm if 0 <= imm <= 10 else src}
    if op == 0x18:
        next_imm, = struct.unpack_from(
            "<i", next_slot.ljust(8, b"\0"), 4)
        return {"kind": "lddw", "dst": dst,
                "imm64": ((next_imm & 0xFFFFFFFF) << 32)
                | (imm & 0xFFFFFFFF)}
    if op % 8 in (7, 4):
        if op // 16 == 13:
            return {"kind": "unsupported", "op": op}
        return {"kind": "alu", "wide": op % 8 == 7,
                "code": op // 16, "dst": dst, "src": src,
                "imm": imm, "use_reg": bool(op & 0x08)}
    if op % 8 == 5:
        return {"kind": "jump", "code": op // 16, "dst": dst,
                "src": src, "imm": imm, "off": off,
                "use_reg": bool(op & 0x08)}
    if op % 8 in (1, 2, 3):
        size = {0: 4, 1: 2, 2: 1}.get((op // 8) % 4, 8)
        if op % 8 == 1:
            return {"kind": "load", "size": size, "dst": dst,
                    "src": src, "off": off}
        if op % 8 == 2:
            return {"kind": "storeImm", "size": size,
                    "dst": dst, "off": off, "imm": imm}
        return {"kind": "storeReg", "size": size, "dst": dst,
                "src": src, "off": off}
    return {"kind": "unsupported", "op": op}


def instruction_starts(slots):
    """Indices of instruction starts; lddw consumes its second
    slot. Mirror of decodeSlotsFuel's walk."""
    starts, i = [], 0
    while i < len(slots):
        starts.append(i)
        i += 2 if slots[i][0] == 0x18 else 1
    return starts


def decode_slots(slots):
    """Decoded instructions at instruction starts, in order."""
    out = []
    for i in instruction_starts(slots):
        nxt = slots[i + 1] if i + 1 < len(slots) else b"\0" * 8
        out.append(decode_slot(slots[i], nxt))
    return out


def extract_slice(elf, length=SLICE_LENGTH):
    """Contiguous relocated-text slice from the entrypoint."""
    loaded = sbpf.load_program(elf)
    text = loaded["text"]
    entry = loaded["entry_pc"]
    slots = [text[pc * 8:pc * 8 + 8]
             for pc in range(entry, entry + length)]
    syscalls = {pc: name for pc, name in loaded["syscalls"].items()
                if entry <= pc < entry + length}
    decoded = decode_slots(slots)
    kinds = collections.Counter(d["kind"] for d in decoded)
    return {
        "entry_pc": entry,
        "length": length,
        "text_offset": loaded["text_offset"],
        "text_len": len(text),
        "image_len": len(loaded["image"]),
        "slots_hex": [s.hex() for s in slots],
        "syscalls": {str(pc): name
                     for pc, name in sorted(syscalls.items())},
        "instruction_starts": len(decoded),
        "decoded_kinds": dict(sorted(kinds.items())),
        "unsupported_starts": sum(
            1 for d in decoded if d["kind"] == "unsupported"),
        "decoded": decoded,
        "prefix": _prefix_expectation(entry, slots, decoded),
    }


def _prefix_expectation(entry, slots, decoded):
    """Expected state after the 4-step entrypoint prefix, or
    None if the entry shape is not the expected
    mov/mov/add/call. Derived from the decoded fields, never
    assumed: r2 = input base, r1 = stack top + add imm, the
    call pushes one frame and advances r10 by frame+gap."""
    if len(decoded) < 4:
        return None
    mov_r2, mov_r1, add_r1, call = decoded[:4]
    if not (mov_r2["kind"] == "alu" and mov_r2["code"] == 11
            and mov_r2["dst"] == 2 and mov_r2["src"] == 1
            and mov_r2["use_reg"]):
        return None
    if not (mov_r1["kind"] == "alu" and mov_r1["code"] == 11
            and mov_r1["dst"] == 1 and mov_r1["src"] == 10
            and mov_r1["use_reg"]):
        return None
    if not (add_r1["kind"] == "alu" and add_r1["code"] == 0
            and add_r1["dst"] == 1 and not add_r1["use_reg"]):
        return None
    if call["kind"] != "callImm":
        return None
    return {
        "steps": 4,
        "pc": entry + 3 + 1 + call["imm"],
        "r1_offset_from_stack_base":
            sbpf.STACK_FRAME + add_r1["imm"],
        "r2_is_input_base": True,
        "r10_offset_from_stack_base":
            sbpf.STACK_FRAME + sbpf.STACK_FRAME + sbpf.STACK_GAP,
        "call_depth": 1,
        "return_pc": entry + 4,
    }


def mutation_check(slots):
    """Single-byte decode mutants at every instruction start.

    Opcode mutants set the opcode byte to 0xD4 (endian, outside
    the subset): the checker predicate must reject every one.
    Immediate mutants flip the low immediate byte: counted by
    whether the decoded instruction changes, with unchanged
    broken down by kind (immediate is not a field of load /
    storeReg / exit, and is ignored for register-form ALU)."""
    starts = instruction_starts(slots)
    opcode_rejected = 0
    imm_changed = 0
    imm_unchanged_by_kind = collections.Counter()
    for i in starts:
        slot = slots[i]
        nxt = slots[i + 1] if i + 1 < len(slots) else b"\0" * 8
        original = decode_slot(slot, nxt)
        mutated = bytes([0xD4]) + slot[1:]
        if decode_slot(mutated, nxt)["kind"] == "unsupported":
            opcode_rejected += 1
        imm_mutated = slot[:4] + bytes([slot[4] ^ 1]) + slot[5:]
        if decode_slot(imm_mutated, nxt) != original:
            imm_changed += 1
        else:
            imm_unchanged_by_kind[original["kind"]] += 1
    return {
        "instruction_starts": len(starts),
        "opcode_mutants_to_0xd4_rejected": opcode_rejected,
        "imm_byte_flip_changed_decode": imm_changed,
        "imm_byte_flip_unchanged_by_kind":
            dict(sorted(imm_unchanged_by_kind.items())),
    }


def _lean_int(v):
    return f"({v})" if v < 0 else str(v)


def _lean_bool(v):
    return "true" if v else "false"


def lean_insn(d):
    """Lean Insn literal for a decoded instruction dict."""
    kind = d["kind"]
    if kind == "alu":
        return (f".alu {_lean_bool(d['wide'])} {d['code']} "
                f"{d['dst']} {d['src']} {_lean_int(d['imm'])} "
                f"{_lean_bool(d['use_reg'])}")
    if kind == "jump":
        return (f".jump {d['code']} {d['dst']} {d['src']} "
                f"{_lean_int(d['imm'])} {_lean_int(d['off'])} "
                f"{_lean_bool(d['use_reg'])}")
    if kind == "load":
        return (f".load {d['size']} {d['dst']} {d['src']} "
                f"{_lean_int(d['off'])}")
    if kind == "storeImm":
        return (f".storeImm {d['size']} {d['dst']} "
                f"{_lean_int(d['off'])} {_lean_int(d['imm'])}")
    if kind == "storeReg":
        return (f".storeReg {d['size']} {d['dst']} {d['src']} "
                f"{_lean_int(d['off'])}")
    if kind == "lddw":
        return f".lddw {d['dst']} {d['imm64']}"
    if kind == "callImm":
        return f".callImm {_lean_int(d['imm'])}"
    if kind == "callx":
        return f".callx {d['reg']}"
    if kind == "exit":
        return ".exit"
    return f".unsupported {d['op']}"


def lean_syscall(name):
    ctor = LEAN_SYSCALLS.get(name)
    if ctor is not None:
        return f".{ctor}"
    return f".unknown {sbpf.murmur3_32(name.encode())}"


def render_lean_fragment(slice_data):
    """Lean fragment appended to Sbpf.lean: slice bytes as
    literals plus kernel decide checks. Generated; the
    checked-in receipt carries the same bytes as hex and the
    test re-renders from it, so fragment and receipt cannot
    drift apart silently."""
    slots = [bytes.fromhex(h) for h in slice_data["slots_hex"]]
    entry = slice_data["entry_pc"]
    lines = [
        "",
        "-- Generated by proof/sbpf_slice.py from the pinned",
        "-- Memo ELF entrypoint slice; do not edit by hand.",
        "namespace MeridianSbpf",
        "",
        "def memoSliceSlots : List (List Nat) := [",
    ]
    for i in range(0, len(slots), 4):
        chunk = ", ".join(
            "[" + ", ".join(str(b) for b in slot) + "]"
            for slot in slots[i:i + 4])
        lines.append(f"  {chunk},")
    lines += ["]", "", "def memoSliceSyscalls : "
              "List (Nat \u00d7 Syscall) := ["]
    for pc, name in slice_data["syscalls"].items():
        lines.append(f"  ({pc}, {lean_syscall(name)}),")
    lines += [
        "]",
        "",
        "def memoSliceProg : Prog :=",
        f"  progOfSlice {entry} memoSliceSlots "
        f"memoSliceSyscalls {slice_data['text_offset']} "
        f"{slice_data['image_len']} {slice_data['text_len']}",
        "",
        "-- Every instruction start in the slice decodes to",
        "-- exactly the field-exact expected instruction.",
        "set_option maxRecDepth 8192 in",
        "example : decodeSlots memoSliceSlots = [",
    ]
    decoded = slice_data["decoded"]
    for i in range(0, len(decoded), 2):
        chunk = ", ".join(lean_insn(d) for d in decoded[i:i + 2])
        lines.append(f"  {chunk},")
    lines += [
        "] := by decide",
        "",
        "set_option maxRecDepth 8192 in",
        "example : allSupportedSlots memoSliceSlots = true "
        ":= by decide",
        "",
        f"example : memoSliceProg.insnAt {entry} = "
        f"some ({lean_insn(decoded[0])}) := by decide",
    ]
    log_pcs = [int(pc) for pc, name
               in slice_data["syscalls"].items()
               if name == "sol_log_"]
    if log_pcs:
        lines += [
            "",
            f"example : memoSliceProg.syscallAt {log_pcs[0]} "
            f"= some .log := by decide",
        ]
    prefix = slice_data.get("prefix")
    if prefix:
        call_pc = entry + 3
        lines += [
            "",
            f"example : memoSliceProg.syscallAt {call_pc} "
            f"= none := by decide",
            "",
            "private def sliceOutcome (o : Outcome) : "
            "Nat \u00d7 Nat \u00d7 Nat \u00d7 Nat \u00d7 Nat :=",
            "  match o with",
            "  | .running s => (s.pc, s.regs 1, s.regs 2, "
            "s.regs 10, s.stack.length)",
            "  | _ => (0, 0, 0, 0, 0)",
            "",
            "-- 4-step entrypoint prefix on the real bytes:",
            "-- mov r2, r1; mov r1, r10; add r1, imm; call.",
            "example : sliceOutcome (runFuel memoSliceProg "
            f"{prefix['steps']} {{ initState "
            f"{slice_data['image_len']} 0 (fun _ => 0) with "
            f"pc := {entry} }})",
            f"    = ({prefix['pc']}, stackBase + "
            f"{prefix['r1_offset_from_stack_base']}, "
            f"inputBase, stackBase + "
            f"{prefix['r10_offset_from_stack_base']}, "
            f"{prefix['call_depth']}) := by decide",
        ]
    lines += ["", "end MeridianSbpf", ""]
    return "\n".join(lines)


def _run_lean(src, timeout=600):
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Check.lean"
        path.write_text(src)
        run = subprocess.run([lean, str(path)],
                             capture_output=True, text=True,
                             timeout=timeout)
    return {"checked": True, "ok": run.returncode == 0,
            "stderr_tail": run.stderr[-500:]}


def kernel_check_slice(slice_data):
    """Kernel-check Sbpf.lean plus the generated slice
    fragment (decode equality, checker acceptance, entry and
    syscall lookups, 4-step prefix)."""
    src = (HERE / "Sbpf.lean").read_text()
    return _run_lean(src + render_lean_fragment(slice_data))


def axiom_audit(lean_file, namespace, names):
    """#print axioms footprint on a temp copy; standard Lean
    axioms only, no sorryAx."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False,
                "reason": "no Lean toolchain found"}
    src = Path(lean_file).read_text()
    prints = "\n".join(f"#print axioms {namespace}.{name}"
                       for name in names)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Axioms.lean"
        path.write_text(src + "\n" + prints + "\n")
        run = subprocess.run([lean, str(path)],
                             capture_output=True, text=True,
                             timeout=600)
    footprints = {}
    for match in re.finditer(
            r"'([\w.?]+)' depends on axioms: \[([^\]]*)\]",
            run.stdout):
        footprints[match.group(1).rsplit(".", 1)[-1]] = [
            a.strip() for a in match.group(2).split(",")
            if a.strip()]
    for match in re.finditer(
            r"'([\w.?]+)' does not depend on any axioms",
            run.stdout):
        footprints[match.group(1).rsplit(".", 1)[-1]] = []
    seen = set()
    for axioms in footprints.values():
        seen.update(axioms)
    return {
        "checked": run.returncode == 0
            and len(footprints) == len(names),
        "theorems": footprints,
        "axioms_seen": sorted(seen),
        "standard_only": seen <= STANDARD_AXIOMS,
    }


def build_receipt(elf=None):
    elf = elf if elf is not None else receipt_mod.fetch_elf(
        mb.MEMO_PROGRAM_ID)
    elf_sha = hashlib.sha256(elf).hexdigest()
    slice_data = extract_slice(elf)
    slots = [bytes.fromhex(h) for h in slice_data["slots_hex"]]
    mutations = mutation_check(slots)
    kernel = kernel_check_slice(slice_data)
    sbpf_axioms = axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", SBPF_AXIOM_THEOREMS)
    memo_axioms = axiom_audit(
        HERE / "Memo.lean", "MeridianMemo", MEMO_AXIOM_THEOREMS)
    proved = list(LEAN_THEOREMS) if (
        kernel.get("ok") and sbpf_axioms.get("standard_only")
        and memo_axioms.get("standard_only")) else []
    return {
        "kind": "memo-entrypoint-slice",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean", "proof/Memo.lean"],
        "slice": slice_data,
        "mutations": mutations,
        "kernel_check": kernel,
        "axiom_audit": {"sbpf": sbpf_axioms,
                        "memo": memo_axioms},
        "proved": proved,
        "proved_note": "proved is the Lean model plus "
                       "kernel-decided facts about the slice "
                       "bytes and 4-step prefix; whole-program "
                       "equivalence is not proved",
        "exercised": [
            f"Python decode mirror over the "
            f"{slice_data['length']}-slot entrypoint slice "
            f"(pc {slice_data['entry_pc']}.."
            f"{slice_data['entry_pc'] + slice_data['length'] - 1}"
            f"): {slice_data['instruction_starts']} instruction "
            f"starts, kinds {slice_data['decoded_kinds']}, "
            f"{slice_data['unsupported_starts']} unsupported; "
            f"kernel decide confirms the same decoded list "
            f"from the same bytes",
            f"single-byte mutants at instruction starts: "
            f"opcode-to-0xD4 rejected "
            f"{mutations['opcode_mutants_to_0xd4_rejected']}/"
            f"{mutations['instruction_starts']}, immediate-byte "
            f"flip changes decode "
            f"{mutations['imm_byte_flip_changed_decode']}/"
            f"{mutations['instruction_starts']} (unchanged by "
            f"kind "
            f"{mutations['imm_byte_flip_unchanged_by_kind']})",
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    s = receipt["slice"]
    m = receipt["mutations"]
    lines = [
        "# Memo entrypoint slice into the Lean sBPF model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), pinned ELF "
        f"sha256 `{receipt['elf_sha256']}`, pin match "
        f"{receipt['elf_pin_matches']}. Slice: {s['length']} "
        f"relocated .text slots from entrypoint pc "
        f"{s['entry_pc']}, {s['instruction_starts']} instruction "
        f"starts, kinds {s['decoded_kinds']}, "
        f"{s['unsupported_starts']} unsupported, syscalls in "
        f"slice {s['syscalls']}.",
        "",
        "## Proved (Lean model + kernel-decided slice facts)",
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
        description="Build the Memo entrypoint-slice receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(render_summary(receipt))
    s = receipt["slice"]
    print(f"proved {len(receipt['proved'])} theorem groups, "
          f"slice pc {s['entry_pc']}.."
          f"{s['entry_pc'] + s['length'] - 1}, "
          f"{s['instruction_starts']} starts, "
          f"unsupported {s['unsupported_starts']}, "
          f"kernel ok {receipt['kernel_check'].get('ok')}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and s["unsupported_starts"] == 0)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
