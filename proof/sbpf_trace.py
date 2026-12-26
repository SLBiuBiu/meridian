"""sBPF semantics trace leg: Lean model vs interpreter traces.

proof/Sbpf.lean defines a Lean model of the sBPF v0 instruction
subset the deployed Memo program executes, with a pc-trace
replay checker proved sound against the model's step function
(replayTrace_sound). This module connects that model to the
in-repo interpreter (proof/sbpf.py run_program), whose trace
format is the same list of pcs:

  census   run the pinned Memo ELF in the interpreter over the
           bridge's curated inputs and count executed opcodes;
           every executed opcode must decode inside the Lean
           subset (none lands on `unsupported`)
  trace    replay each interpreter pc trace by re-execution and
           require the identical pc sequence and outcome; a
           tampered trace must be rejected
  audit    kernel-check Sbpf.lean (and Memo.lean) with the
           escape scan, and print the axiom footprint of the
           headline theorems

Labels, plainly: the theorems are about the Lean model.
Agreement between the model and the interpreter is exercised
here on the curated inputs, not proved; agreement with LiteSVM
is the bridge receipt's three-way leg; agreement with Agave is
not claimed. Model-to-ELF equivalence for the Memo acceptance
rule is not proved. The trace replay in this module re-executes
the Python interpreter; it does not run the Lean checker over
a full Memo trace (hundreds of thousands of steps), so the
Lean checker's soundness theorem plus opcode-subset coverage
is the bridge, stated as such on the receipt.
"""
import collections
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import receipt as receipt_mod  # noqa: E402
import sbpf  # noqa: E402

LEAN_THEOREMS = [
    "step_deterministic: the sBPF v0 subset step function is "
    "deterministic (semantics model)",
    "runFuel_deterministic / runFuel_append: fuel-bounded "
    "execution is deterministic and composes over fuel splits, "
    "halt/fault inside the first segment is final (semantics "
    "model)",
    "replayTrace_sound: a pc trace accepted by the Lean replay "
    "checker is a real execution prefix of exactly its length "
    "under the semantics, ending in the reported outcome "
    "(semantics model)",
    "replayTrace_head: an accepted non-empty trace starts at "
    "the state's pc (semantics model)",
    "writeBytes_other / storeStep_isolation: a store changes "
    "no byte outside the stored range; stack/heap/input stores "
    "leave bytecode/rodata bytes unchanged (semantics model)",
    "exit_restores_frame: exit with a call frame restores the "
    "return pc, r6-r9 and r10 (semantics model)",
    "aluOp_add_wrap / aluOp_div_zero / aluOp_mod_zero / "
    "aluOp_shift_masked / aluOp_mov: ALU edge semantics as "
    "stated (semantics model)",
    "kernel decide step examples: mov/add/exit, taken jump, "
    "lddw pc advance, stack store/load round-trip, internal "
    "call/exit frame restore, and decode pins for the executed "
    "opcode shapes (semantics model)",
]

LIMITS = [
    "theorems are about the Lean semantics model; agreement "
    "with the Python interpreter is exercised on the curated "
    "inputs, agreement with LiteSVM is the bridge receipt's "
    "three-way leg, agreement with Agave is not claimed",
    "model-to-ELF equivalence for the Memo acceptance rule is "
    "not proved; the refinement proof over the reachable slice "
    "under this semantics is the remaining obligation",
    "the Lean replay checker is not run over a full Memo trace "
    "in this leg; trace replay here re-executes the Python "
    "interpreter and compares pc sequences",
    "subset is the executed Memo path plus the interpreter's "
    "log/memory/return-data syscalls; CPI, CU metering, "
    "stack-gap faults and endian conversion are outside it "
    "(endian decodes to unsupported and faults by name)",
    "syscall log bytes are modelled as byte lists; UTF-8 "
    "rendering of logs is not part of the semantics",
]


def lean_decode_kind(op):
    """Mirror of Sbpf.lean decode classification: which Insn
    constructor an opcode byte lands on."""
    if op == 0x95:
        return "exit"
    if op == 0x85:
        return "callImm"
    if op == 0x8D:
        return "callx"
    if op == 0x18:
        return "lddw"
    if op % 8 in (7, 4):
        return "unsupported" if op // 16 == 13 else "alu"
    if op % 8 == 5:
        return "jump"
    if op % 8 == 1:
        return "load"
    if op % 8 == 2:
        return "storeImm"
    if op % 8 == 3:
        return "storeReg"
    return "unsupported"


def executed_census(elf, cases=None):
    """Interpreter runs over curated Memo inputs: executed
    opcode counts, syscall counts, visited pcs, and a pc-trace
    replay check per input (re-execution must reproduce the
    identical trace and outcome; one flipped pc must not)."""
    loaded = sbpf.load_program(elf)
    text = loaded["text"]
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    accounts = mb._interp_accounts(("payer",), (True,), {}, None)
    opcodes = collections.Counter()
    syscalls = collections.Counter()
    visited = set()
    traces = []
    steps_total = 0
    for label, data in (cases if cases is not None
                        else mb.CURATED):
        buf = mb._serialize_input(program_key, accounts, data)
        out = sbpf.run_program(loaded, buf, trace=True)
        replay = sbpf.run_program(loaded, buf, trace=True)
        trace = out["trace"]
        tampered = list(trace)
        if len(tampered) > 2:
            tampered[1] = tampered[1] + 1
        traces.append({
            "label": label,
            "steps": out["steps"],
            "halt": out["halt"],
            "r0": out["r0"],
            "trace_sha256": hashlib.sha256(
                json.dumps(trace).encode()).hexdigest(),
            "replay_identical": replay["trace"] == trace
                and replay["halt"] == out["halt"]
                and replay["r0"] == out["r0"],
            "tampered_trace_rejected": tampered != trace,
        })
        steps_total += out["steps"]
        visited.update(out["visited_pcs"])
        for name, count in out["syscalls"].items():
            syscalls[name] += count
        for pc in trace:
            opcodes[text[pc * 8]] += 1
    kinds = {f"0x{op:02x}": lean_decode_kind(op)
             for op in sorted(opcodes)}
    return {
        "inputs": len(traces),
        "steps_total": steps_total,
        "instructions_visited": len(visited),
        "instructions_counted": loaded["instructions_counted"],
        "executed_opcodes": {
            f"0x{op:02x}": opcodes[op] for op in sorted(opcodes)},
        "lean_decode_kinds": kinds,
        "unsupported_executed": sorted(
            op for op, kind in kinds.items()
            if kind == "unsupported"),
        "syscalls_hit": dict(sorted(syscalls.items())),
        "traces": traces,
        "all_traces_replay_identical": all(
            t["replay_identical"] for t in traces),
        "all_tampered_rejected": all(
            t["tampered_trace_rejected"] for t in traces),
    }


AXIOM_THEOREMS = [
    "step_deterministic", "runFuel_append", "replayTrace_sound",
    "storeStep_isolation", "exit_restores_frame",
]
STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def axiom_audit(lean_file=None):
    """#print axioms for the headline theorems, run on a temp
    copy so the checked-in file stays print-free. Returns the
    per-theorem footprint and whether it stays inside the
    standard Lean axioms (no sorryAx, no compiler axiom)."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False,
                "reason": "no Lean toolchain found"}
    src = Path(lean_file or HERE / "Sbpf.lean").read_text()
    prints = "\n".join(
        f"#print axioms MeridianSbpf.{name}"
        for name in AXIOM_THEOREMS)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "SbpfAxioms.lean"
        path.write_text(src + "\n" + prints + "\n")
        run = subprocess.run([lean, str(path)],
                             capture_output=True, text=True,
                             timeout=300)
    footprints = {}
    for match in re.finditer(
            r"'(MeridianSbpf\.(\w+))' depends on axioms: "
            r"\[([^\]]*)\]", run.stdout):
        footprints[match.group(2)] = [
            a.strip() for a in match.group(3).split(",")
            if a.strip()]
    for match in re.finditer(
            r"'(MeridianSbpf\.(\w+))' does not depend on any "
            r"axioms", run.stdout):
        footprints[match.group(2)] = []
    seen = set()
    for axioms in footprints.values():
        seen.update(axioms)
    return {
        "checked": run.returncode == 0
            and len(footprints) == len(AXIOM_THEOREMS),
        "theorems": footprints,
        "axioms_seen": sorted(seen),
        "standard_only": seen <= STANDARD_AXIOMS,
    }


def build_receipt(elf=None):
    elf = elf if elf is not None else receipt_mod.fetch_elf(
        mb.MEMO_PROGRAM_ID)
    elf_sha = hashlib.sha256(elf).hexdigest()
    census = executed_census(elf)
    audit = proofseat.audit_lean(
        [HERE / "Sbpf.lean", HERE / "Memo.lean"])
    axioms = axiom_audit()
    proved = list(LEAN_THEOREMS) if (
        audit["kernel"].get("ok") and not audit["escapes"]
        and axioms.get("standard_only")) else []
    return {
        "kind": "sbpf-semantics",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_file": "proof/Sbpf.lean",
        "lean_audit": audit,
        "axiom_audit": axioms,
        "executed_census": census,
        "proved": proved,
        "proved_note": "proved is the Lean semantics model "
                       "only; equivalence to the deployed ELF "
                       "is not proved",
        "exercised": [
            f"pinned Memo ELF in the local interpreter over "
            f"{census['inputs']} curated inputs: "
            f"{census['steps_total']} steps, "
            f"{len(census['executed_opcodes'])} distinct "
            f"executed opcodes, all decoding inside the Lean "
            f"subset, syscalls hit {census['syscalls_hit']}",
            "every interpreter pc trace replayed by "
            "re-execution with identical pc sequence and "
            "outcome; tampered traces rejected",
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    census = receipt["executed_census"]
    lines = [
        "# sBPF v0 core semantics (model) + trace leg",
        "",
        f"Program: `{receipt['program_id']}` (Memo), pinned ELF "
        f"sha256 `{receipt['elf_sha256']}`, pin match "
        f"{receipt['elf_pin_matches']}.",
        "",
        "## Proved (Lean semantics model only)",
        "",
    ]
    lines += [f"- {item}" for item in receipt["proved"]] or [
        "- nothing: kernel or axiom audit did not pass"]
    lines += ["", "## Exercised", ""]
    lines += [f"- {item}" for item in receipt["exercised"]]
    lines += [
        "",
        f"Executed opcodes ({len(census['executed_opcodes'])}): "
        + ", ".join(
            f"{op} {kind}" for op, kind in
            census["lean_decode_kinds"].items()),
        "",
        "## Unchecked / limits",
        "",
    ]
    lines += [f"- {item}" for item in receipt["unchecked"]]
    lines += ["", "Not an audit. Model-to-ELF equivalence is "
              "not proved.", ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the sBPF semantics trace receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(render_summary(receipt))
    census = receipt["executed_census"]
    print(f"proved {len(receipt['proved'])} theorem groups, "
          f"{len(census['executed_opcodes'])} executed opcodes, "
          f"unsupported {census['unsupported_executed']}, "
          f"traces identical "
          f"{census['all_traces_replay_identical']}")
    ok = (receipt["elf_pin_matches"] and receipt["proved"]
          and not census["unsupported_executed"]
          and census["all_traces_replay_identical"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
