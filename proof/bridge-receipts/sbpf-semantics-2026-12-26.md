# sBPF v0 core semantics (model) + trace leg

Program: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo), pinned ELF sha256 `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`, pin match True.

## Proved (Lean semantics model only)

- step_deterministic: the sBPF v0 subset step function is deterministic (semantics model)
- runFuel_deterministic / runFuel_append: fuel-bounded execution is deterministic and composes over fuel splits, halt/fault inside the first segment is final (semantics model)
- replayTrace_sound: a pc trace accepted by the Lean replay checker is a real execution prefix of exactly its length under the semantics, ending in the reported outcome (semantics model)
- replayTrace_head: an accepted non-empty trace starts at the state's pc (semantics model)
- writeBytes_other / storeStep_isolation: a store changes no byte outside the stored range; stack/heap/input stores leave bytecode/rodata bytes unchanged (semantics model)
- exit_restores_frame: exit with a call frame restores the return pc, r6-r9 and r10 (semantics model)
- aluOp_add_wrap / aluOp_div_zero / aluOp_mod_zero / aluOp_shift_masked / aluOp_mov: ALU edge semantics as stated (semantics model)
- kernel decide step examples: mov/add/exit, taken jump, lddw pc advance, stack store/load round-trip, internal call/exit frame restore, and decode pins for the executed opcode shapes (semantics model)

## Exercised

- pinned Memo ELF in the local interpreter over 23 curated inputs: 570612 steps, 42 distinct executed opcodes, all decoding inside the Lean subset, syscalls hit {'sol_log_': 46}
- every interpreter pc trace replayed by re-execution with identical pc sequence and outcome; tampered traces rejected

Executed opcodes (42): 0x05 jump, 0x07 alu, 0x0f alu, 0x15 jump, 0x18 lddw, 0x1d jump, 0x1f alu, 0x25 jump, 0x27 alu, 0x2d jump, 0x2f alu, 0x37 alu, 0x3d jump, 0x47 alu, 0x4f alu, 0x55 jump, 0x57 alu, 0x5d jump, 0x5f alu, 0x61 load, 0x63 storeReg, 0x65 jump, 0x67 alu, 0x69 load, 0x6b storeReg, 0x6d jump, 0x6f alu, 0x71 load, 0x73 storeReg, 0x77 alu, 0x79 load, 0x7b storeReg, 0x7d jump, 0x7f alu, 0x85 callImm, 0x87 alu, 0x8d callx, 0x95 exit, 0xa7 alu, 0xb7 alu, 0xbf alu, 0xc7 alu

## Unchecked / limits

- theorems are about the Lean semantics model; agreement with the Python interpreter is exercised on the curated inputs, agreement with LiteSVM is the bridge receipt's three-way leg, agreement with Agave is not claimed
- model-to-ELF equivalence for the Memo acceptance rule is not proved; the refinement proof over the reachable slice under this semantics is the remaining obligation
- the Lean replay checker is not run over a full Memo trace in this leg; trace replay here re-executes the Python interpreter and compares pc sequences
- subset is the executed Memo path plus the interpreter's log/memory/return-data syscalls; CPI, CU metering, stack-gap faults and endian conversion are outside it (endian decodes to unsupported and faults by name)
- syscall log bytes are modelled as byte lists; UTF-8 rendering of logs is not part of the semantics

Not an audit. Model-to-ELF equivalence is not proved.
