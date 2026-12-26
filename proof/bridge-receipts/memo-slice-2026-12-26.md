# Memo entrypoint slice into the Lean sBPF model

Program: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo), pinned ELF sha256 `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`, pin match True. Slice: 512 relocated .text slots from entrypoint pc 282, 502 instruction starts, kinds {'alu': 222, 'callImm': 69, 'exit': 30, 'jump': 61, 'lddw': 10, 'load': 71, 'storeReg': 39}, 0 unsupported, syscalls in slice {'399': 'sol_log_', '540': 'abort', '559': 'abort', '565': 'abort', '596': 'abort', '645': 'abort', '661': 'abort', '688': 'abort', '738': 'abort', '754': 'abort'}.

## Proved (Lean model + kernel-decided slice facts)

- decode_supported_iff / decodeSlot_supported_iff: decode classification is exact, an instruction is inside the subset exactly when its opcode byte is a supported opcode (semantics model)
- allSupportedSlots_sound: a slot list accepted by the slice checker has no unsupported instruction at any instruction start (semantics model)
- progOfSlice_insnAt: the slice program's instruction at basePc + i is the decode of slot i, lddw completed by slot i + 1 (semantics model)
- step_congr / runFuel_congr: programs agreeing on instruction and syscall at every visited pc, with equal image geometry, execute identically for any fuel (semantics model)
- memo_outcome_none_iff / memo_outcome_unsigned / memo_outcome_invalid_data / memo_outcome_cases: the error-kind outcome refines acceptance without changing the verdict, unsigned accounts report MissingRequiredSignature before data is looked at, invalid data past the signer check reports InvalidInstructionData, and the three outcomes are exhaustive (Memo model)
- kernel decide over the real entrypoint slice bytes: decodeSlots of the 512 relocated slots equals the field-exact expected instruction list, allSupportedSlots accepts, entry instruction and syscall lookups match, and the 4-step entrypoint prefix under progOfSlice lands on the internal-call target with r1/r2/r10 and one call frame as stated (these exact bytes, this prefix)

## Exercised

- Python decode mirror over the 512-slot entrypoint slice (pc 282..793): 502 instruction starts, kinds {'alu': 222, 'callImm': 69, 'exit': 30, 'jump': 61, 'lddw': 10, 'load': 71, 'storeReg': 39}, 0 unsupported; kernel decide confirms the same decoded list from the same bytes
- single-byte mutants at instruction starts: opcode-to-0xD4 rejected 502/502, immediate-byte flip changes decode 362/502 (unchanged by kind {'exit': 30, 'load': 71, 'storeReg': 39})

Mutations: opcode-to-0xD4 rejected 502/502; immediate-byte flip changes decode 362/502, unchanged by kind {'exit': 30, 'load': 71, 'storeReg': 39}.

## Unchecked / limits

- proved is the Lean semantics/Memo model plus kernel-decided facts about the 512-slot entrypoint slice bytes and its 4-step prefix; whole-program model-to-ELF equivalence for the Memo acceptance rule is not proved
- execution under the Lean semantics past the 4-step prefix is not kernel-checked here; runFuel_congr lifts slice execution to a full program only under its agreement/preservation hypotheses, whose instantiation for all inputs is exercised via interpreter traces, not proved
- the slice is contiguous from the entrypoint; pcs the program actually visits outside it (most of .text) are covered by the opcode census and three-way legs, not by this checker
- error-kind agreement between memoOutcome and the ELF is exercised on the three-way/curated/signer-matrix rows; the Lean theorems fix the model's boundary, they do not prove the ELF reports those kinds
- mutation counts are decode-level sensitivity of the checker on this slice, not branch mutants of the ELF and not evidence about deployed behavior
- agreement with Agave is not claimed; LiteSVM/interpreter agreement is the bridge receipt's three-way leg

Not an audit. Whole-program model-to-ELF equivalence is not proved.
