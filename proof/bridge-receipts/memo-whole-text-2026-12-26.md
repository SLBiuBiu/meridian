# Memo whole text + unsigned trace in the Lean model

Program: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo), pinned ELF sha256 `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`, pin match True. Whole text: 7233 relocated slots from pc 0, entrypoint pc 282, 7024 instruction starts, kinds {'alu': 3036, 'callImm': 544, 'callx': 37, 'exit': 222, 'jump': 886, 'lddw': 209, 'load': 1110, 'storeReg': 980}, 0 unsupported, syscalls {'abort': 67, 'sol_log_': 5} over 72 call sites. Unsigned case: 565 steps, 493 distinct pcs, error kind MissingRequiredSignature, logs [].

## Proved (Lean model + kernel-decided facts)

- traceFuel_length_le / replayTrace_traceFuel: the pc trace the Lean semantics generates replays to exactly the fuel-bounded outcome, so generated trace, replay checker and runFuel are one convention (semantics model)
- progOfPacked_insnAt / progOfPacked_insnAt_none / progOfPacked_syscallAt: the packed whole-text program's instruction at pc is the decode of the packed slot there, there is no instruction at or past the slot count, and syscall lookup is the relocation table (semantics model)
- allSupportedPacked_sound / decodePackedFuel_length_le / kindCounts_length / packedCensus_fst / packedCensus_length / packedCensus_kinds: an accepted packed text has no unsupported instruction at any instruction start, the decode walk is fuel-bounded, the kind census has ten entries, and the one-pass census projections are the all-supported flag, decoded length and kind counts (semantics model)
- packedSlot_length / packedMem_image / packedMem_input / packedMem_zero: packed slots are 8 bytes and packed initial memory reads image bytes at programBase, input bytes at inputBase and zero elsewhere (semantics model)
- kernel decide over the packed pinned Memo text: packedCensus accepts all 7,233 slots as supported, with 7,024 instruction starts and the stated per-kind census, entry instruction, end-of-text and syscall lookups match (these exact bytes)
- kernel decide over the unsigned-account execution: traceFuel of the packed program on the packed serialized input equals the interpreter's 565-pc trace exactly, replayTrace of that trace halts with r0 = 8 << 32 (MissingRequiredSignature), the interpreter's final registers, no logs and an empty call stack, and the same trace with pc 100 flipped is rejected by replay (this input, this execution)
- kernel decide on mutants: the entrypoint slot with its opcode byte set to 0xD4 decodes unsupported, and the entrypoint call with its immediate raised by one faults unmappedRead 0 8 at the interpreter's fault pc within 6 steps (these mutant bytes)

## Exercised

- Python field-exact decode over all 7233 relocated .text slots: 7024 instruction starts, kinds {'alu': 3036, 'callImm': 544, 'callx': 37, 'exit': 222, 'jump': 886, 'lddw': 209, 'load': 1110, 'storeReg': 980}, 0 unsupported, decoded sha256 ea2f58fbf6a6b161ada068ea5e6b99660f875578c39172e528b18f9fa3c8be33; kernel decide confirms all-supported, length and kind census from the packed bytes
- single-byte mutants at every instruction start: opcode-to-0xD4 rejected 7024/7024, immediate-byte flip changes decode 4712/7024 (unchanged by kind {'exit': 222, 'load': 1110, 'storeReg': 980})
- interpreter unsigned case: 565 steps, 493 distinct pcs, halt exit, error kind MissingRequiredSignature, model agrees True; kernel decide confirms the Lean trace, replay outcome and one flipped-pc rejection
- differentials: signer-flag flip accepts in the interpreter (the one differing serialized byte is recorded), unsigned invalid/empty data keeps MissingRequiredSignature with an unchanged trace, entrypoint-call immediate +1 faults, entrypoint opcode 0xD4 faults outside the subset

Mutations: opcode-to-0xD4 rejected 7024/7024; immediate-byte flip changes decode 4712/7024, unchanged by kind {'exit': 222, 'load': 1110, 'storeReg': 980}.

## Unchecked / limits

- proved is the Lean semantics model plus kernel-decided facts about the packed whole text and one complete 565-step unsigned-account execution; whole-program model-to-ELF equivalence for the Memo acceptance rule is not proved
- only the unsigned path is kernel-executed: the signer, valid-data and invalid-data paths (thousands of steps, sol_log_ reached) are exercised against the interpreter and LiteSVM in the bridge receipts, not kernel-decided here; no syscall is reached on the unsigned path, so syscall semantics are checked only as table lookups in this leg
- whole-text field-exact decode is the Python mirror (hash-pinned in the receipt); the kernel decides all-supported, decoded length and kind census over the whole text, and field-exact decode for the 512-slot entrypoint slice in the slice receipt
- that the packed natural literals are the pinned ELF / input bytes is not a Lean theorem: the packing is Python-side, re-derived from the checked-in fixture whose sha256 matches the pin, and cross-checked by the census, entry, syscall and trace facts decided from the same literals
- the serialized input is the bridge fixture (one unsigned account, key 0x01 * 32, writable, memo "hi"), not a validator transaction; LiteSVM/Agave agreement for unsigned accounts is the signer-matrix leg of the bridge receipt, not re-run here
- mutants are decode mutants over the whole text, one kernel-rejected trace flip, one kernel-decided call-immediate mutant and interpreter signer/data differentials; they are sensitivity checks, not branch mutants of the deployed program, and the endian opcode mutant is outside the modelled subset (the interpreter faults it as endian-width, the model as unsupported)
- agreement with Agave is not claimed; compute-unit and heap limits, CPI and every input not run are unchecked

Not an audit. Whole-program model-to-ELF equivalence is not proved.
