# Memo signed valid/invalid traces in the Lean model

Program: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo), pinned ELF sha256 `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`, pin match True.

- signed-valid: data 6869, 14956 steps in 6 chunks, 2256 distinct pcs, ok True, error kind None, r0 0, logs ['Signed by 4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi', 'Memo (len 2): "hi"'], syscalls {'sol_log_': 2}.
- signed-invalid: data c080, 13921 steps in 6 chunks, 1957 distinct pcs, ok False, error kind InvalidInstructionData, r0 12884901888, logs ['Signed by 4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi', 'Invalid UTF-8, from byte 0'], syscalls {'sol_log_': 2}.

## Proved (Lean model + kernel-decided facts)

- fStep_abs / runFastTraceFuel_abs: the kernel-executable representation (paged text, register list, write overlay) steps, halts and traces exactly as the semantics model (step / runFuel / traceFuel on the abstracted program and state), for every program and state with an 11-register list whose presented instructions write only registers below 11 (semantics model)
- packTrace_inj / packTrace_append: traces of equal length with every pc below the packing base that pack to the same natural are the same trace, and packing concatenated traces composes, so the decided packed segment equalities, lengths and pc bounds together are exact pc-trace equality for each chunk and for the whole execution, not a digest (semantics model)
- runFuel_append / traceFuel_append_running: fuel segments compose, outcome and trace, across a still-running checkpoint state, so the decided chunks chain into the whole execution (semantics model)
- absState_fInitState / fInitState_regs_length: the fast entry state abstracts to the semantics entry state at the entry pc (semantics model)
- kernel decide over the signed-valid execution in 6 chunks of at most 2,500 steps: runFastTraceFuel of the paged whole text on the paged serialized input (one signer, memo "hi") ends each chunk in exactly the interpreter checkpoint state (registers, pc, call stack, write overlay, logs, return data) with the exact interpreter pc-trace segment, and the last chunk halts r0 = 0 with both sol_log_ byte lists and empty call stack; 14,956 steps in total (this input, this execution)
- kernel decide over the signed-invalid execution in 6 chunks of at most 2,500 steps: the same signer with memo bytes c0 80 ends each chunk in exactly the interpreter checkpoint state with the exact interpreter pc-trace segment, and the last chunk halts r0 = 3 << 32 (InvalidInstructionData) with both sol_log_ byte lists (including "Invalid UTF-8, from byte 0") and empty call stack; 13,921 steps in total (this input, this execution)

## Exercised

- interpreter differentials around the decided pair: signed-empty 14202 steps ok=True kind=None model-agrees=True; signed-valid-long 19481 steps ok=True kind=None model-agrees=True; signed-valid-multibyte 16234 steps ok=True kind=None model-agrees=True; two-signers-valid 27885 steps ok=True kind=None model-agrees=True; zero-accounts-valid 2036 steps ok=True kind=None model-agrees=True; zero-accounts-invalid 1001 steps ok=False kind=InvalidInstructionData model-agrees=True; unsigned-valid 565 steps ok=False kind=MissingRequiredSignature model-agrees=True
- the decided pair's serialized inputs differ only at the memo data offsets [10352, 10353]: same signer account, same length, valid vs invalid data is the only change
- destination-register bound over the whole decoded text: max dst by kind {'alu': 9, 'lddw': 8, 'load': 9} over 7024 instruction starts, bound holds True
- tamper mutants on each decided case's final chunk (packed trace segment + 1, halt r0 flipped 0 <-> 3 << 32) are rejected by the kernel decide: signed-valid/packed rejected=True, signed-valid/r0 rejected=True, signed-invalid/packed rejected=True, signed-invalid/r0 rejected=True

- tamper mutants on each decided case's final chunk (packed trace segment + 1, halt r0 flipped 0 <-> 3 << 32) are rejected by the kernel decide: signed-valid/packed rejected=True, signed-valid/r0 rejected=True, signed-invalid/packed rejected=True, signed-invalid/r0 rejected=True

## Unchecked / limits

- proved is the Lean semantics model plus kernel-decided facts about two complete signed executions (valid and invalid data, sol_log_ reached in both); whole-program model-to-ELF equivalence for the Memo acceptance rule is not proved, and two inputs agreeing exactly does not prove it for any other input
- each execution is decided in 2,500-step chunks because a single kernel decide over ~15,000 steps OOMs in both the packed and the fast representation (measured), and late chunks OOM on write-overlay scans unless the checkpoint overlay is compacted; every chunk decide pins the full end state, write overlay in history form included, to the next checkpoint, and the append theorems compose outcome and trace, but the checkpoints themselves are interpreter snapshots re-derived from the fixture in tests, and the compaction of the history overlay to coalesced byte runs between chunks is checked in Python over every written address, not proved in Lean
- the fast-layer simulation needs every presented instruction to write only registers below 11; that bound is checked in Python over the whole decoded text (field-exact decode mirror from the whole-text leg), not kernel-decided over the paged text
- that the paged natural literals are the pinned ELF / input bytes is not a Lean theorem: the paging is Python-side, re-derived from the checked-in fixture whose sha256 matches the pin (pages concatenate to the text/image/input bytes, asserted in tests), and cross-checked by the outcome and trace facts decided from the same literals
- the serialized inputs are the bridge fixture (one account, key 0x01 * 32, writable, signer true; data "hi" and c0 80), not validator transactions; LiteSVM/Agave agreement for signed valid/invalid memos is the signer-matrix and curated legs of the bridge receipts, not re-run here
- log byte lists are the UTF-8 encoding of the interpreter's log strings; both decided cases log pure ASCII, asserted in tests, so no replacement-character loss is hidden in that encoding here
- the differential ring (empty and longer memos, multibyte data, two signers, zero accounts, the unsigned flip) is interpreter-exercised only; those paths are not kernel-decided in this leg, and no abort syscall is reached on either decided path, so abort semantics remain a table lookup
- agreement with Agave is not claimed; compute-unit and heap limits, CPI and every input not run are unchecked

Not an audit. Whole-program model-to-ELF equivalence is not proved.
