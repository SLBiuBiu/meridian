# Memo overlay checker completeness in the Lean model

Program: `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (Memo), pinned ELF sha256 `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`, pin match True. No new execution is kernel-decided in this leg; the checker is the one the chunk-boundary compaction decides use.

- overlay pairs: 110 (14 curated, 96 seeded generated with seed 20261226), 72 expected true, 38 expected false, kernel ok True.

## Proved (Lean model + kernel-decided facts)

- FTrieReduced / fTrieInsert_reduced / fTrieInsertBytes_reduced / fTrieOf_reduced: every overlay's byte-map trie is reduced (no node of two uncovered leaves, no covered leaf above depth zero), because insertion into a reduced trie stays reduced and never produces the uncovered leaf (semantics model)
- fTrieReduced_ext / fTrieReduced_eq_leaf_none_of_lookup_none: reduced tries at the same depth with the same lookups at every address below the depth bound are equal, even addresses reading the left child and odd the right at half the address; a reduced trie with all lookups uncovered is the uncovered leaf (semantics model)
- fOverlayEqBool_complete / fOverlayEqBool_iff: bounded overlays with the same byte map over every base memory and address pass the overlay check, so with iteration-10 soundness the check decides byte-map equality exactly for bounded overlays -- the completeness gap iteration 10 labelled is closed (semantics model)
- fOverlayEqBool_false_exists: a rejected check on bounded overlays proves some base memory and address read different bytes, so the flipped-byte boundary mutant iteration 10 kernel-decided false (its history and compact overlays bounded, as the accepted boundary check and the unchanged sizes/addresses give) is a proof that byte map differs from the history overlay's (semantics model)
- kernel decide over 110 overlay pairs (14 curated, 96 seeded generated; 72 expected true, 38 expected false): fOverlayEqBool of each pair equals the independent Python byte-map oracle's prediction (bounded both sides and byte maps equal), including equal-map pairs the checker refuses for a size/byte-length mismatch and an out-of-depth range (these pairs)

## Exercised

- generated differential: 96 seeded pairs (history vs compaction, one byte map chunked two ways, flipped-byte / dropped-run / added-covered-zero mutants) and 14 curated pairs, expected checks from the Python byte-map oracle, kernel-decided in batches of 16; oracle and kernel agree on all 110 pairs (72 true, 38 false)

## Unchecked / limits

- proved is the Lean semantics model: for bounded overlays fOverlayEqBool decides byte-map equality exactly (fOverlayEqBool_iff), so a rejection on bounded overlays proves the maps differ somewhere (fOverlayEqBool_false_exists); whole-program model-to-ELF equivalence for the Memo acceptance rule is not proved, and no new execution is kernel-decided in this leg -- nine kernel-decided inputs across the bridge legs agreeing exactly does not prove it for any other input
- completeness needs both boundedness hypotheses: the checker refuses a size/byte-length mismatch and an out-of-depth covered range even when the byte maps agree (both decided in the curated pairs), so for unbounded overlays a rejection proves nothing about the byte maps; no decided checkpoint overlay is unbounded, since an accepted check includes boundedness
- the generated differential is synthetic small overlays (seeded, at most a handful of entries over a 64-address window at region bases), kernel-decided against an independent Python byte-map oracle; it is a sanity check on the checker and the oracle, not the proof -- the theorem covers every bounded overlay, including checkpoint-size ones, and the iteration-10 boundary decides are unchanged
- byte-map equality here is over every base memory and address in the semantics model, with bytes reduced mod 256 as the scan and the trie both read them; it says nothing about whether the overlay itself is the right record of a real execution, which is what the chunk decides and the interpreter differential pin
- agreement with Agave is not claimed; compute-unit and heap limits, CPI and every input not run are unchecked

Not an audit. Whole-program model-to-ELF equivalence is not proved.
