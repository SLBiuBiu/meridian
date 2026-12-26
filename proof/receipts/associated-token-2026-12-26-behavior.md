# Receipt — Associated Token Account program

Program `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486224301, second read at slot 486224359. Issued 2026-12-26T14:06:44Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `immutable` (owner `BPFLoader2111111111111111111111111111111111`), executable: True; upgrade authority is none, so the loader cannot replace these bytes.
- Deployed bytes: 105032 bytes, ELF: True, sha256 `6804554e69fd3a58caa191dc4a58f4c67223d30ca28ab8987f39fc18d2f7374d`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `none`. Inventory keys: 0. Readiness grade: `partial` (grade is about authority-key migration exposure, not safety).
- Attestation `5e36eb7d313f5d0cd1e91d57fd1a9e8e57087fcec0152665a3999a961083207e` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 92056 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 11219 instructions in 11507 slots, 43 distinct opcodes, mix {'alu': 4760, 'call': 696, 'exit': 139, 'jump': 1673, 'lddw': 288, 'mem': 3663}, 696 call sites to 558 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 3 steps, halt `exit`, r0=0, modeled CU 3 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `BguSEP2dQbqTHxECKrtAr8NPV77Z3EXgS8tMreJG19ge`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `FRsEx44QToycCavdsXXLNvAY36AEoR3znu1NWDBnW8DG`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `none`. no upgrade authority; the loader cannot replace these bytes.
- Verified-build leg `not-derivable`: no upgrade authority to derive the verification record address from; a whitelisted signer may exist and is not read, so absence is not claimed.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Behavior (LiteSVM, model-checked)

Method: deployed ATA ELF loaded into LiteSVM (Solana runtime in-process, no consensus or mainnet state), CPIing into the pinned SPL Token ELF; fixed instruction sequence checked step by step against an independent model predicting exact account bytes, owners and success/failure. ELF sha256 `6804554e69fd3a58caa191dc4a58f4c67223d30ca28ab8987f39fc18d2f7374d` — the pinned bytes. 16/16 cases matched the model (outcome plus exact modeled account bytes after each step; a closed or absent account is checked absent-or-zero-lamports). Keys are deterministic throwaways funded only inside LiteSVM. `--verify` re-checks bytes and authority only; reproduce behavior by re-issuing with `--behavior`.

Dependency: CPI target (token account initialization) — program `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`, ELF sha256 `8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697` (proof/receipts/spl-token-2026-12-23.json program.bytecode_sha256; the leg refuses dependency bytes that do not hash to this pin).

- `create_idempotent_absent` (CreateIdempotent): ok, 14917 CU, match.
- `create_existing_refused` (Create): failed (account already exists), 4959 CU, match.
- `create_idempotent_existing_unchanged` (CreateIdempotent): ok, 5838 CU, match.
- `create_legacy_empty_existing_refused` (Create): failed (empty instruction data is Create, not idempotent), 4929 CU, match.
- `create_other_wallet` (CreateIdempotent): ok, 16518 CU, match.
- `wrong_wallet_for_ata_refused` (CreateIdempotent): failed (address does not derive from this wallet), 6558 CU, match.
- `wrong_mint_for_ata_refused` (CreateIdempotent): failed (address does not derive from this mint), 3459 CU, match.
- `create_second_mint` (CreateIdempotent): ok, 13417 CU, match.
- `wrong_token_program_refused` (CreateIdempotent): failed (token program account is not the token program the address derives from), 3459 CU, match.
- `bad_discriminator_refused` (CreateIdempotent): failed (unknown discriminator), 1743 CU, match.
- `trailing_data_refused` (CreateIdempotent): failed (instruction data longer than one byte), 1349 CU, match.
- `create_offcurve_wallet` (CreateIdempotent): ok, 13518 CU, match.
- `create_uninitialized_mint_refused` (CreateIdempotent): failed (mint account is not initialized), 5567 CU, match.
- `create_idempotent_prefunded` (CreateIdempotent): ok, 18099 CU, match.
- `create_idempotent_squatted_wrong_mint_refused` (CreateIdempotent): failed (existing account is bound to a different mint), 7447 CU, match.
- `unsigned_payer_refused` (CreateIdempotent): failed (payer did not sign), 8328 CU, match.
- Note: empty instruction data is Create, not CreateIdempotent, on the pinned bytes
- Note: the wallet never signs in these cases, including an off-curve PDA wallet; only the payer signs

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory: no upgrade authority on chain for this program
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (3 steps, halt exit); empty-input path only
- upgrade authority classified none: no upgrade authority; the loader cannot replace these bytes
- verified-build leg not-derivable: no upgrade authority to derive the verification record address from; a whitelisted signer may exist and is not read, so absence is not claimed
- canonical idl metadata: no account at the derived address; absence pinned
- canonical security metadata: no account at the derived address; absence pinned
- behavior: pinned ELF run in LiteSVM through 16 modeled instruction cases, 16 matched the model byte for byte (see behavior.cases)

## Unchecked

- RecoverNested and nested-ATA recovery
- the Token-2022 ATA path (extension-sized accounts, transfer-hook mints); this leg CPIs into SPL Token only
- wallets, mints and account shapes outside the fixed case sequence; agreement is per case, not over all inputs
- behavior under a validator (consensus, block production, mainnet state) and mainnet rent amounts
- whether the deployed bytes correspond to any source; the model is written from the instruction formats and layouts, not from the program's source
- fund-moving authority keys inside program state
- CPI targets and authority reach
- which program derives an off-curve authority, and any threshold, members or timelock behind it
- hardware custody or key sharing for an on-curve authority
- whether deployed bytes correspond to the recorded repo and commit (no rebuild is run)
- verification records under signers other than the current upgrade authority
- canonical metadata contents (hashed, not parsed, decompressed, or followed to a URL/external account) and non-canonical third-party metadata

## Not run

- layout intake (proof/layout.py): no source taken in; layout_hash is null, so this receipt binds bytes and authority only.
- fund-moving key inventory (proof/keys.py): needs an IDL or source account layout; neither was taken in.
- CPI authority reach (proof/cpireach.py): lexical source scan; no source taken in.
- IDL intake (proof/idl.py): canonical IDL metadata account is pinned by hash (see metadata); its contents are not parsed and no invariants were drafted, approved or modeled for this program.
- validator execution: LiteSVM ran the pinned ELF locally (see behavior); no validator consensus, block production or mainnet state was involved.

Proved: nothing in the proof sense. No invariants were drafted or modeled for this program; the behavior cases above are executed examples checked against a model, not a proof over all inputs, and the hash identifies bytes without connecting them to any source. This is not an audit.
