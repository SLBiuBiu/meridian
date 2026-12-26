# Receipt — SPL Token-2022

Program `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486208007, second read at slot 486208196. Issued 2026-12-26T13:09:01Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1382016 bytes, ELF: True, sha256 `15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `5b3ab5e44303f7f986bb442ef623e1d000c20ab2cc401baa58a93b996059f8ee` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 531640 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 64164 instructions in 66455 slots, 62 distinct opcodes, mix {'alu': 26406, 'call': 3224, 'exit': 511, 'jump': 11314, 'lddw': 2291, 'mem': 20418}, 3224 call sites to 2956 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 9 steps, halt `exit`, r0=0, modeled CU 9 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `8GHhnGA5PDsgJY7SgXmDXnRSbvteSQq4jDixpPGWR3qH`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `C9UwnNH3qsvRt6cCBuCkzRfwHV4z52PKMBAfARUbMsWp`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `6q6H47cif1dfAr7cHDn8pPZyrdVwPKtTJ28FjfnNbUb6` data sha256 `8ddeecd9a5dd2d0eb7a76e0d55a146946ae9c23b694d1060e6c35e8bd883cfa4`: repo `https://github.com/solana-program/token-2022`, commit `8867f751c0f69367ba03af4f85510b5611989491`, args `['--library-name', 'spl_token_2022']`, recorded deploy slot 427147035 vs deployed slot 460497271 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Behavior (LiteSVM, model-checked)

Method: deployed ELF loaded into LiteSVM (Solana runtime in-process, no consensus or mainnet state); fixed instruction sequence checked step by step against an independent state model predicting exact account bytes and success/failure. ELF sha256 `15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d` — the pinned bytes. 25/25 cases matched the model (outcome plus exact mint/src/dst account bytes after each step; a closed account is checked absent-or-zero-lamports). Keys are deterministic throwaways funded only inside LiteSVM. `--verify` re-checks bytes and authority only; reproduce behavior by re-issuing with `--behavior`.

- `initialize_mint` (InitializeMint2): ok, 1261 CU, match.
- `initialize_src` (InitializeAccount3): ok, 1523 CU, match.
- `initialize_dst` (InitializeAccount3): ok, 1523 CU, match.
- `mint_to_src` (MintTo): ok, 1281 CU, match.
- `transfer` (Transfer): ok, 1456 CU, match.
- `transfer_over_balance` (Transfer): failed (amount exceeds the source balance), 1189 CU, match.
- `mint_to_wrong_authority` (MintTo): failed (signer is not the mint authority), 1378 CU, match.
- `transfer_checked_wrong_decimals` (TransferChecked): failed (decimals argument does not match the mint), 1521 CU, match.
- `transfer_checked` (TransferChecked): ok, 1790 CU, match.
- `approve_delegate` (Approve): ok, 1121 CU, match.
- `transfer_by_delegate` (Transfer): ok, 1504 CU, match.
- `revoke_delegate` (Revoke): ok, 848 CU, match.
- `burn` (Burn): ok, 1384 CU, match.
- `freeze_by_wrong_authority` (FreezeAccount): failed (signer is not the freeze authority), 1274 CU, match.
- `freeze_src` (FreezeAccount): ok, 1156 CU, match.
- `transfer_from_frozen` (Transfer): failed (source account is frozen), 1184 CU, match.
- `thaw_src` (ThawAccount): ok, 1156 CU, match.
- `mint_to_overflow` (MintTo): failed (supply plus amount overflows u64), 1410 CU, match.
- `set_mint_authority` (SetAuthority): ok, 969 CU, match.
- `mint_to_old_authority` (MintTo): failed (authority moved; the old authority can no longer mint), 1377 CU, match.
- `mint_to_new_authority` (MintTo): ok, 1282 CU, match.
- `reinitialize_mint` (InitializeMint2): failed (mint is already initialized), 1200 CU, match.
- `close_nonempty_account` (CloseAccount): failed (account still holds a balance), 1054 CU, match.
- `transfer_all_back` (Transfer): ok, 1456 CU, match.
- `close_empty_account` (CloseAccount): ok, 1240 CU, match.
- Note: clearing a delegate (full delegated spend, then Revoke) zeroes the COption tag but leaves the delegate pubkey bytes in the account data; the model predicts that residue byte for byte
- Note: Token-2022 leg is base-instruction behavior sampled in LiteSVM; extensions are unchecked and this is not an audit
- Note: clearing a delegate zeroes the whole COption slot on Token-2022, where SPL Token leaves the stale pubkey bytes; the model predicts each program's residue byte for byte

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (9 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 8ddeecd9a5dd2d0eb7a76e0d55a146946ae9c23b694d1060e6c35e8bd883cfa4, repo https://github.com/solana-program/token-2022 commit 8867f751c0f69367ba03af4f85510b5611989491, recorded deploy slot 427147035 vs deployed slot 460497271 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
- canonical idl metadata: no account at the derived address; absence pinned
- canonical security metadata: no account at the derived address; absence pinned
- behavior: pinned ELF run in LiteSVM through 25 modeled instruction cases, 25 matched the model byte for byte (see behavior.cases)

## Unchecked

- Token-2022 extensions (transfer fees, transfer hooks, confidential transfers, immutable owner, mint close authority, permanent delegate, interest-bearing and other extension TLV state): base instructions only, sampled behavior, not an audit
- instructions outside the case list (SyncNative, GetAccountDataSize, InitializeImmutableOwner, multisig authority paths)
- amounts, decimals and account shapes outside the fixed case sequence; agreement is per case, not over all inputs
- CPI into or out of the program, and behavior under a validator (consensus, block production, mainnet state)
- whether the deployed bytes correspond to any source; the model is written from instruction formats and layouts, not from the program's source
- lamport movements beyond the closed account reaching zero (fees and rent are the runtime's, not modeled)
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
