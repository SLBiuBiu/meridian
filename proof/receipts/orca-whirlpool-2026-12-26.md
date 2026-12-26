# Receipt — Orca Whirlpool

Program `whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486264068, second read at slot 486265452. Issued 2026-12-26T16:37:11Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 10485715 bytes, ELF: True, sha256 `c422b22f3eefe86dd55878a4f505b9c68c26e241dc96af1573ca032b24b8ee3f`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `GwH3Hiv5mACLX3ufTw1pFsrhSPon5tdw252DBs4Rx4PV`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `872bab57aedc6ac7311febc3b433bc4013afa22cf7e3fd9537fd556fab761bb4` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 1391544 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 168395 instructions in 173943 slots, 55 distinct opcodes, mix {'alu': 55483, 'call': 8726, 'exit': 883, 'jump': 20499, 'lddw': 5548, 'mem': 77256}, 8726 call sites to 8347 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 14 steps, halt `exit`, r0=0, modeled CU 13 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: `9fQgUeE2BpGXLHopvZhDKTskXV2druezgX6hpmscbya5` data sha256 `5f0e8500b0da60aa79648855580a3c563cc1cf82428f3fb54dc8ef44928dddd2` (8359 bytes, utf8/zlib/none, direct), metadata authority `none` — differs from the upgrade authority, mutable. Contents hashed, not parsed.
- security: no canonical account at `4iHcXBa73QkBf3ce3B2bfn7rYUhzabPgNvPfb4YbZAnW`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `HREJ4pq1hBKCYcdeBFcGVVncsTRqHP6Sj3rQcHHavg64` data sha256 `3171861102442bb5b4a07c9a303e3d41b8e88ddc22a0cd1a4a8ed2fbe7411c69`: repo `https://github.com/orca-so/whirlpools`, commit `e5f089bc5c49b01f5c8abb43c78457ab6c440568`, args `['--library-name', 'whirlpool', '--', '--features=mainnet']`, recorded deploy slot 395191896 vs deployed slot 457152296 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (14 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 3171861102442bb5b4a07c9a303e3d41b8e88ddc22a0cd1a4a8ed2fbe7411c69, repo https://github.com/orca-so/whirlpools commit e5f089bc5c49b01f5c8abb43c78457ab6c440568, recorded deploy slot 395191896 vs deployed slot 457152296 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
- canonical idl metadata pinned: data sha256 5f0e8500b0da60aa79648855580a3c563cc1cf82428f3fb54dc8ef44928dddd2, metadata authority none (differs from upgrade authority), mutable; contents hashed, not parsed
- canonical security metadata: no account at the derived address; absence pinned

## Unchecked

- program behavior on any real instruction
- whether deployed bytes correspond to any source
- fund-moving authority keys inside program state
- account layouts (no source or IDL taken in)
- CPI targets and authority reach
- validator execution and runtime CU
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
- validator execution: not run for this receipt; the local validator leg (proof/test_validator.py) deploys and executes the settlement program locally, it does not execute this mainnet program.

Proved: nothing. No invariants were drafted or modeled for this program, and the hash identifies bytes without connecting them to any source or model. This is not an audit.
