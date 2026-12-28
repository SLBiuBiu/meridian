# Receipt — Raydium LaunchLab

Program `LanMV9sAd7wArD4vJFi2qDdfnVhFxYSUg6eADduJ3uj`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486930299, second read at slot 486930458. Issued 2026-12-28T08:30:55Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 999240 bytes, ELF: True, sha256 `2411580d371c1e4945d030907dc78ac512682d855be99456267767b2b4ca40d4`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `FytDrVzDybM1TwFQPGb8qaxZR7dBCzNeqT3vtQsceZQK`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `a953f5f6e459432c85a161235a0940d0a50d8260dff82660e23defade120714b` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .rodata, .text, .shstrtab. .text is 966976 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 114391 instructions in 120872 slots, 59 distinct opcodes, mix {'alu': 36483, 'call': 6844, 'exit': 667, 'jump': 15116, 'lddw': 6481, 'mem': 48800}, 6844 call sites to 6568 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 10 steps, halt `exit`, r0=0, modeled CU 10 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: `9VQi55u948cj5z2PYq97jceWs62zFkbbrsP38pS567Ww` data sha256 `6ad601d97c17a33722389961473ad51020af65e970169ffedc256e8dc7679af9` (14601 bytes, utf8/zlib/none, direct), metadata authority `idLqqjj3SJmeTLobCXVdcb6RoigjfhsFYjMXan755Ej` — differs from the upgrade authority, mutable. Contents hashed, not parsed.
- security: no canonical account at `BBHJp3VXYyGc3QsRhDqSCLL6B6tcFk6UCo85Ny7oSdVc`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `7hMtduUUqaV17ggqkhovPDhf8bq5QMB6mqeHctye1EyA`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (10 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 7hMtduUUqaV17ggqkhovPDhf8bq5QMB6mqeHctye1EyA; absence pinned
- canonical idl metadata pinned: data sha256 6ad601d97c17a33722389961473ad51020af65e970169ffedc256e8dc7679af9, metadata authority idLqqjj3SJmeTLobCXVdcb6RoigjfhsFYjMXan755Ej (differs from upgrade authority), mutable; contents hashed, not parsed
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
