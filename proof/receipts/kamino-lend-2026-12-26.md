# Receipt — Kamino Lend

Program `KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486309300, second read at slot 486310900. Issued 2026-12-26T19:21:25Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 10485715 bytes, ELF: True, sha256 `c235324633af2f4e0eced4cc7cbe557716df61150de7625673b37c90b582981f`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `GzFgdRJXmawPhGeBsyRCDLx4jAKPsvbUqoqitzppkzkW`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `b0abce5858c4daee5f5b68430f7299707c8b17e802361d7c489e807e364478e8` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .security.txt, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 2224688 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 267484 instructions in 278086 slots, 44 distinct opcodes, mix {'alu': 101777, 'call': 19805, 'exit': 1414, 'jump': 29403, 'lddw': 10602, 'mem': 104483}, 19805 call sites to 17148 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 13 steps, halt `exit`, r0=0, modeled CU 12 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `7foczkk5NMzePs7cnpXnWbwSXNMw4n66MN2PFNB4kfdt`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `7cWHBYShQnxGGqym9n3xfj6Ee9uC2DEuhJ85JG4h3Qvg`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `6yibvdYm4a7ntYQR1p7chKAp79szEDRez353vQsMed9E` data sha256 `065db5f4b33389298245c4766a944eb3736d9b3039591cec543582b30581fd60`: repo `https://github.com/Kamino-Finance/klend`, commit `c3258aaab68c1820fb0e34cab33d0d5e09ebf118`, args `['--library-name', 'kamino_lending']`, recorded deploy slot 472935074 vs deployed slot 478596751 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (13 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 065db5f4b33389298245c4766a944eb3736d9b3039591cec543582b30581fd60, repo https://github.com/Kamino-Finance/klend commit c3258aaab68c1820fb0e34cab33d0d5e09ebf118, recorded deploy slot 472935074 vs deployed slot 478596751 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
- canonical idl metadata: no account at the derived address; absence pinned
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
