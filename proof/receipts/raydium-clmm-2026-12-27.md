# Receipt — Raydium CLMM

Program `CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486498981, second read at slot 486499246. Issued 2026-12-27T06:37:21Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1700160 bytes, ELF: True, sha256 `e9ae00f7bdfa3b104595e68b3e328d108029e16af3ba4fb1f3968210178ffc5c`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `FytDrVzDybM1TwFQPGb8qaxZR7dBCzNeqT3vtQsceZQK`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `663bddaaf760eedd35f5a06594ac8382620cdcbaf9839e812ef25aa80f8f1be2` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 1389232 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 165264 instructions in 173654 slots, 61 distinct opcodes, mix {'alu': 53891, 'call': 8598, 'exit': 765, 'jump': 20683, 'lddw': 8390, 'mem': 72937}, 8598 call sites to 8263 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 13 steps, halt `exit`, r0=0, modeled CU 12 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: `4wQuz7ZDMMxihw8qwm6zt7fNzRNdEvHMAT1eyPHNhWri` data sha256 `ff611a2cea6ff4a71980b751ff5763c776346eeab3692e43f12ba5af4caf901d` (17530 bytes, utf8/zlib/none, direct), metadata authority `idLqqjj3SJmeTLobCXVdcb6RoigjfhsFYjMXan755Ej` — differs from the upgrade authority, mutable. Contents hashed, not parsed.
- security: no canonical account at `Ub6zS46UomMJZjEv7bJ4nGExNzJ6coCZRAXqQu9xDR4`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `Cg4X6jBRM4i94DM5sapMHXXYETpzW8g5Urfp16nAFDcH` data sha256 `fe9f66515d7f6ca32ef379e56f5c6ee8b539698910576516a4358d3458ad8f4c`: repo `https://github.com/raydium-io/raydium-clmm`, commit `a0c0c181dfc759a1012e8e6172cc56516c9d57bc`, args `['--library-name', 'raydium_clmm']`, recorded deploy slot 420523037 vs deployed slot 459932378 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (13 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 fe9f66515d7f6ca32ef379e56f5c6ee8b539698910576516a4358d3458ad8f4c, repo https://github.com/raydium-io/raydium-clmm commit a0c0c181dfc759a1012e8e6172cc56516c9d57bc, recorded deploy slot 420523037 vs deployed slot 459932378 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
- canonical idl metadata pinned: data sha256 ff611a2cea6ff4a71980b751ff5763c776346eeab3692e43f12ba5af4caf901d, metadata authority idLqqjj3SJmeTLobCXVdcb6RoigjfhsFYjMXan755Ej (differs from upgrade authority), mutable; contents hashed, not parsed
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
