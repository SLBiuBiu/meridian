# Receipt — Kamino Vaults

Program `KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486959939, second read at slot 486961899. Issued 2026-12-28T10:28:10Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 10485715 bytes, ELF: True, sha256 `d5ed71c233c5886a469ca729c427b67a6ff9a1d4f6c60e384ba2eb68347757c4`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `GzFgdRJXmawPhGeBsyRCDLx4jAKPsvbUqoqitzppkzkW`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `69f3ceda85405386e9f45563f36b71aa2c89440b83cb85fda574cebfabdd077f` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .security.txt, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 1027816 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 123492 instructions in 128477 slots, 44 distinct opcodes, mix {'alu': 49615, 'call': 9328, 'exit': 882, 'jump': 15351, 'lddw': 4985, 'mem': 43331}, 9328 call sites to 7910 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 13 steps, halt `exit`, r0=0, modeled CU 12 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `CgrEfgTAhTCKQDYu2ezuWqthZ4AoTTKLNSDn1i4NPyqD`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `3kSf5QivjSmxKWcWa8k7qLoEsQZbDdDu9ZtEBG9RPPAx`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `9mG5r7bqDKies34joxsm8XB3nWQnJie9NxHEwR5BS2Xn` data sha256 `be553b4e771a2dd213069c90aeab7079be6d162adefe2ac5fefc0e76c35ebe29`: repo `https://github.com/Kamino-Finance/kvault`, commit `3b53fa0b9bd2f8ce52b9b7eeaa3025155edc7b1c`, args `['--library-name', 'kamino_vault']`, recorded deploy slot 456460695 vs deployed slot 461660004 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (13 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 be553b4e771a2dd213069c90aeab7079be6d162adefe2ac5fefc0e76c35ebe29, repo https://github.com/Kamino-Finance/kvault commit 3b53fa0b9bd2f8ce52b9b7eeaa3025155edc7b1c, recorded deploy slot 456460695 vs deployed slot 461660004 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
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
