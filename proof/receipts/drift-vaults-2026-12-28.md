# Receipt — Drift Vaults

Program `vAuLTsyrvSfZRuRB3XgvkPwNGgYSs9YRYymVebLKoxR`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487006307, second read at slot 487006649. Issued 2026-12-28T13:06:28Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 2265120 bytes, ELF: True, sha256 `6d80f1b80cb175bdd25fe5611cdc1f1962a35453166f195d92b671d74eaf88aa`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `Ad21qwCb3C98M6UNqjGsZgR48549Spp7W1UWETV29cZ9`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `e6b579195d95e9cdf5951776670bd71c8565e4fc0d62f9997e6160f7dfb5e5e7` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 1637176 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 197304 instructions in 204647 slots, 44 distinct opcodes, mix {'alu': 75289, 'call': 13147, 'exit': 1025, 'jump': 23501, 'lddw': 7343, 'mem': 76999}, 13147 call sites to 11170 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 38 steps, halt `exit`, r0=0, modeled CU 34 (4 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `EQsd5q4YezSxcQQtXE5h4JUaG34E2DhjnpXXxyDFp1WF`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `6SHpnf3NMLNNmRu7uRaWbD14CVPBkpoYGQ7qTqNVE5nJ`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `6gSE8GNpx3YR75mVjmDXRSPtS8iyKjwtLWLMY7EYp827` data sha256 `5f654a04a760b25da4b7de127e4ba2a8b9efd5002f94fb2c7d5e181e71748ecb`: repo `https://github.com/drift-labs/drift-vaults/`, commit `476fc3254f52bedec71b404b338aac2c9be6825a`, args `['--library-name', 'drift_vaults']`, recorded deploy slot 405430173 vs deployed slot 410041556 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (38 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 5f654a04a760b25da4b7de127e4ba2a8b9efd5002f94fb2c7d5e181e71748ecb, repo https://github.com/drift-labs/drift-vaults/ commit 476fc3254f52bedec71b404b338aac2c9be6825a, recorded deploy slot 405430173 vs deployed slot 410041556 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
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
