# Receipt — Metaplex Token Metadata

Program `metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486232524, second read at slot 486232653. Issued 2026-12-26T14:36:47Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True; upgrade authority is none, so the loader cannot replace these bytes.
- Deployed bytes: 793991 bytes, ELF: True, sha256 `31f0a627dba051a938de650464e55cc5397a4be0fd496929c1f9cf02fe5e9011`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `none`. Inventory keys: 0. Readiness grade: `partial` (grade is about authority-key migration exposure, not safety).
- Attestation `97335b2e65db6dc1dfc02fadc6194cd72b3ada64a5f5a694d13782906be682a1` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 628040 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 76037 instructions in 78505 slots, 43 distinct opcodes, mix {'alu': 27945, 'call': 6036, 'exit': 1225, 'jump': 9760, 'lddw': 2468, 'mem': 28603}, 6036 call sites to 5394 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 5 steps, halt `exit`, r0=0, modeled CU 5 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `8eHU5hsykVVHXThhWjGibSG4QSkLpsj7qTY7zV7zrhXo`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `CRYtXHn9F5fqxMENSdGxmvwTVQvx6wboVhRJgGjtW9E7`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `none`. no upgrade authority; the loader cannot replace these bytes.
- Verified-build leg `not-derivable`: no upgrade authority to derive the verification record address from; a whitelisted signer may exist and is not read, so absence is not claimed.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory: no upgrade authority on chain for this program
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (5 steps, halt exit); empty-input path only
- upgrade authority classified none: no upgrade authority; the loader cannot replace these bytes
- verified-build leg not-derivable: no upgrade authority to derive the verification record address from; a whitelisted signer may exist and is not read, so absence is not claimed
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
