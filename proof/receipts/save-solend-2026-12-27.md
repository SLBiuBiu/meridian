# Receipt — Save (Solend) Lending

Program `So1endDq2YkqhipRh3WViPa8hdiSpxWy6z3Z6tMCpAo`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486673262, second read at slot 486673483. Issued 2026-12-27T17:04:39Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1240288 bytes, ELF: True, sha256 `0faf8e6f00291481fb5390439b1f8c8e77c85a9fafac603996f210c135de84db`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `RY93CZYe5g6drtG7W9PmHRPzaBLZ1uwihTzayQTmJfh`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `d23efd370a8e77da72aedb1f1f253cee19f4c4c47ce9a3193f1869a7b1e7054b` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 513328 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 61994 instructions in 64166 slots, 44 distinct opcodes, mix {'alu': 23602, 'call': 4238, 'exit': 508, 'jump': 8234, 'lddw': 2172, 'mem': 23240}, 4238 call sites to 3457 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 10 steps, halt `exit`, r0=0, modeled CU 10 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `26q42qaAAoGNYYn4SrEdeZgsTYNjUCSNyrx94JJzdxXJ`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `BhErzbA5muZ7kceQAPXBniW4sWszYsFSUYJ4wSjt3HfB`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `on-curve keypair`. a private key can sign for this authority directly; hardware custody and key sharing are not readable from chain state.
- No verified-build record under the current upgrade authority at `7hVXa1fLGESR3DK6TiW6n4mMJqkddvp9wNqw6BrPS62W`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (10 steps, halt exit); empty-input path only
- upgrade authority classified on-curve keypair: a private key can sign for this authority directly; hardware custody and key sharing are not readable from chain state
- verified-build record: none under the current upgrade authority at 7hVXa1fLGESR3DK6TiW6n4mMJqkddvp9wNqw6BrPS62W; absence pinned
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
