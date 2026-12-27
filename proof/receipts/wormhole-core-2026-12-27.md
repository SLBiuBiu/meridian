# Receipt — Wormhole Core

Program `worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486637470, second read at slot 486637666. Issued 2026-12-27T14:55:27Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 973360 bytes, ELF: True, sha256 `a9ce97f30d37f905ee55c7e72d3777c9fc6c5108a501d9e790526a9ffb3a5af1`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `2rCAC1VKz5YP1jZTHcVfWDhHMs2iEruUaATdeZe5Fjk5`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `46af4a76f5ee2a680a64bdb88c808fa3df16a0cb61ce161d0fa5c93a35235b41` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 311816 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 37914 instructions in 38977 slots, 44 distinct opcodes, mix {'alu': 16169, 'call': 2898, 'exit': 357, 'jump': 4848, 'lddw': 1063, 'mem': 12579}, 2898 call sites to 2442 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 5 steps, halt `exit`, r0=0, modeled CU 4 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `AyzYvaMRqx9TqXTXuRpYg1uCj6CWAJETgQqQToZHJzfH`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `FJ9YJMFyXnYnwGoG6zWTrKC4Eftdqwj1DodCziWLavWx`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `44i5fAvMXfo3mfHJdrX5beZrRDVRfbbmZTL7BmpV59FB`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (5 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 44i5fAvMXfo3mfHJdrX5beZrRDVRfbbmZTL7BmpV59FB; absence pinned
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
