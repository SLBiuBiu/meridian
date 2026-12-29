# Receipt — Metaplex Candy Guard (legacy, deprecated)

Program `Guard1JwRhJkVH6XZhzoYxeBVQe872VH6QggF4BWmS9g`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487403089, second read at slot 487403367. Issued 2026-12-29T12:59:15Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1279664 bytes, ELF: True, sha256 `a443344d1f2282fbfbeb114e8c876765e7775475a34d70faf36020ecac925a90`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `bfQVv6niKVgEURYqQ1beJmiEQQN7MrvLRvk3mZGFubb`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `d9c2cc0ade319195d5db0efab4816b7a33a74c0cc2974753cbba3bf6cd561a42` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 900776 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 109253 instructions in 112597 slots, 43 distinct opcodes, mix {'alu': 42786, 'call': 8632, 'exit': 707, 'jump': 12615, 'lddw': 3344, 'mem': 41169}, 8632 call sites to 7448 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 9 steps, halt `exit`, r0=0, modeled CU 9 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `6b6vaW8ZBzp8TcpNWoeEFpcjSoa8VJF1Q86Gdn8w8JcJ`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `AjbKvjPuZsSMWjzW98xSwnHo9byaxmXu4DoQBWjGFMCp`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `HSwaRdzePyv5NYf64nueszDLiFLqgpeXDBsLBv4wKmSM`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (9 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at HSwaRdzePyv5NYf64nueszDLiFLqgpeXDBsLBv4wKmSM; absence pinned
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
