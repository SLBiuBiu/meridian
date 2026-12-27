# Receipt — Tensor Marketplace

Program `TCMPhJdwDryooaGtiocG1u3xcYbRpiJzb283XfCZsDp`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486740090, second read at slot 486740961. Issued 2026-12-27T21:09:31Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 8000000 bytes, ELF: True, sha256 `f8b67c44f18d44a35695e20e41e200fe3d1282e335dc4c63674c34b1bcdb2a42`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `BsumKVhbu2uDUtabgUKPcA9apw2NAyyZuu52Z3aJRHkv`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `52951d85098c593eac62534ed63cc3fdec1caf7af2f7915dc70ff9b68d6841ff` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 1682456 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 204175 instructions in 210307 slots, 43 distinct opcodes, mix {'alu': 70871, 'call': 15860, 'exit': 971, 'jump': 21999, 'lddw': 6132, 'mem': 88342}, 15860 call sites to 14214 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 13 steps, halt `exit`, r0=0, modeled CU 12 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `4ztvkQiLW6sV3sa1YA3UavVLmURTDnP83F3hkwe1iip4`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `Ar5p16MNdowdDugCRNHZVRww4crcCEi1Kip65bpWUvJ7`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `9UG8Rnokn8uCFwEhm4mC1cmPZKSkR68mWdyDFGyQAyfL`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (13 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 9UG8Rnokn8uCFwEhm4mC1cmPZKSkR68mWdyDFGyQAyfL; absence pinned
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
