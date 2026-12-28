# Receipt — Jupiter DCA (sunset)

Program `DCA265Vj8a9CEuX1eb1LWRnDT7uK6q1xMipnNyatn23M`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487031607, second read at slot 487031798. Issued 2026-12-28T14:36:59Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1043392 bytes, ELF: True, sha256 `c12b6714a1452a9240b23f05f31fb2b6bbd98aff52a21ba417755a1a98cf709a`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `526b5c3fac1810e481da952dc404438114543ac9e87c4a5bc2a3b14259ed3d57` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 636376 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 77343 instructions in 79547 slots, 45 distinct opcodes, mix {'alu': 32149, 'call': 6569, 'exit': 460, 'jump': 8458, 'lddw': 2204, 'mem': 27503}, 6569 call sites to 5882 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 9 steps, halt `exit`, r0=0, modeled CU 9 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `6kBYi4svHXvsXVyWhvSqm6xweqapYN6CHyoqYCDtEuxQ`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `5hVLNVmaGPZqa5UPTHr5tGcMqEZdhKzzwptMzgPdCKWF`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `9hgs6QztE2uW3uBLkxV3zvv7ppW13jxL7adUutq7JBFx`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (9 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 9hgs6QztE2uW3uBLkxV3zvv7ppW13jxL7adUutq7JBFx; absence pinned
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
