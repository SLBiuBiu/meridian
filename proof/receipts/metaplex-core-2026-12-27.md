# Receipt — Metaplex Core

Program `CoREENxT6tW1HoK8ypY1SxRMZTcVPm7R94rH4PZNhX7d`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486855949, second read at slot 486856169. Issued 2026-12-28T04:03:32Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 848320 bytes, ELF: True, sha256 `51d41542456639a01820c747e72b9d3b4ca258930a5bbb7e78db0cda133dc209`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `bfQVv6niKVgEURYqQ1beJmiEQQN7MrvLRvk3mZGFubb`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `320130b0bb32b46d71ca5af9371716213a20dc6ecb755fc0a2bbdf2df4eeee67` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 731872 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 86957 instructions in 91484 slots, 59 distinct opcodes, mix {'alu': 33460, 'call': 3650, 'exit': 537, 'jump': 13773, 'lddw': 4527, 'mem': 31010}, 3650 call sites to 3339 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 34 steps, halt `exit`, r0=0, modeled CU 27 (7 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `E7NMAm1MrGz3d5uYnfZYA2tHiU3au8QNXznTKK8ZNeDW`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `9uEct27vQ3Y9jxPB55PJ9cJH8EvSKjEUkE3yVhF33qsg`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `7xjB85tYXQjFpKjV1SGWeDTfiwjThSbok2JrFvSVdQrA` data sha256 `bac1db5a32d52b7c4cfb33805b129f035574898a95e26e69304371636763eaad`: repo `https://github.com/metaplex-foundation/security-mpl-core.git`, commit `2cdd81bc43d2b619abc0a0450299e1232e36e310`, args `['--mount-path', '.', '--library-name', 'mpl_core_program', '--base-image', 'solanafoundation/solana-verifiable-build@sha256:f6b78c98ddb1774af9cf1b5ca00ccff4dac002eded106b4d44560c2c6be4188d', '--', '--package', 'mpl-core-program']`, recorded deploy slot 454236352 vs deployed slot 455005931 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (34 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 bac1db5a32d52b7c4cfb33805b129f035574898a95e26e69304371636763eaad, repo https://github.com/metaplex-foundation/security-mpl-core.git commit 2cdd81bc43d2b619abc0a0450299e1232e36e310, recorded deploy slot 454236352 vs deployed slot 455005931 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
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
