# Receipt — SPL Single Pool

Program `SVSPxpvHdN29nkVg9rPapPNDddN5DipNLRUFhyjFThE`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487423824, second read at slot 487423942. Issued 2026-12-29T14:13:30Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 254256 bytes, ELF: True, sha256 `61e54dbb8071125877c44a3287c82477fbfa6c64a6df069ce2919e91f563fe28`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `cb4e0175acae327bb1603a4733719037e74a7e3bb80f28e0f4fff9c129bcfb30` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 195328 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 23444 instructions in 24416 slots, 59 distinct opcodes, mix {'alu': 9796, 'call': 1308, 'exit': 244, 'jump': 3161, 'lddw': 972, 'mem': 7963}, 1308 call sites to 1180 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 9 steps, halt `exit`, r0=0, modeled CU 8 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `Amumg2nhwV2m5zz3tRoVs2iABZUAi6a5PSTMwcFKSjkp`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `yYEEdERFh7AWP9x2wnaZpmCnsNxQRrH2pSexHRrnYuR`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- Verified-build record `5MqwHYcNMHmNYY4bMeEMAYnHNrrDN2kYgoUnwEbM22GP` data sha256 `65c7897e67765433cd1ff1faac75e83a63d0fec6399353c2008645c36569300c`: repo `https://github.com/solana-program/single-pool`, commit `f7670b19d94fe9aa7133bbebb45ec1cc90112c6d`, args `['--library-name', 'spl_single_pool']`, recorded deploy slot 408388782 vs deployed slot 462954258 (`recorded-before-deployment`). the verification record predates the current deployment; as recorded it does not cover these bytes.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (9 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record pinned: data sha256 65c7897e67765433cd1ff1faac75e83a63d0fec6399353c2008645c36569300c, repo https://github.com/solana-program/single-pool commit f7670b19d94fe9aa7133bbebb45ec1cc90112c6d, recorded deploy slot 408388782 vs deployed slot 462954258 (recorded-before-deployment); the verification record predates the current deployment; as recorded it does not cover these bytes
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
