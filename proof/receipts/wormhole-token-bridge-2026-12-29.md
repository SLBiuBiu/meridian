# Receipt — Wormhole Token Bridge

Program `wormDTUJ6AWPNvk59vGQbDvGJmqbDTdgWgAqcLBCgUb`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487313679, second read at slot 487313846. Issued 2026-12-29T07:34:20Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 1198528 bytes, ELF: True, sha256 `0eee4584fb7b8d2cb8718cc87b060843a5fe5c9a44899776ee7ded9d52c644a4`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `DHyAcRbFpRWTkcsAsfwQpbABXvtjs6bQ1dq5ScNhRDoQ`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `aa29da2293fc93046277eeb6f9e4b1e4661b5912c8223f3b8ad9c44f12094b35` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 472504 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 57701 instructions in 59063 slots, 45 distinct opcodes, mix {'alu': 23823, 'call': 4825, 'exit': 466, 'jump': 7152, 'lddw': 1362, 'mem': 20073}, 4825 call sites to 4189 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 5 steps, halt `exit`, r0=0, modeled CU 4 (1 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `4mWDJM3QyELS6ibXSf3WC9zY4qzPCoToYHP2MWrYEoGn`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `8Pre42anVEJ5WDGMMibbVYHiinmr9WjWtHYMDv9gFcmm`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `2B7Wp3BdqcE54goUiVXz88HS77yBLBMquD9Tc5tSDyfn`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (5 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 2B7Wp3BdqcE54goUiVXz88HS77yBLBMquD9Tc5tSDyfn; absence pinned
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
