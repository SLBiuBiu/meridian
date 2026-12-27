# Receipt — Jito Tip Distribution

Program `4R3gSG8BpU4t19KYj8CfnbtRpnT8gtk4dvTHxVRwc2r7`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 486523982, second read at slot 486524082. Issued 2026-12-27T08:06:27Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 403560 bytes, ELF: True, sha256 `2edbcd21a420fa19881e38770430adf6548023e23d1b5137dc7ba126cdfc7e49`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `4ivLcnNLhe4cKdpV9b4jyEmxgbYWFgktHcTyyBvYavsD`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `b1785b24925a941b2894537e2d2b60eda07345c556e2d8da4dc0d4d7b8a90418` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .rodata, .text, .shstrtab. .text is 378296 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 44422 instructions in 47287 slots, 59 distinct opcodes, mix {'alu': 16065, 'call': 2601, 'exit': 373, 'jump': 6599, 'lddw': 2865, 'mem': 15919}, 2601 call sites to 2495 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 27 steps, halt `exit`, r0=0, modeled CU 25 (2 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `3n29tuM5qPBG81LXnDQkjSHsHLU4aBjwzS9ibdacyuBw`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `FAvm2n7LxMxr7XBqaYqKcZXGDdcWYhDEcjLpsjCiF4SM`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `7BXzHFkbgiEFePuq8RZG6Cmerwc2w2WCDDRv8ZLa5bC9`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (27 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at 7BXzHFkbgiEFePuq8RZG6Cmerwc2w2WCDDRv8ZLa5bC9; absence pinned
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
