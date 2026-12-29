# Receipt — Metaplex MPL-Hybrid

Program `MPL4o4wMzndgh8T1NVDxELQCj5UQfYTYEkabX3wNKtb`, read live over JSON-RPC (`https://api.mainnet-beta.solana.com`) at slot 487237368, second read at slot 487237469. Issued 2026-12-29T02:58:54Z. Schema `meridian-receipt/1`. Unsigned; re-verify against the chain instead of trusting this file:

```bash
python3 proof/receipt.py --verify <this-receipt.json>
```

## What was checked

- Loader: `upgradeable` (owner `BPFLoaderUpgradeab1e11111111111111111111111`), executable: True.
- Deployed bytes: 630752 bytes, ELF: True, sha256 `8bd62dd8f8bf665b12dd69cc0cd78eb608a931726fa6d2f4ab727006d47d4b49`.
- Tie: pinned on first read, second read verdict `match`.
- Upgrade authority: `bfQVv6niKVgEURYqQ1beJmiEQQN7MrvLRvk3mZGFubb`. Inventory keys: 1. Readiness grade: `exposed` (grade is about authority-key migration exposure, not safety).
- Attestation `2ecd9c7315d6cabdfd8046ea3b3769013d42b48b80983ec360237a3dfd0e2bee` binds program id, ELF hash, upgrade authority and statement hash; staleness at issue: `fresh`. layout_hash is null — no source or IDL was taken in.
- ELF sections: ?, .text, .rodata, .data.rel.ro, .dynamic, .dynsym, .dynstr, .rel.dyn, .shstrtab. .text is 566912 bytes.
- Opcode census (linear sweep, unreachable bytes counted): 68651 instructions in 70864 slots, 44 distinct opcodes, mix {'alu': 22085, 'call': 3308, 'exit': 404, 'jump': 8470, 'lddw': 2213, 'mem': 32171}, 3308 call sites to 2825 distinct immediates (listed raw in the JSON; not named).
- Interpreter run on zeroed input: 10 steps, halt `exit`, r0=1, modeled CU 10 (0 unpriced calls). Empty-input path only; not a validator run, not a real instruction.

## Canonical metadata pin

- idl: no canonical account at `Det2pSPdXEazbu9kgWGMtfkE1qSobtFRSmT9LLLtiWt1`; absence pinned, so one appearing stales this receipt.
- security: no canonical account at `E8h58K1aSfHzipPJhv1r2z6aWNamGWqy6S2wRc2Yf6Nd`; absence pinned, so one appearing stales this receipt.
- A metadata authority, mutable flag, or data hash change stales this receipt even when the ELF and upgrade authority do not move. Non-canonical third-party metadata is not read.

## Authority leg

- Classification: `off-curve PDA`. no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg.
- No verified-build record under the current upgrade authority at `BSxdf88f4tWLquWmEYnBQPtYazKAepX6Je47t9bsMw26`; absence pinned.
- Strings above are read from chain and pinned; they are not fetched or run, and no rebuild checks them against the deployed bytes.

## Exercised

- bytecode tie: deployed ELF hash pinned on first read, matched on second read
- upgrade-authority inventory read from the loader account
- attestation issued and checked fresh against the second read
- ELF sections parsed; .text opcode census by linear sweep
- one bounded interpreter run on zeroed input (10 steps, halt exit); empty-input path only
- upgrade authority classified off-curve PDA: no private key can sign for this authority; only a CPI from the deriving program can. Which program derives it, and any threshold, members or timelock behind it, are not read by this leg
- verified-build record: none under the current upgrade authority at BSxdf88f4tWLquWmEYnBQPtYazKAepX6Je47t9bsMw26; absence pinned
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
