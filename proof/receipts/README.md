# Receipts

One JSON receipt plus one generated Markdown summary per real
deployed program run through the pipeline in `proof/receipt.py`
(bytecode tie, upgrade-authority inventory, attestation staleness,
ELF section parse, opcode census, one bounded zeroed-input
interpreter run). Where a behavior model exists
(`proof/behavior.py`), `--behavior` also runs the pinned ELF in
LiteSVM through a fixed sequence of real instructions, each step
checked against the model's predicted account bytes and
success/failure; the cases and their limits are in the receipt.
Receipts also classify the upgrade authority (none / on-curve
keypair / off-curve PDA) and pin any verified-build record
under it, comparing its recorded deploy slot to the current
deployment; a record from before the current deployment does
not cover the current bytes. Receipts take in no source and no IDL, so layout, fund-moving key
inventory, CPI reach and IDL intake do not run; each receipt
lists them under `not_run` with the reason. A receipt proves
nothing about safety, and behavior only on its listed cases; it
is not an audit. Receipts are unsigned — re-verify against the
chain (`--verify` re-checks bytes, authority, and the
canonical metadata pins; reproduce
behavior by re-issuing with `--behavior`):

```bash
python3 proof/receipt.py --verify proof/receipts/<receipt>.json
python3 proof/receipt.py <program-id> --label "<name>" \
    --out proof/receipts/<name>-<date>.json \
    --summary proof/receipts/<name>-<date>.md
python3 proof/receipt.py <program-id> --label "<name>" --behavior \
    --out proof/receipts/<name>-<date>.json \
    --summary proof/receipts/<name>-<date>.md
```

- `memo-v2-2026-12-23.json` / `.md` — Memo program (v2),
  `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`, immutable
  loader, no upgrade authority, ELF sha256
  `f520eaf096361abbb9639ea4dc3e5388a87b9330e121f476607b87c46ef67954`
  at issue.
- `spl-token-2026-12-23.json` / `.md` — SPL Token program,
  `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`, upgradeable
  loader with no upgrade authority (deployed slot 419472000),
  ELF sha256
  `8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697`
  at issue. Behavior leg: 22/22 modeled instruction cases
  matched in LiteSVM (14 success, 8 expected failures), exact
  mint/token-account bytes after every step.

- `program-metadata-2026-12-24.json` / `.md` — Program Metadata
  program, `ProgM6JCCvbYkfKqJYHePx4xxSUSqJp7rh8Lyv7nk7S`,
  upgradeable, ELF sha256
  `3d0c0f7504c01b1f6996d30a5c3dc2cccb8b65dedba80d6fceb60a7cada093e0`
  at issue. First receipt with the canonical metadata pin: its
  own canonical IDL account is present, mutable, data sha256
  `56db6b843204cc923a15e6cde1113056bf599d3cb2e888b8e91525ed4002c2b5`,
  under no metadata authority while an upgrade authority exists;
  no canonical security account, absence pinned. Behavior
  unchecked.

- `associated-token-2026-12-24.json` / `.md` — Associated Token
  Account program, `ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`,
  immutable loader, no upgrade authority, ELF sha256
  `6804554e69fd3a58caa191dc4a58f4c67223d30ca28ab8987f39fc18d2f7374d`
  at issue (slot 485456125). No canonical IDL or security
  metadata account; both absences pinned. Behavior unchecked.
  Verified fresh live after issue.

- `spl-token-2022-2026-12-25.json` / `.md` — SPL Token-2022
  program, `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`,
  upgradeable with a live upgrade authority
  (`AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz` at issue,
  deployed slot 460497271), 1,382,016-byte ELF sha256
  `15a2e615a42e20f31714bbaaee43002ae6f1cda2e8d7118243117ab3c1342e2d`
  at issue (slot 485849291). No canonical IDL or security
  metadata account; both absences pinned. Behavior unchecked.
  Verified fresh live after issue. Extension config inside
  individual mints is not read by this receipt; it pins the
  program bytes and authority only.

- `spl-token-2022-2026-12-26.json` / `.md` and
  `program-metadata-2026-12-26.json` / `.md` — reissues with
  the authority leg. Both upgrade authorities are off-curve
  PDAs. Both verified-build records were recorded before the
  current deployments (Token-2022 slot 427147035 vs deployed
  460497271; Program Metadata 370557174 vs 431987340), so
  neither record covers the current bytes. No rebuild run or
  claimed. Token-2022 verified fresh live after issue.

- `squads-v4-2026-12-26.json` / `.md` — Squads v4 program,
  `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`, upgradeable
  loader with no upgrade authority (deployed slot 302582236),
  1,470,416-byte ELF sha256
  `dec8d3e0fae58c7c8f2416e5f67c25e673f047afd6dd2bba4a47e0b29a01d34c`
  at issue. Sixth program receipted. Behavior unchecked.

- `spl-token-2022-2026-12-26-behavior.json` / `.md` — SPL
  Token-2022 reissued with the behavior leg: 25/25
  base-instruction cases model-checked in LiteSVM on the
  pinned bytes (mint/transfer/burn/freeze/thaw, refusals,
  supply-conservation invariants after every case).
  Extensions unchecked; sampled behavior, not an audit.
  Verified fresh live after issue; the badge points here.
- `address-lookup-table-2026-12-26.json` / `.md` — Address
  Lookup Table program,
  `AddressLookupTab1e1111111111111111111111111`, upgradeable
  loader with no upgrade authority (deployed slot 329184000),
  170,144-byte ELF sha256
  `e264e1537c5ee1252aae1fa476c25000b641357bc6af4efab65f314160a99570`
  at issue. Seventh program receipted. Canonical metadata
  absences pinned. Behavior unchecked. Verified fresh live
  after issue.

- `spl-governance-2026-12-26.json` / `.md` — SPL Governance,
  `GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw`, upgradeable
  loader, 1,319,856-byte ELF, off-curve PDA upgrade authority.
  Eighth program receipted. First verified-build record with
  relation equal: recorded deploy slot matches the current
  deployment. No rebuild run, source correspondence unchecked,
  behavior unchecked, verified fresh after issue.

- `jupiter-v6-2026-12-26.json` / `.md` — Jupiter Aggregator v6,
  ninth program receipted, live off-curve PDA authority, no
  verified build record, behavior unchecked, verified fresh.
- `associated-token-2026-12-26-behavior.json` / `.md` — ATA
  reissued with 16/16 LiteSVM behavior leg and pinned SPL
  Token CPI dependency; RecoverNested and Token-2022 path
  unchecked.
- `metaplex-token-metadata-2026-12-26.json` / `.md` — Metaplex
  Token Metadata, `metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s`,
  upgradeable loader with no upgrade authority (deployed slot
  380725176), 793,991-byte ELF sha256
  `31f0a627dba051a938de650464e55cc5397a4be0fd496929c1f9cf02fe5e9011`
  at issue. Tenth program receipted. Verified-build leg
  not-derivable (no authority to derive a record address from;
  absence not claimed, no rebuild run). Canonical metadata
  absences pinned. Behavior unchecked. Verified fresh live
  after issue.

- `orca-whirlpool-2026-12-26.json` / `.md` — Orca Whirlpool,
  `whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc`, upgradeable
  loader, off-curve PDA upgrade authority. Eleventh program
  receipted. Verified-build record present but recorded before
  the current deployment, so it does not cover these bytes; no
  rebuild run. Canonical IDL present, security absence pinned.
  Behavior unchecked, verified fresh after issue.

- `raydium-amm-v4-2026-12-26.json` / `.md` — Raydium AMM v4,
  `675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8`, upgradeable
  loader, off-curve PDA upgrade authority (deployed slot
  445763204), 1,406,384-byte deployed bytes sha256
  `3bcf0828cf38e5f703adbf31dc1bf81f0a1254dcb176ca950ae52231c20e6d14`
  at issue. Twelfth program receipted. No verified-build record
  under the current authority; absence pinned, no rebuild run.
  Canonical IDL and security metadata absences pinned. Behavior
  unchecked, verified fresh after issue.

- `meteora-dlmm-2026-12-26.json` / `.md` — Meteora DLMM,
  `LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo`, upgradeable
  loader, off-curve PDA upgrade authority (deployed slot
  484841302), 1,769,016-byte deployed bytes sha256
  `54a3415532ebe838778ff29383f6ea3f2e063cb250d39ed1981e8858210e567a`
  at issue. Thirteenth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  and security metadata absences pinned. Behavior unchecked,
  verified fresh after issue. Not an audit.

- `kamino-lend-2026-12-26.json` / `.md` — Kamino Lend,
  `KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD`, upgradeable
  loader, off-curve PDA upgrade authority (deployed slot
  478596751), 10,485,715-byte deployed bytes sha256
  `c235324633af2f4e0eced4cc7cbe557716df61150de7625673b37c90b582981f`
  at issue. Fourteenth program receipted. Verified-build
  record present but recorded before the current deployment
  (recorded deploy slot 472935074), so it does not cover
  these bytes; no rebuild run, source correspondence
  unchecked. Canonical IDL and security metadata absences
  pinned. Behavior unchecked, verified fresh after issue.
  Not an audit.

- `marinade-finance-2026-12-26.json` / `.md` — Marinade
  Finance, `MarBmsSgKXdrN1egZf5sqe1TMai9K1rChYNDJgjq7aD`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 433290841), 2,009,338-byte deployed bytes
  sha256
  `296fd550ce78a556ba05dbaff8f8fd6c04fa538bc99f9a0a836e5e430645a3ac`
  at issue. Fifteenth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  and security metadata absences pinned. Behavior unchecked,
  verified fresh after issue. Not an audit.

- `phoenix-v1-2026-12-26.json` / `.md` — Phoenix v1,
  `PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 231433470), 5,000,000-byte deployed bytes
  sha256
  `e3d76e5f479989823847fd77b4f96a9c8ce4255dafefcacf920a99643e15420f`
  at issue. Sixteenth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  and security metadata absences pinned. Behavior unchecked,
  verified fresh after issue. Not an audit.

- `pump-fun-2026-12-27.json` / `.md` — Pump.fun bonding
  curve, `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 477469970), 10,485,715-byte deployed bytes
  sha256
  `ab497fa0c0194a80337ac4fe532753e5a363ff451d5278077782e07f9cb25bfe`
  at issue. Seventeenth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  and security metadata absences pinned. Behavior unchecked,
  verified fresh after issue. Not an audit.

- `drift-v2-2026-12-27.json` / `.md` — Drift v2,
  `dRiftyHA39MWEi3m9aunc5MzRF1JYuBsbn6VPcn33UH`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 429731225), 6,673,069-byte deployed bytes
  sha256
  `8fd1059e0de70ab1e8c8939d5b12a5a1195c713ce7c894c0ae946d24131c4b3c`
  at issue. Eighteenth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  metadata present, mutable, under no metadata authority,
  pinned by hash and not parsed; canonical security metadata
  absence pinned. Behavior unchecked, verified fresh after
  issue. Not an audit.

- `raydium-clmm-2026-12-27.json` / `.md` — Raydium CLMM,
  `CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 459932378), 1,700,160-byte deployed bytes
  sha256
  `e9ae00f7bdfa3b104595e68b3e328d108029e16af3ba4fb1f3968210178ffc5c`
  at issue. Nineteenth program receipted. Verified-build
  record present but recorded before the current deployment
  (recorded deploy slot 420523037), so it does not cover
  these bytes; no rebuild run, source correspondence
  unchecked. Canonical IDL metadata present, mutable, under
  a metadata authority differing from the upgrade authority,
  pinned by hash and not parsed; canonical security metadata
  absence pinned. Behavior unchecked, verified fresh after
  issue. Not an audit.

- `jito-tip-distribution-2026-12-27.json` / `.md` — Jito Tip
  Distribution, `4R3gSG8BpU4t19KYj8CfnbtRpnT8gtk4dvTHxVRwc2r7`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 482298596), 403,560-byte deployed bytes
  sha256
  `2edbcd21a420fa19881e38770430adf6548023e23d1b5137dc7ba126cdfc7e49`
  at issue. Twentieth program receipted. No verified-build
  record under the current authority; absence pinned, no
  rebuild run, source correspondence unchecked. Canonical IDL
  and security metadata absences pinned. Behavior unchecked,
  verified fresh after issue. Not an audit.

- `marginfi-v2-2026-12-27.json` / `.md` — MarginFi v2,
  `MFv2hWf31Z9kbCa1snEPYctwafyhdvnV7FZnsebVacA`,
  upgradeable loader, off-curve PDA upgrade authority
  (deployed slot 483802343), 3,168,592-byte deployed bytes
  sha256
  `250199c847d741ed8bdbd9b45781080dbb66a74fa4afad548edfc8e6f4599fdb`
  at issue. Twenty-first program receipted. Verified-build
  record present but recorded before the current deployment
  (recorded deploy slot 456093551), so it does not cover
  these bytes; no rebuild run, source correspondence
  unchecked. Canonical IDL metadata present, mutable, under
  a metadata authority differing from the upgrade authority,
  pinned by hash and not parsed; canonical security metadata
  absence pinned. Behavior unchecked, verified fresh after
  issue. Not an audit.
