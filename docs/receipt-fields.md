# Receipt JSON field glossary

A Meridian receipt is the JSON written by `proof/receipt.py` and checked in
under `proof/receipts/`. It pins a deployed Solana program to the bytes,
upgrade authority and metadata observed at a stated slot, and it states
plainly what was not checked. This glossary follows a current receipt, for
example `proof/receipts/squads-v4-2026-12-26.json`, field by field.

Read the status words literally. `proved`, `exercised`, `unchecked` and
`not_run` mean different things, and a receipt is never an audit:
`not_an_audit` is true at the top level and inside the blocks that carry
their own copy.

## Identity and observation

| Field | Meaning |
| --- | --- |
| `schema` | Format identifier, currently `meridian-receipt/1`. Refuse a schema you do not know instead of guessing. |
| `label` | Human name, such as `Squads v4`. Display only. Identity is `program_id`. |
| `program_id` | Base58 program account address the receipt is about. It is repeated inside several blocks so a block quoted on its own still names its program. |
| `issued_at` | UTC time the receipt was issued. The slot fields are the anchor. This is for humans. |
| `rpc_url` | Endpoint the reads came from. A receipt is only as trustworthy as the RPC that served it, so the source is recorded. |
| `read_slot` | Slot of the first read, which pins the values. |
| `second_read_slot` | Slot of the confirming second read. The gap shows the pin held across two observations. |

## `program`

| Field | Meaning |
| --- | --- |
| `owner` | Owner of the program account, normally the loader. |
| `executable` | Whether the account is marked executable. |
| `loader` | Loader kind, for example `upgradeable`. |
| `programdata` | Programdata account holding the deployed bytes, for upgradeable programs. |
| `deployed_slot` | Slot recorded on the programdata account for the current deployment. |
| `upgrade_authority` | Authority that can replace the bytes, or null when there is none. Null is the immutable case. |
| `bytecode_len` | Deployed bytecode length in bytes. |
| `bytecode_sha256` | Hex SHA-256 of the deployed bytecode. This is the pin. A different hash on re-read means the program changed and the receipt is stale. |
| `is_elf` | Whether the deployed bytes parse as ELF. |

## `tie`

The tie is the two-read proof that the pinned bytes are the deployed bytes.

- `tie.pinned` records the first read: `verdict` is `pinned`,
  `expected_sha256` is null because nothing was expected yet, and the block
  carries the hash, length, authority and slot that were pinned.
- `tie.second_read` records the confirming read: `expected_sha256` is the
  pinned hash and `verdict` is `match` when the second read agrees.
- `note` in each block states the consequence in words. A later report must
  name the pinned hash or say the program changed.

## `inventory` and `readiness`

`inventory` covers authority keys: `found`, `loader`, `immutable`, the
`keys` found, and `unchecked`, which lists what the inventory could not
see, such as fund-moving keys inside program state. `target_note` records
dated targets as targets, not promises.

`readiness` summarises migration readiness with a `grade` such as `partial`,
plus its own `proved`, `exercised` and `unchecked` lists and the
`templates` the grade was assessed against. A partial grade with an empty
`proved` list is a normal, honest result.

## `elf`

| Field | Meaning |
| --- | --- |
| `sections` | ELF section names in order, such as `.text` and `.rodata`. |
| `text_len` | Size of the `.text` section in bytes. |
| `census.method` | How the census was taken. It is a linear sweep, unreachable bytes are counted and control flow is not followed, so counts describe the bytes present, not the paths that execute. |
| `census.instruction_slots` and `census.instructions_counted` | Slots swept and instructions counted after skipping the second slot of wide instructions. |
| `census.op_mix` | Counts by class: `alu`, `call`, `exit`, `jump`, `lddw` and `mem`. |
| `census.distinct_opcodes` | Number of distinct opcodes seen. |
| `census.call_immediates` and `census.call_sites` | Call targets recorded by the sweep and how many call sites were seen. |
| `zeroed_input_run` | One bounded interpreter run on zeroed flat memory with an empty input. `halt`, `r0`, `measured_steps`, `measured_op_mix` and `measured_syscalls` are measured. `modeled_cu` is modelled, with syscalls unpriced, so it is a floor when `unpriced_calls` is above zero. `complete` says whether the run finished, and `labels` restates which numbers are measured, modelled or unchecked. This is the empty-input path only, not a real instruction. |

## `attestation` and staleness

`attestation` is the signed-off statement of the receipt, issued locally and
unsigned, as `checker` records. `statement` is the full claim in words,
including the metadata and authority legs and what is not claimed.
`statement_hash` hashes that statement, `receipt_id` identifies the
receipt, and `slot` and `elf_sha256` repeat the anchor values.
`layout_hash` is null when no account layout was taken in.

`staleness_at_issue` records the check made at issue time: `status` such as
`fresh`, the `reasons` list, and the `receipt_id` it applies to. Stale means
re-check and re-issue. An old receipt says nothing about current bytes, and
an unknown result from a failed verification is never reported as stale.
The top level `layout_hash` repeats the attestation value.

## `metadata`

Canonical metadata accounts only, under the `idl` and `security` seeds.
`metadata_program` is the program the addresses derive from and
`canonical_only` is true. Each entry in `pins` gives the `seed`, derived
`address`, `bump`, whether it `exists`, the `read_slot`, and a `note`.
Absence is pinned too, so an account appearing later changes the receipt.
Stored data is hashed, not parsed, decompressed or followed to a URL.
`metadata.second_read` gives the confirming `verdict` and any
`changed_fields`.

## `authority`

- `classification` names the `authority`, its `classification` such as
  `none`, whether it is `on_curve`, and a `note`. None means the loader
  cannot replace the bytes.
- `verified_build` gives a `status` such as `not-derivable` and the
  `reason`. Not derivable is not a claim of absence, and the reason says so.
- `unchecked` lists what this leg cannot see, such as custody, thresholds
  behind an off-curve authority, and whether the bytes match any source.
  No rebuild is run.

## Closing lists

| Field | Meaning |
| --- | --- |
| `behavior` | Behaviour evidence, or null when none was taken. Null claims nothing. |
| `proved` | Statements proved for this receipt. Often empty, and empty is honest. |
| `exercised` | Checks actually run, in words, such as the bytecode tie and the metadata pins. |
| `unchecked` | Known gaps, stated rather than left implicit: behaviour on real instructions, source correspondence, account layouts, CPI targets, validator execution and more. |
| `not_run` | Checks that exist but were not run for this receipt. Each entry names the `check` and the `reason`, for example layout intake with no source taken in. |
| `not_an_audit` | Always true. Do not present a receipt as an audit. |

## Reading a receipt by hand

1. Confirm `schema`, `program_id` and `rpc_url` are what you expect.
2. Note `read_slot` and `issued_at` so you know how old the claim is.
3. Run `python3 proof/receipt.py --verify <receipt.json>`, or compare
   `program.bytecode_sha256` and `program.upgrade_authority` yourself.
4. Read `tie.second_read.verdict`, then `exercised`, then `unchecked` and
   `not_run` before relying on the receipt for anything.
