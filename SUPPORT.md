# Support

## Before opening an issue

1. Read the README section on what a receipt proves, then check `docs/faq.md`.
2. Re-run verification against a reachable Solana RPC endpoint. A receipt can look stale after a program upgrade, and an unreachable RPC endpoint is not evidence that the deployed bytes changed.
3. Note whether the result was verified, stale, or unknown. Unknown means Meridian could not obtain the evidence it needed, so include the RPC error rather than treating it as a mismatch.

## Reporting a problem

Use the Bug report template for a receipt, bridge, or check result that looks wrong or overstated, and include:

- The program ID and cluster you checked.
- The Meridian version or commit.
- The exact command or API call you ran.
- The receipt fields that disagreed, such as the ELF hash, upgrade authority, or layout.
- The RPC provider type, without sharing private RPC URLs or API keys.

Do not include private keys, seed phrases, or signing material. Meridian only needs public program data to verify a receipt.

## Requesting a receipt or a trial

Use the Receipt trial request template for a free trial receipt for one program on one cluster, including any invariants you care about. Use the Receipt request template to ask for a receipt for a new program. For a feature request or anything else, open a blank issue and explain what you need.

## Security problems

Follow `SECURITY.md` and report vulnerabilities privately instead of opening a public issue with exploit details.
