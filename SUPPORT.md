# Support

## Before opening an issue

1. Read the README section on what a receipt proves, then check `docs/FAQ.md`.
2. Re-run verification against a reachable Solana RPC endpoint. A receipt can look stale after a program upgrade, and an unreachable RPC endpoint is not evidence that the deployed bytes changed.
3. Note whether the result was verified, stale, or unknown. Unknown means Meridian could not obtain the evidence it needed, so include the RPC error rather than treating it as a mismatch.

## Reporting a problem

Open an issue in this repository and include:

- The program ID and cluster you checked.
- The Meridian version or commit.
- The exact command or API call you ran.
- The receipt fields that disagreed, such as the ELF hash, upgrade authority, or layout.
- The RPC provider type, without sharing private RPC URLs or API keys.

Do not include private keys, seed phrases, or signing material. Meridian only needs public program data to verify a receipt.

## Requesting a trial or a new invariant

Use the issue templates for a free trial request or a new invariant. For an invariant, explain the deployed bytes or account state it should check and what result would count as a failure.

## Security problems

Follow `SECURITY.md` and report vulnerabilities privately instead of opening a public issue with exploit details.
