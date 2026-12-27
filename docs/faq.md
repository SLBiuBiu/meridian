# Frequently asked questions

## What does Meridian do?

Meridian creates a receipt for a deployed Solana program. The receipt records checks against the real deployed bytes, including the ELF hash, upgrade authority, layout and invariants.

## Why can a receipt go stale?

A receipt describes a program at a point in time. If the program is upgraded, its bytes and related properties can change, so the earlier receipt no longer proves the current deployment. Generate and check a fresh receipt after an upgrade.

## What does the ELF hash tell me?

The ELF hash identifies the exact program bytes that were checked. If the deployed bytes change, the hash should change as well, which makes it useful for spotting a difference between the expected and deployed program.

## Why is the upgrade authority important?

The upgrade authority shows which account can upgrade the program. Knowing this helps users judge who can change the deployed code and whether that arrangement matches their expectations.

## What should I include in a bug report?

Include the program address, the receipt or check that failed, the expected result, the actual result and the steps needed to reproduce it. Do not include private keys, seed phrases or other secrets.

## Where can I learn more?

Start with the README for setup and usage. Read `CONTRIBUTING.md` before proposing a change, and use `SECURITY.md` for sensitive security reports.

## What if the RPC endpoint is slow or rate limited?

Retry the check, or use another RPC endpoint you trust. A timeout means Meridian could not get the evidence it needed, so it is not proof that the deployed bytes changed.

## Does a passing receipt mean a program is safe?

No. It means the checks in that receipt passed against the deployed bytes at that time. It is not a full security audit, and it does not cover anything outside those checks.

## Can I run Meridian locally?

Yes. The README uses Python 3.12, so follow its setup steps, then use `./start.sh` and `./stop.sh` for the local providers and router.
