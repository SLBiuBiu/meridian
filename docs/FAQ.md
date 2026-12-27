# Frequently asked questions

## What does Meridian check?

Meridian produces a receipt for a deployed Solana program. It checks the ELF hash, the upgrade authority, the account layout and stated invariants against the real deployed bytes, so a reviewer can see what is actually on chain.

## Why can a receipt go stale?

A program upgrade changes the deployed bytes. A receipt made before that upgrade describes the older deployment, so run the check again after any upgrade and compare the new hash and authority values.

## What should I include when a check fails?

Include the program address, the cluster, the command or workflow you ran, the expected value, the value Meridian reported and the full error output. Remove private keys, seed phrases and RPC credentials before sharing logs.

## What if my RPC endpoint is slow or rate limited?

Retry with a reliable endpoint, reduce parallel checks, and confirm the endpoint serves the cluster that holds the program. A timeout is not the same as a failed invariant, so note which one you saw.

## How do I run the project locally?

Follow the setup in the README, install the Python dependencies from `requirements.txt` or `pyproject.toml`, and run the tests in the `tests` folder before changing verification logic.

## Does a passing receipt prove a program is safe?

No. It shows that specific properties matched the deployed bytes at check time. It does not audit the program logic, the upgrade authority policy or the economic design.

## Where do I report a problem?

Search existing issues first. For a possible security issue, follow `SECURITY.md` instead of opening a public issue with exploit details.
