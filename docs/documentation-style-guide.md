# Documentation style guide

This guide keeps Meridian documentation clear across the action, receipt trial, MCP, provider, router, proof, and website material.

## Write for the reader

- State whether a page is for users, providers, evaluators, or contributors.
- Explain receipt, proof, provider, and routing terms on first use.
- Separate current behaviour from trials, proposals, and development notes.
- Link to `CONTRIBUTING.md` and `SECURITY.md` where a reader needs those processes.

## Structure a guide

1. State the goal and the expected result.
2. List required accounts, keys, services, and local tools.
3. Give setup or trial steps in order.
4. Show how to verify a receipt, proof, or routed request.
5. Add troubleshooting notes for common failures.

## Examples and evidence

- Use fictional providers, requests, and receipt data in examples.
- Remove API keys, private endpoints, and personal data.
- Label benchmark and evaluation figures with their date and method.
- Link claims to the relevant test, proof, or evaluation file where possible.

## Formatting

- Use sentence case headings and short paragraphs.
- Put commands, paths, configuration keys, and action inputs in code formatting.
- Give badges, diagrams, and screenshots descriptive alternative text.
- Keep release notes distinct from evergreen user guidance.

## Review checklist

- Check links to `docs/action.md` and `docs/receipt-trial.md`.
- Confirm that script names match `start.sh` and `stop.sh`.
- Verify that documented inputs match `action.yml`.
- Remove stale trial results or mark them with their date.
