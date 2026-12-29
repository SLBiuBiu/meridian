# Meridian CPI helper program

Native Solana program whose only job is forwarding one Token-2022
transfer (checked or plain) as a cross-program invocation, so the
validator leg in `../test_validator.py`
(`token_2022_multisig_cpi_guard_helper`) can exercise outgoing
CpiGuard blocking in the pinned Token-2022 bytes. No pinned program
CPIs a transfer out of an arbitrary account — the Associated Token
program's RecoverNested source and destination are ATAs with no room
for a CpiGuard extension — which is why this caller exists.

Status: a test fixture. Compiled to sBPF, deployed by the leg to a
local validator under a throwaway key, and never deployed anywhere
else. It holds no funds and no authority of its own: signer and
writable flags are forwarded exactly as the calling transaction
granted them (the runtime refuses any escalation), the token program
account is checked against the canonical Token-2022 id, and the
token program still validates owner, delegate, and multisig
threshold exactly as for a direct transfer. The one thing that
changes is the call depth, which is what the guard reads.

Instructions (first byte is the tag, then a u64 little-endian
amount, then a decimals byte): `0` = TransferChecked CPI,
`1` = Transfer CPI (decimals carried for a uniform shape, ignored).
Accounts: Token-2022 program, source, mint, destination, authority,
then any multisig signer accounts.

## Compiled artifact

`deploy/meridian_cpi_helper.so` is the checked-in build so the
validator leg runs without a Solana toolchain:

- size: 25,160 bytes
- SHA-256:
  `9e3617b11717844beee71c0cf91176c0ee74b9c77422f6a77af17f621dfce2a6`
- built with cargo-build-sbf 4.5.0 (platform-tools v1.58),
  solana-program 2.3.0 per `Cargo.lock`; the leg re-asserts the
  sha256 pin in `../test_validator.py` before deploying, so a
  swapped ELF fails instead of executing
- rebuild: install the Solana toolchain (or
  `cargo install cargo-build-sbf`), then run
  `cargo-build-sbf --tools-version v1.58` here and compare
  `sha256sum target/deploy/meridian_cpi_helper.so` against the pin
  above before trusting the checked-in copy; a different toolchain
  version may produce different bytes from the same source, in which
  case the pin in `../test_validator.py`, the leg gate, and this
  file move together. `cargo-build-sbf` also writes a program
  keypair JSON next to the `.so` — that file is a private key, is
  not checked in, and must not be committed.
