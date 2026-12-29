//! Meridian CPI helper program.
//!
//! Original to this repo. A test fixture for the local
//! validator leg in `../../test_validator.py`: no pinned
//! program CPIs a token transfer out of an arbitrary
//! account (the Associated Token program's RecoverNested
//! source and destination are ATAs with no room for a
//! CpiGuard extension), so outgoing CpiGuard blocking in
//! the pinned Token-2022 bytes could not be exercised
//! without a caller program. This helper is that caller,
//! and nothing more: it forwards exactly one Token-2022
//! transfer as a cross-program invocation.
//!
//! Status, stated plainly: compiled to sBPF with
//! cargo-build-sbf, the ELF checked in under `deploy/`
//! with its sha256 pinned in `../../test_validator.py`,
//! deployed by that leg to a local validator under a
//! throwaway key, and never deployed anywhere else. It
//! holds no funds and no authority of its own: the
//! runtime's CPI privilege rules mean it can only pass
//! on signer and writable flags the calling transaction
//! already granted, so the token program still validates
//! the owner, delegate, or multisig threshold exactly as
//! it would for a direct transfer. The one thing that
//! changes is the call depth, which is the point: a
//! CpiGuard-locked source must refuse this call while
//! accepting the same transfer sent directly.
//!
//! Instructions (first byte is the tag, then a u64
//! little-endian amount, then a decimals byte):
//!   0 = TransferChecked CPI { amount: u64, decimals: u8 }
//!   1 = Transfer CPI        { amount: u64, decimals: u8 }
//!       (decimals is carried for a uniform data shape
//!       and ignored; the plain form has no decimals)
//!
//! Accounts, both tags:
//!   0  Token-2022 program (readonly; key checked
//!      against the canonical id, so this helper cannot
//!      be pointed at another program)
//!   1  source token account (writable)
//!   2  mint (readonly; forwarded only for tag 0)
//!   3  destination token account (writable)
//!   4  authority (owner, delegate, or multisig account;
//!      signer flag forwarded as passed)
//!   5.. multisig signer accounts (signer flags
//!      forwarded as passed)

use solana_program::{
    account_info::AccountInfo,
    entrypoint,
    entrypoint::ProgramResult,
    instruction::{AccountMeta, Instruction},
    msg,
    program::invoke,
    program_error::ProgramError,
    pubkey::Pubkey,
};

/// TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb
const TOKEN_2022_PROGRAM_ID: Pubkey = Pubkey::new_from_array([
    6, 221, 246, 225, 238, 117, 143, 222, 24, 66, 93, 188, 228,
    108, 205, 218, 182, 26, 252, 77, 131, 185, 13, 39, 254, 189,
    249, 40, 216, 161, 139, 252,
]);

entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (tag, rest) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    if rest.len() != 9 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = u64::from_le_bytes(
        rest[0..8].try_into().unwrap(),
    );
    let decimals = rest[8];
    if accounts.len() < 5 {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let token_program = &accounts[0];
    if token_program.key != &TOKEN_2022_PROGRAM_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    let source = &accounts[1];
    let mint = &accounts[2];
    let destination = &accounts[3];
    let authority = &accounts[4];
    let signers = &accounts[5..];

    // Signer and writable flags are forwarded exactly as
    // the caller passed them; the runtime refuses any
    // escalation, and the token program does the rest.
    let mut metas = vec![
        AccountMeta {
            pubkey: *source.key,
            is_signer: source.is_signer,
            is_writable: source.is_writable,
        },
    ];
    let mut data = Vec::with_capacity(10);
    match tag {
        0 => {
            data.push(12); // TransferChecked
            data.extend_from_slice(&amount.to_le_bytes());
            data.push(decimals);
            metas.push(AccountMeta {
                pubkey: *mint.key,
                is_signer: mint.is_signer,
                is_writable: mint.is_writable,
            });
        }
        1 => {
            data.push(3); // Transfer
            data.extend_from_slice(&amount.to_le_bytes());
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    }
    metas.push(AccountMeta {
        pubkey: *destination.key,
        is_signer: destination.is_signer,
        is_writable: destination.is_writable,
    });
    metas.push(AccountMeta {
        pubkey: *authority.key,
        is_signer: authority.is_signer,
        is_writable: authority.is_writable,
    });
    for signer in signers {
        metas.push(AccountMeta {
            pubkey: *signer.key,
            is_signer: signer.is_signer,
            is_writable: signer.is_writable,
        });
    }
    msg!(
        "cpi-helper: forwarding token transfer tag {} amount {}",
        tag,
        amount
    );
    invoke(
        &Instruction {
            program_id: TOKEN_2022_PROGRAM_ID,
            accounts: metas,
            data,
        },
        &accounts[1..],
    )
}
