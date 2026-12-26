"""Behavior leg for a receipt: real instructions, model-checked.

Original to this repo. A receipt on its own pins deployed bytes
and names who can replace them; it says nothing about what the
program does. This module closes part of that gap for one
program at a time: the exact ELF bytes the receipt pinned are
loaded into LiteSVM (proof/validator.py) and driven through a
fixed sequence of real instructions, while a small independent
model of the expected state predicts, after every step, the
exact account bytes and whether the instruction succeeds. A
case matches only if the runtime outcome and every modeled
account's raw bytes agree with the model. Failure cases are
part of the sequence: an instruction the model says must fail
has to fail and leave the modeled bytes untouched.

What this is not: not a validator (no consensus, networking or
mainnet state), not a proof over all inputs (one fixed sequence
of amounts, accounts and authorities), and not source
correspondence (the model is written from the instruction
formats and account layouts, not read from the program's
source; agreement shows the deployed bytes behave as modeled
on these cases, nothing wider). Each run lists what it did
not check. This is not an audit.

Signers and state accounts are deterministic throwaway keys
derived from labeled seeds below. They exist only inside the
local LiteSVM instance, are funded by its airdrop, and must
never be funded on a real cluster: anyone can re-derive them.
"""
import base64
import hashlib
import struct
from functools import cache

import chain
import validator

TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = \
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ATA_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
# The ATA leg CPIs into SPL Token, so its result is a claim
# about two programs' bytes, not one. The dependency ELF must
# hash to the pin in the checked-in SPL Token receipt
# (proof/receipts/spl-token-2026-12-23.json); any other bytes
# and the leg refuses to run instead of quietly checking a
# different token program. A test ties this constant to that
# receipt file.
TOKEN_ELF_SHA256 = \
    "8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697"
MINT_LEN = 82
ACCOUNT_LEN = 165
DECIMALS = 6


def _seed(label, program_id=TOKEN_PROGRAM_ID):
    # SPL Token seeds stay byte-identical to the first leg;
    # other programs derive distinct throwaway keys.
    suffix = "" if program_id == TOKEN_PROGRAM_ID \
        else f" {program_id}"
    return hashlib.sha256(
        f"meridian token behavior throwaway {label} v1{suffix}"
        .encode()).digest()


def token_role_seed(role, program_id=TOKEN_PROGRAM_ID):
    """Throwaway seed for a token_cases role (payer, mallory,
    mint, src, dst), so a driver that signs for itself -- the
    local validator leg -- derives the same keys the model
    names. Deterministic and public: never fund these keys on
    a real cluster."""
    return _seed(role, program_id)


# --- ed25519 public key from a 32-byte seed (RFC 8032 math) -----------
# Only key derivation, no signing: the JS driver signs. Python
# needs the pubkeys up front because instruction data names the
# mint authority and account owner before the run starts.

_Q = 2 ** 255 - 19
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q:
        x = x * _I % _Q
    return _Q - x if x % 2 else x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BASE = (_xrecover(_BY), _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    t = _D * x1 * x2 * y1 * y2 % _Q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _Q - 2, _Q) % _Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _Q - 2, _Q) % _Q)


def _scalarmult(p, e):
    result = (0, 1)
    while e:
        if e & 1:
            result = _edwards(result, p)
        p = _edwards(p, p)
        e >>= 1
    return result


@cache
def ed25519_pubkey(seed):
    """32-byte ed25519 public key for a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a = (a & ((1 << 254) - 8)) | (1 << 254)
    x, y = _scalarmult(_BASE, a)
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


# --- token account layouts (the model) --------------------------------
# Mint (82 bytes): COption mint authority (u32 tag + 32), supply
# u64, decimals u8, is_initialized u8, COption freeze authority.
# Account (165 bytes): mint, owner, amount u64, COption delegate,
# state u8 (0 uninitialized, 1 initialized, 2 frozen),
# COption<u64> is_native, delegated_amount u64, COption close
# authority. COption none is a zero tag plus 32 zero bytes.

def _ix_coption(pubkey):
    """COption as packed in instruction data: a one-byte tag,
    plus the pubkey when present. (Account data uses a u32 tag;
    see _coption. Mixing the two up shifts the pubkey.)"""
    return b"\x00" if pubkey is None else b"\x01" + pubkey


def _coption(pubkey, stale=None):
    # A cleared COption is a zero tag over whatever bytes were
    # there before: the program does not zero the pubkey slot
    # when it clears a delegate, so the model carries the stale
    # bytes explicitly and the byte comparison stays exact
    # instead of masking the field out.
    if pubkey is None:
        return struct.pack("<I", 0) + (stale or bytes(32))
    return struct.pack("<I", 1) + pubkey


def encode_mint(mint):
    if not mint["initialized"]:
        return bytes(MINT_LEN)
    return (_coption(mint["mint_authority"])
            + struct.pack("<Q", mint["supply"])
            + bytes([mint["decimals"], 1])
            + _coption(mint["freeze_authority"]))


def encode_account(acct):
    if not acct["initialized"]:
        return bytes(ACCOUNT_LEN)
    native = (struct.pack("<I", 0) + bytes(8)
              if acct["is_native"] is None else
              struct.pack("<IQ", 1, acct["is_native"]))
    return (acct["mint"] + acct["owner"]
            + struct.pack("<Q", acct["amount"])
            + _coption(acct["delegate"],
                       acct.get("delegate_stale"))
            + bytes([acct["state"]]) + native
            + struct.pack("<Q", acct["delegated_amount"])
            + _coption(acct["close_authority"]))


def decode_mint(data):
    def opt(off):
        tag, = struct.unpack_from("<I", data, off)
        return chain.b58encode(data[off + 4:off + 36]) \
            if tag else None
    supply, = struct.unpack_from("<Q", data, 36)
    return {"mint_authority": opt(0), "supply": supply,
            "decimals": data[44], "initialized": bool(data[45]),
            "freeze_authority": opt(46)}


def decode_account(data):
    def opt(off):
        tag, = struct.unpack_from("<I", data, off)
        return chain.b58encode(data[off + 4:off + 36]) \
            if tag else None
    amount, = struct.unpack_from("<Q", data, 64)
    delegated, = struct.unpack_from("<Q", data, 121)
    return {"mint": chain.b58encode(data[:32]),
            "owner": chain.b58encode(data[32:64]),
            "amount": amount, "delegate": opt(72),
            "state": data[108], "delegated_amount": delegated,
            "close_authority": opt(129)}


def _blank_account():
    return {"initialized": False, "mint": bytes(32),
            "owner": bytes(32), "amount": 0, "delegate": None,
            "state": 0, "is_native": None, "delegated_amount": 0,
            "close_authority": None}


def token_cases(program_id=TOKEN_PROGRAM_ID):
    """The fixed instruction sequence plus model predictions.

    Returns (keys, cases). keys maps role -> 32-byte pubkey for
    payer, mallory (a second signer who starts with no authority
    over anything), mint, src and dst. Each case carries the
    instruction data, account metas, the expected outcome and
    the modeled mint/src/dst bytes after the step (dst is the
    string "closed" once the model says the account is closed:
    the runtime purges a zero-lamport account, so there are no
    bytes left to compare, only absence or zero lamports).
    Amounts are raw base units at 6 decimals.
    """
    keys = {role: ed25519_pubkey(_seed(role, program_id))
            for role in ("payer", "mallory", "mint", "src", "dst")}
    payer, mallory = keys["payer"], keys["mallory"]
    mint = {"initialized": False, "decimals": 0, "supply": 0,
            "mint_authority": None, "freeze_authority": None}
    src, dst = _blank_account(), _blank_account()
    cases = []
    burned = [0]  # cumulative burn, for supply conservation
    minted = [0]  # cumulative mint

    def case(name, instruction, data, accounts, ok, reason=None):
        # Named invariants over the model state after the step.
        # Supply conservation: every minted base unit is in
        # src, in dst, or burned. Exercised on these cases,
        # not proved over all inputs.
        invariants = {
            "supply_conservation":
                mint["supply"] == src["amount"] + dst["amount"]
                and minted[0] == mint["supply"] + burned[0],
            "supply": mint["supply"],
            "src_amount": src["amount"],
            "dst_amount": dst["amount"],
            "burned_cumulative": burned[0],
            "balances_within_supply":
                src["amount"] <= mint["supply"]
                and dst["amount"] <= mint["supply"],
            "account_states_valid":
                src["state"] in (0, 1, 2)
                and dst["state"] in (0, 1, 2),
        }
        cases.append({
            "name": name, "instruction": instruction,
            "data": data, "accounts": accounts,
            "expect_ok": ok, "expect_reason": reason,
            "invariants": invariants,
            "model": {"mint": encode_mint(mint),
                      "src": encode_account(src),
                      "dst": ("closed" if dst.get("closed")
                              else encode_account(dst))}})

    def meta(role, signer=False, writable=False):
        return {"role": role, "signer": signer,
                "writable": writable}

    u64 = lambda n: struct.pack("<Q", n)  # noqa: E731

    mint.update(initialized=True, decimals=DECIMALS,
                mint_authority=payer, freeze_authority=payer)
    case("initialize_mint", "InitializeMint2",
         bytes([20, DECIMALS]) + payer + _ix_coption(payer),
         [meta("mint", writable=True)], True)
    for role, acct in (("src", src), ("dst", dst)):
        acct.update(initialized=True, mint=keys["mint"],
                    owner=payer, state=1)
        case(f"initialize_{role}", "InitializeAccount3",
             bytes([18]) + payer,
             [meta(role, writable=True), meta("mint")], True)
    mint["supply"] += 1_000_000
    minted[0] += 1_000_000
    src["amount"] += 1_000_000
    case("mint_to_src", "MintTo", bytes([7]) + u64(1_000_000),
         [meta("mint", writable=True),
          meta("src", writable=True),
          meta("payer", signer=True)], True)
    src["amount"] -= 250_000
    dst["amount"] += 250_000
    case("transfer", "Transfer", bytes([3]) + u64(250_000),
         [meta("src", writable=True), meta("dst", writable=True),
          meta("payer", signer=True)], True)
    case("transfer_over_balance", "Transfer",
         bytes([3]) + u64(750_001),
         [meta("src", writable=True), meta("dst", writable=True),
          meta("payer", signer=True)], False,
         "amount exceeds the source balance")
    case("mint_to_wrong_authority", "MintTo", bytes([7]) + u64(1),
         [meta("mint", writable=True),
          meta("src", writable=True),
          meta("mallory", signer=True)], False,
         "signer is not the mint authority")
    case("transfer_checked_wrong_decimals", "TransferChecked",
         bytes([12]) + u64(1) + bytes([DECIMALS - 1]),
         [meta("src", writable=True), meta("mint"),
          meta("dst", writable=True),
          meta("payer", signer=True)], False,
         "decimals argument does not match the mint")
    src["amount"] -= 50_000
    dst["amount"] += 50_000
    case("transfer_checked", "TransferChecked",
         bytes([12]) + u64(50_000) + bytes([DECIMALS]),
         [meta("src", writable=True), meta("mint"),
          meta("dst", writable=True),
          meta("payer", signer=True)], True)
    src.update(delegate=mallory, delegated_amount=60_000)
    case("approve_delegate", "Approve", bytes([4]) + u64(60_000),
         [meta("src", writable=True), meta("mallory"),
          meta("payer", signer=True)], True)
    src["amount"] -= 60_000
    # Spending the full delegated amount clears the delegate.
    # SPL Token zeroes the COption tag but leaves the stale
    # pubkey bytes in the slot; Token-2022 zeroes the slot
    # too (observed on the pinned ELF in LiteSVM, 2026-12-26;
    # the model states the difference per program instead of
    # masking the field out).
    stale = mallory if program_id == TOKEN_PROGRAM_ID else None
    src.update(delegate=None, delegate_stale=stale,
               delegated_amount=0)
    dst["amount"] += 60_000
    case("transfer_by_delegate", "Transfer",
         bytes([3]) + u64(60_000),
         [meta("src", writable=True), meta("dst", writable=True),
          meta("mallory", signer=True)], True)
    src.update(delegate=None, delegate_stale=stale,
               delegated_amount=0)
    case("revoke_delegate", "Revoke", bytes([5]),
         [meta("src", writable=True),
          meta("payer", signer=True)], True)
    dst["amount"] -= 60_000
    mint["supply"] -= 60_000
    burned[0] += 60_000
    case("burn", "Burn", bytes([8]) + u64(60_000),
         [meta("dst", writable=True),
          meta("mint", writable=True),
          meta("payer", signer=True)], True)
    case("freeze_by_wrong_authority", "FreezeAccount",
         bytes([10]),
         [meta("src", writable=True), meta("mint"),
          meta("mallory", signer=True)], False,
         "signer is not the freeze authority")
    src["state"] = 2
    case("freeze_src", "FreezeAccount", bytes([10]),
         [meta("src", writable=True), meta("mint"),
          meta("payer", signer=True)], True)
    case("transfer_from_frozen", "Transfer",
         bytes([3]) + u64(1),
         [meta("src", writable=True), meta("dst", writable=True),
          meta("payer", signer=True)], False,
         "source account is frozen")
    src["state"] = 1
    case("thaw_src", "ThawAccount", bytes([11]),
         [meta("src", writable=True), meta("mint"),
          meta("payer", signer=True)], True)
    case("mint_to_overflow", "MintTo",
         bytes([7]) + u64(2 ** 64 - 1),
         [meta("mint", writable=True),
          meta("src", writable=True),
          meta("payer", signer=True)], False,
         "supply plus amount overflows u64")
    mint["mint_authority"] = mallory
    case("set_mint_authority", "SetAuthority",
         bytes([6, 0]) + _ix_coption(mallory),
         [meta("mint", writable=True),
          meta("payer", signer=True)], True)
    case("mint_to_old_authority", "MintTo", bytes([7]) + u64(1),
         [meta("mint", writable=True),
          meta("src", writable=True),
          meta("payer", signer=True)], False,
         "authority moved; the old authority can no longer mint")
    mint["supply"] += 60_000
    minted[0] += 60_000
    dst["amount"] += 60_000
    case("mint_to_new_authority", "MintTo",
         bytes([7]) + u64(60_000),
         [meta("mint", writable=True),
          meta("dst", writable=True),
          meta("mallory", signer=True)], True)
    case("reinitialize_mint", "InitializeMint2",
         bytes([20, DECIMALS]) + payer + _ix_coption(payer),
         [meta("mint", writable=True)], False,
         "mint is already initialized")
    case("close_nonempty_account", "CloseAccount", bytes([9]),
         [meta("dst", writable=True),
          meta("payer", writable=True),
          meta("payer", signer=True)], False,
         "account still holds a balance")
    src["amount"] += dst["amount"]
    dst["amount"] = 0
    case("transfer_all_back", "Transfer",
         bytes([3]) + u64(360_000),
         [meta("dst", writable=True), meta("src", writable=True),
          meta("payer", signer=True)], True)
    dst["closed"] = True
    case("close_empty_account", "CloseAccount", bytes([9]),
         [meta("dst", writable=True),
          meta("payer", writable=True),
          meta("payer", signer=True)], True)
    return keys, cases


def _scenario(elf, keys, cases,
              program_id=TOKEN_PROGRAM_ID):
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    return {
        "payer_lamports": 2_000_000_000,
        "signer_seeds": {role: b64(_seed(role, program_id))
                         for role in ("payer", "mallory")},
        "programs": {"token": {
            "address": program_id, "elf_b64": b64(elf)}},
        "accounts": {
            "mint": {"address": chain.b58encode(keys["mint"]),
                     "owner": program_id,
                     "lamports": 10_000_000,
                     "data_b64": b64(bytes(MINT_LEN))},
            "src": {"address": chain.b58encode(keys["src"]),
                    "owner": program_id,
                    "lamports": 10_000_000,
                    "data_b64": b64(bytes(ACCOUNT_LEN))},
            "dst": {"address": chain.b58encode(keys["dst"]),
                    "owner": program_id,
                    "lamports": 10_000_000,
                    "data_b64": b64(bytes(ACCOUNT_LEN))},
            "mallory": {"address": chain.b58encode(keys["mallory"]),
                        "owner": validator.SYSTEM_PROGRAM,
                        "lamports": 1_000_000, "data_b64": ""},
        },
        "instructions": [{
            "program_role": "token",
            "accounts": c["accounts"],
            "data_b64": b64(c["data"]),
        } for c in cases],
    }


def compare_cases(cases, results):
    """Model vs runtime, step by step. Pure; results are the
    driver-shaped dicts (ok, err, logs, compute_units,
    accounts_after). A case matches when the outcome agrees and
    every modeled account's observed raw bytes equal the model
    bytes (a closed account: absent or zero lamports)."""
    compared = []
    for case, result in zip(cases, results, strict=True):
        observed, fields, match = {}, {}, result["ok"] == \
            case["expect_ok"]
        for role in ("mint", "src", "dst"):
            acct = result["accounts_after"].get(role)
            expected = case["model"][role]
            if expected == "closed":
                closed = acct is None or acct["lamports"] == 0
                observed[role] = "closed" if closed else "open"
                match = match and closed
                continue
            raw = base64.b64decode(acct["data_b64"]) \
                if acct else b""
            observed[role] = hashlib.sha256(raw).hexdigest()
            fields[role] = decode_mint(raw) if role == "mint" \
                else decode_account(raw)
            match = match and raw == expected
        observed_supply = fields.get("mint", {}).get("supply")
        observed_balances = sum(
            fields.get(role, {}).get("amount", 0)
            for role in ("src", "dst"))
        invariants_hold = bool(
            case["invariants"]["supply_conservation"]
            and case["invariants"]["balances_within_supply"]
            and case["invariants"]["account_states_valid"]
            and observed_supply == observed_balances)
        match = match and invariants_hold
        compared.append({
            "name": case["name"],
            "instruction": case["instruction"],
            "instruction_data_hex": case["data"].hex(),
            "accounts": [a["role"] + ("(signer)" if a["signer"]
                                      else "")
                         + ("(writable)" if a["writable"] else "")
                         for a in case["accounts"]],
            "expect_ok": case["expect_ok"],
            "expect_reason": case["expect_reason"],
            "observed_ok": result["ok"],
            "observed_err": result["err"],
            "compute_units": result["compute_units"],
            "logs": result["logs"],
            "model_sha256": {
                role: ("closed" if case["model"][role] == "closed"
                       else hashlib.sha256(
                           case["model"][role]).hexdigest())
                for role in ("mint", "src", "dst")},
            "observed_sha256": observed,
            "observed_fields": fields,
            "invariants": case["invariants"],
            "invariants_hold": invariants_hold,
            "match": bool(match),
        })
    return compared


UNCHECKED = [
    "instructions outside the case list (SyncNative, "
    "GetAccountDataSize, InitializeImmutableOwner, multisig "
    "authority paths)",
    "amounts, decimals and account shapes outside the fixed "
    "case sequence; agreement is per case, not over all inputs",
    "CPI into or out of the program, and behavior under a "
    "validator (consensus, block production, mainnet state)",
    "whether the deployed bytes correspond to any source; the "
    "model is written from instruction formats and layouts, "
    "not from the program's source",
    "lamport movements beyond the closed account reaching zero "
    "(fees and rent are the runtime's, not modeled)",
]


UNCHECKED_2022 = [
    "Token-2022 extensions (transfer fees, transfer hooks, "
    "confidential transfers, immutable owner, mint close "
    "authority, permanent delegate, interest-bearing and "
    "other extension TLV state): base instructions only, "
    "sampled behavior, not an audit",
    *UNCHECKED]


def run_token_behavior(elf, program_id=TOKEN_PROGRAM_ID):
    """Execute the pinned ELF in LiteSVM against the model.
    Same base-instruction sequence for SPL Token and SPL
    Token-2022; for Token-2022 that is sampled base behavior
    only, extensions unchecked."""
    keys, cases = token_cases(program_id)
    out = validator.run_scenario(
        _scenario(elf, keys, cases, program_id))
    if out["level"] != "litesvm":
        return {"level": "not-run", "reason": out.get("reason"),
                "stderr": out.get("stderr")}
    # The driver must have derived the same signer addresses the
    # model named in instruction data, or the run proves nothing.
    for role in ("payer", "mallory", "mint", "src", "dst"):
        if out["addresses"].get(role) != chain.b58encode(keys[role]):
            return {"level": "not-run",
                    "reason": f"driver address for {role} does "
                              "not match the model key"}
    compared = compare_cases(cases, out["results"])
    return {
        "level": "litesvm",
        "method": "deployed ELF loaded into LiteSVM (Solana "
                  "runtime in-process, no consensus or mainnet "
                  "state); fixed instruction sequence checked "
                  "step by step against an independent state "
                  "model predicting exact account bytes and "
                  "success/failure",
        "program_id": program_id,
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
        "keys": {role: chain.b58encode(keys[role])
                 for role in keys},
        "key_note": "deterministic throwaway keys, funded only "
                    "inside the local LiteSVM instance; never "
                    "fund them on a real cluster",
        "decimals": DECIMALS,
        "cases": compared,
        "cases_matched": sum(c["match"] for c in compared),
        "cases_total": len(compared),
        "all_match": all(c["match"] for c in compared),
        "invariants": [
            "supply conservation after every case: mint "
            "supply equals src plus dst balances, and total "
            "minted equals supply plus cumulative burned "
            "(exercised on these cases, not proved)",
            "no modeled balance exceeds supply; account "
            "states stay in uninitialized/initialized/frozen",
            "freeze blocks transfer from the frozen account "
            "until thaw, on the sampled case",
        ],
        "notes": [
            "clearing a delegate (full delegated spend, then "
            "Revoke) zeroes the COption tag but leaves the "
            "delegate pubkey bytes in the account data; the "
            "model predicts that residue byte for byte",
        ] + (["Token-2022 leg is base-instruction behavior "
              "sampled in LiteSVM; extensions are unchecked "
              "and this is not an audit"]
             if program_id == TOKEN_2022_PROGRAM_ID else [])
            + (["clearing a delegate zeroes the whole "
                "COption slot on Token-2022, where SPL Token "
                "leaves the stale pubkey bytes; the model "
                "predicts each program's residue byte for "
                "byte"]
               if program_id == TOKEN_2022_PROGRAM_ID
               else []),
        "unchecked": (UNCHECKED_2022
                      if program_id == TOKEN_2022_PROGRAM_ID
                      else UNCHECKED),
        "not": ["validator consensus", "block production",
                "mainnet state", "a proof over all inputs",
                "source correspondence", "an audit"],
    }


# --- Associated Token Account behavior --------------------------------
# The ATA program's whole job is derivation plus two CPIs
# (System createAccount, Token initializeAccount3), so the
# model is: the address must be the PDA of seeds
# [wallet, token program, mint] under the ATA program, a
# created account is exactly the token-account bytes for that
# wallet/mint at amount zero, Create refuses an existing
# account where CreateIdempotent accepts it unchanged, and
# every refusal leaves all modeled accounts untouched. The
# wallet never signs; only the payer does. Lamport amounts
# are LiteSVM's rent parameters, not mainnet's, so the model
# predicts equality across created accounts and no movement
# on idempotent/refused steps, never an absolute rent figure.

ATA_ROLES = ("ata", "ata_mallory", "ata_mint2", "ata_offcurve",
             "ata_uninit", "ata_prefunded", "ata_squat",
             "ata_unsigned")
ATA_SEED_LAMPORTS = {"ata_prefunded": 1_000,
                     "ata_squat": 1_000_000}


def _ata_address(wallet, mint):
    address, bump = chain.find_program_address(
        [wallet, chain.b58decode(TOKEN_PROGRAM_ID), mint],
        ATA_PROGRAM_ID)
    return chain.b58decode(address), bump


def _ata_account_bytes(wallet, mint):
    acct = _blank_account()
    acct.update(initialized=True, mint=mint, owner=wallet,
                state=1)
    return encode_account(acct)


def ata_cases():
    """Fixed ATA instruction sequence plus model predictions.

    Returns (keys, cases, derivations). keys maps role to
    32-byte pubkeys (signers, mints, ATA addresses);
    derivations maps each ATA role to its wallet/mint/bump.
    Each case models every ATA role's bytes (None = absent)
    and owner after the step.
    """
    keys = {role: ed25519_pubkey(_seed(role, ATA_PROGRAM_ID))
            for role in ("payer", "mallory")}
    for role in ("mint", "mint2", "mint3", "mint_uninit"):
        keys[role] = ed25519_pubkey(
            _seed(f"ata-{role}", ATA_PROGRAM_ID))
    payer, mallory = keys["payer"], keys["mallory"]
    # (ata role, wallet, mint) for every modeled ATA. The
    # off-curve wallet is mallory's own ATA address, a PDA
    # nobody can sign for; the squat wallet is payer's ATA.
    combos = {}
    derivations = {}

    def combo(role, wallet, wallet_role, mint_role):
        address, bump = _ata_address(wallet, keys[mint_role])
        keys[role] = address
        combos[role] = (wallet, keys[mint_role])
        derivations[role] = {
            "address": chain.b58encode(address), "bump": bump,
            "wallet": chain.b58encode(wallet),
            "wallet_role": wallet_role, "mint": mint_role,
            "mint_address": chain.b58encode(keys[mint_role]),
            "token_program": TOKEN_PROGRAM_ID}

    combo("ata", payer, "payer", "mint")
    combo("ata_mallory", mallory, "mallory", "mint")
    combo("ata_mint2", payer, "payer", "mint2")
    combo("ata_offcurve", keys["ata_mallory"], "ata_mallory",
          "mint2")
    combo("ata_uninit", payer, "payer", "mint_uninit")
    combo("ata_prefunded", mallory, "mallory", "mint2")
    combo("ata_squat", keys["ata"], "ata", "mint")
    combo("ata_unsigned", mallory, "mallory", "mint3")

    # Seeded state: a pre-funded empty account at its ATA
    # address, and a squatted token account at its ATA
    # address whose mint binding is wrong (mint2, not mint).
    model = {role: None for role in ATA_ROLES}
    owners = {role: None for role in ATA_ROLES}
    model["ata_prefunded"] = b""
    owners["ata_prefunded"] = validator.SYSTEM_PROGRAM
    model["ata_squat"] = _ata_account_bytes(keys["ata"],
                                            keys["mint2"])
    owners["ata_squat"] = TOKEN_PROGRAM_ID
    created = set()
    cases = []

    def meta(role, signer=False, writable=False):
        return {"role": role, "signer": signer,
                "writable": writable}

    def case(name, instruction, data, accounts, ok,
             reason=None):
        bindings = {role: derivations[role]
                    for role in sorted(created)}
        invariants = {
            # Every account the program created is bound to
            # exactly the wallet/mint its address derives
            # from, at amount zero, initialized. The squat
            # account is excluded: the program did not create
            # it and its binding is wrong on purpose.
            "created_bindings_match_derivation": all(
                decode_account(model[r])["mint"]
                == derivations[r]["mint_address"]
                and decode_account(model[r])["owner"]
                == derivations[r]["wallet"]
                and decode_account(model[r])["amount"] == 0
                and decode_account(model[r])["state"] == 1
                for r in created),
            "created_addresses_distinct": len(
                {derivations[r]["address"]
                 for r in created}) == len(created),
            "created_count": len(created),
        }
        cases.append({
            "name": name, "instruction": instruction,
            "data": data, "accounts": accounts,
            "expect_ok": ok, "expect_reason": reason,
            "invariants": invariants, "bindings": bindings,
            "model": dict(model), "model_owner": dict(owners)})

    def ix(ata_role="ata", wallet="payer", mint="mint",
           token="token", payer_role="payer",
           payer_signer=True):
        return [meta(payer_role, signer=payer_signer,
                     writable=True),
                meta(ata_role, writable=True), meta(wallet),
                meta(mint), meta("system"), meta(token)]

    def created_now(role):
        wallet, mint = combos[role]
        model[role] = _ata_account_bytes(wallet, mint)
        owners[role] = TOKEN_PROGRAM_ID
        created.add(role)

    created_now("ata")
    case("create_idempotent_absent", "CreateIdempotent",
         bytes([1]), ix(), True)
    case("create_existing_refused", "Create", bytes([0]),
         ix(), False, "account already exists")
    case("create_idempotent_existing_unchanged",
         "CreateIdempotent", bytes([1]), ix(), True)
    case("create_legacy_empty_existing_refused", "Create",
         b"", ix(), False,
         "empty instruction data is Create, not idempotent")
    created_now("ata_mallory")
    case("create_other_wallet", "CreateIdempotent", bytes([1]),
         ix("ata_mallory", wallet="mallory"), True)
    case("wrong_wallet_for_ata_refused", "CreateIdempotent",
         bytes([1]), ix(wallet="mallory"), False,
         "address does not derive from this wallet")
    case("wrong_mint_for_ata_refused", "CreateIdempotent",
         bytes([1]), ix(mint="mint2"), False,
         "address does not derive from this mint")
    created_now("ata_mint2")
    case("create_second_mint", "CreateIdempotent", bytes([1]),
         ix("ata_mint2", mint="mint2"), True)
    case("wrong_token_program_refused", "CreateIdempotent",
         bytes([1]), ix(token="ata_program"), False,
         "token program account is not the token program "
         "the address derives from")
    case("bad_discriminator_refused", "CreateIdempotent",
         bytes([7]), ix(), False, "unknown discriminator")
    case("trailing_data_refused", "CreateIdempotent",
         bytes([1, 0]), ix(), False,
         "instruction data longer than one byte")
    created_now("ata_offcurve")
    case("create_offcurve_wallet", "CreateIdempotent",
         bytes([1]),
         ix("ata_offcurve", wallet="ata_mallory",
            mint="mint2"), True)
    case("create_uninitialized_mint_refused",
         "CreateIdempotent", bytes([1]),
         ix("ata_uninit", mint="mint_uninit"), False,
         "mint account is not initialized")
    created_now("ata_prefunded")
    case("create_idempotent_prefunded", "CreateIdempotent",
         bytes([1]),
         ix("ata_prefunded", wallet="mallory", mint="mint2"),
         True)
    case("create_idempotent_squatted_wrong_mint_refused",
         "CreateIdempotent", bytes([1]),
         ix("ata_squat", wallet="ata"), False,
         "existing account is bound to a different mint")
    case("unsigned_payer_refused", "CreateIdempotent",
         bytes([1]),
         ix("ata_unsigned", wallet="mallory", mint="mint3",
            payer_role="mallory", payer_signer=False), False,
         "payer did not sign")
    return keys, cases, derivations


def _ata_initial_model():
    model = {role: None for role in ATA_ROLES}
    owners = {role: None for role in ATA_ROLES}
    model["ata_prefunded"] = b""
    owners["ata_prefunded"] = validator.SYSTEM_PROGRAM
    owners["ata_squat"] = TOKEN_PROGRAM_ID
    return model, owners


def compare_ata_cases(cases, results):
    """Model vs runtime for the ATA sequence. A case matches
    when the outcome agrees, every modeled account's raw
    bytes and owner equal the model, accounts whose model
    state did not move kept their lamports, and every
    program-created ATA holds the same lamports as the
    others (LiteSVM rent, not a mainnet figure)."""
    compared = []
    prev_model, prev_owners = _ata_initial_model()
    # The squat bytes are known only from the first case's
    # model (they never change); seed the previous state
    # from it so the unchanged check covers it from case 1.
    if cases:
        prev_model["ata_squat"] = cases[0]["model"]["ata_squat"]
    prev_lamports = dict(ATA_SEED_LAMPORTS)
    for case, result in zip(cases, results, strict=True):
        observed, fields = {}, {}
        match = result["ok"] == case["expect_ok"]
        created_lamports = []
        for role in ATA_ROLES:
            acct = result["accounts_after"].get(role)
            expected = case["model"][role]
            if expected is None:
                absent = acct is None or acct["lamports"] == 0
                observed[role] = "absent" if absent else "open"
                match = match and absent
                continue
            raw = base64.b64decode(acct["data_b64"]) \
                if acct else b""
            observed[role] = hashlib.sha256(raw).hexdigest()
            if len(raw) == ACCOUNT_LEN:
                fields[role] = decode_account(raw)
            match = match and raw == expected
            match = match and acct is not None and \
                acct["owner"] == case["model_owner"][role]
            if prev_model[role] == expected and \
                    prev_owners[role] == \
                    case["model_owner"][role] and \
                    role in prev_lamports:
                match = match and acct is not None and \
                    acct["lamports"] == prev_lamports[role]
            if role in case["bindings"]:
                created_lamports.append(
                    acct["lamports"] if acct else None)
        lamports_equal = len(set(created_lamports)) <= 1
        bindings_hold = all(
            fields.get(role, {}).get("mint")
            == binding["mint_address"]
            and fields.get(role, {}).get("owner")
            == binding["wallet"]
            and fields.get(role, {}).get("amount") == 0
            and fields.get(role, {}).get("state") == 1
            for role, binding in case["bindings"].items())
        invariants_hold = bool(
            all(v for k, v in case["invariants"].items()
                if isinstance(v, bool))
            and bindings_hold and lamports_equal)
        match = match and invariants_hold
        compared.append({
            "name": case["name"],
            "instruction": case["instruction"],
            "instruction_data_hex": case["data"].hex(),
            "accounts": [a["role"] + ("(signer)" if a["signer"]
                                      else "")
                         + ("(writable)" if a["writable"]
                            else "")
                         for a in case["accounts"]],
            "expect_ok": case["expect_ok"],
            "expect_reason": case["expect_reason"],
            "observed_ok": result["ok"],
            "observed_err": result["err"],
            "compute_units": result["compute_units"],
            "logs": result["logs"],
            "model_sha256": {
                role: ("absent" if case["model"][role] is None
                       else hashlib.sha256(
                           case["model"][role]).hexdigest())
                for role in ATA_ROLES},
            "observed_sha256": observed,
            "observed_fields": fields,
            "invariants": case["invariants"],
            "invariants_hold": invariants_hold,
            "match": bool(match),
        })
        prev_model = case["model"]
        prev_owners = case["model_owner"]
        for role in ATA_ROLES:
            acct = result["accounts_after"].get(role)
            if acct:
                prev_lamports[role] = acct["lamports"]
    return compared


def run_ata_behavior(elf, token_elf=None):
    """Execute the pinned ATA ELF in LiteSVM against the
    model, CPIing into the pinned SPL Token ELF. Refuses
    (not-run) when the dependency bytes are missing or do
    not hash to the checked-in SPL Token receipt pin."""
    if token_elf is None:
        return {"level": "not-run",
                "reason": "ATA leg needs the SPL Token ELF "
                          "it CPIs into; none was supplied"}
    token_sha = hashlib.sha256(token_elf).hexdigest()
    if token_sha != TOKEN_ELF_SHA256:
        return {"level": "not-run",
                "reason": "SPL Token dependency ELF sha256 "
                          f"{token_sha} does not match the "
                          "checked-in SPL Token receipt pin "
                          f"{TOKEN_ELF_SHA256}; refusing to "
                          "check against other bytes"}
    keys, cases, derivations = ata_cases()
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    mint_data = encode_mint({
        "initialized": True, "decimals": DECIMALS, "supply": 0,
        "mint_authority": keys["payer"],
        "freeze_authority": None})
    accounts = {}
    for role in ("mint", "mint2", "mint3"):
        accounts[role] = {
            "address": chain.b58encode(keys[role]),
            "owner": TOKEN_PROGRAM_ID, "lamports": 10_000_000,
            "data_b64": b64(mint_data)}
    accounts["mint_uninit"] = {
        "address": chain.b58encode(keys["mint_uninit"]),
        "owner": TOKEN_PROGRAM_ID, "lamports": 10_000_000,
        "data_b64": b64(bytes(MINT_LEN))}
    accounts["ata_prefunded"] = {
        "address": derivations["ata_prefunded"]["address"],
        "owner": validator.SYSTEM_PROGRAM,
        "lamports": ATA_SEED_LAMPORTS["ata_prefunded"],
        "data_b64": ""}
    accounts["ata_squat"] = {
        "address": derivations["ata_squat"]["address"],
        "owner": TOKEN_PROGRAM_ID,
        "lamports": ATA_SEED_LAMPORTS["ata_squat"],
        "data_b64": b64(cases[0]["model"]["ata_squat"])}
    addresses = {role: derivations[role]["address"]
                 for role in ATA_ROLES}
    addresses.update({
        role: chain.b58encode(keys[role])
        for role in ("mint", "mint2", "mint3", "mint_uninit")})
    addresses["system"] = validator.SYSTEM_PROGRAM
    scenario = {
        "payer_lamports": 2_000_000_000,
        "signer_seeds": {
            role: b64(_seed(role, ATA_PROGRAM_ID))
            for role in ("payer", "mallory")},
        "programs": {
            "ata_program": {"address": ATA_PROGRAM_ID,
                            "elf_b64": b64(elf)},
            "token": {"address": TOKEN_PROGRAM_ID,
                      "elf_b64": b64(token_elf)}},
        "addresses": addresses,
        "accounts": accounts,
        "instructions": [{
            "program_role": "ata_program",
            "accounts": c["accounts"],
            "data_b64": b64(c["data"]),
        } for c in cases],
    }
    out = validator.run_scenario(scenario)
    if out["level"] != "litesvm":
        return {"level": "not-run", "reason": out.get("reason"),
                "stderr": out.get("stderr")}
    for role in ("payer", "mallory"):
        if out["addresses"].get(role) != \
                chain.b58encode(keys[role]):
            return {"level": "not-run",
                    "reason": f"driver address for {role} does "
                              "not match the model key"}
    compared = compare_ata_cases(cases, out["results"])
    return {
        "level": "litesvm",
        "method": "deployed ATA ELF loaded into LiteSVM "
                  "(Solana runtime in-process, no consensus "
                  "or mainnet state), CPIing into the pinned "
                  "SPL Token ELF; fixed instruction sequence "
                  "checked step by step against an independent "
                  "model predicting exact account bytes, "
                  "owners and success/failure",
        "program_id": ATA_PROGRAM_ID,
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
        "dependencies": [{
            "role": "CPI target (token account "
                    "initialization)",
            "program_id": TOKEN_PROGRAM_ID,
            "elf_sha256": token_sha,
            "pin_source": "proof/receipts/"
                          "spl-token-2026-12-23.json "
                          "program.bytecode_sha256; the leg "
                          "refuses dependency bytes that do "
                          "not hash to this pin",
        }],
        "keys": {role: chain.b58encode(keys[role])
                 for role in ("payer", "mallory", "mint",
                              "mint2", "mint3", "mint_uninit")},
        "key_note": "deterministic throwaway keys, funded only "
                    "inside the local LiteSVM instance; never "
                    "fund them on a real cluster",
        "derivations": derivations,
        "cases": compared,
        "cases_matched": sum(c["match"] for c in compared),
        "cases_total": len(compared),
        "all_match": all(c["match"] for c in compared),
        "invariants": [
            "every program-created ATA is bound to exactly "
            "the wallet and mint its address derives from "
            "(seeds [wallet, token program, mint] under the "
            "ATA program), amount zero, initialized, after "
            "every case (exercised on these cases, not "
            "proved)",
            "CreateIdempotent on an existing correct account "
            "changes no modeled bytes or lamports; Create "
            "(including legacy empty data) refuses it",
            "every refusal leaves all modeled accounts "
            "byte-identical with lamports unmoved",
            "created ATAs all hold equal lamports (LiteSVM "
            "rent parameters; no mainnet rent figure is "
            "claimed)",
        ],
        "notes": [
            "empty instruction data is Create, not "
            "CreateIdempotent, on the pinned bytes",
            "the wallet never signs in these cases, "
            "including an off-curve PDA wallet; only the "
            "payer signs",
        ],
        "unchecked": [
            "RecoverNested and nested-ATA recovery",
            "the Token-2022 ATA path (extension-sized "
            "accounts, transfer-hook mints); this leg CPIs "
            "into SPL Token only",
            "wallets, mints and account shapes outside the "
            "fixed case sequence; agreement is per case, "
            "not over all inputs",
            "behavior under a validator (consensus, block "
            "production, mainnet state) and mainnet rent "
            "amounts",
            "whether the deployed bytes correspond to any "
            "source; the model is written from the "
            "instruction formats and layouts, not from the "
            "program's source",
        ],
        "not": ["validator consensus", "block production",
                "mainnet state", "a proof over all inputs",
                "source correspondence", "an audit"],
    }


def run_behavior(program_id, elf, dependency_elf=None):
    """Behavior leg for a program, or None if none is modeled.

    dependency_elf carries the pinned CPI-target ELF for
    legs that need one (ATA -> SPL Token)."""
    if program_id in (TOKEN_PROGRAM_ID,
                      TOKEN_2022_PROGRAM_ID):
        return run_token_behavior(elf, program_id)
    if program_id == ATA_PROGRAM_ID:
        return run_ata_behavior(elf, dependency_elf)
    return None


def modeled_programs():
    return [TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID,
            ATA_PROGRAM_ID]
