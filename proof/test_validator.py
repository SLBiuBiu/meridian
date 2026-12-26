"""Local validator execution leg. Original.

Boots a local validator, deploys the checked-in settlement ELF
with the upgradeable loader (buffer/write/deploy instructions
directly, no CLI), executes createAccount/open/settle (plus an
over-cap refusal) as signed transactions, then reads the program
and programdata accounts back over RPC and ties the deployed ELF
hash and upgrade authority to the checked-in ELF and the
throwaway deployer key. Then the lifecycle leg upgrades the
program to a same-length variant ELF (one log-string byte,
standing in for a new build), executes the upgraded bytes,
rotates the upgrade authority (SetAuthorityChecked), and sets
it to none; the first receipt's ELF and authority pins must
read stale after the upgrade and the rotation, and the program
ends immutable. Before the upgrade, wrong-authority upgrade /
set-authority, an unsigned checked rotation, and a buffer
written under another authority are all refused with bytes,
authority, and the first receipt unchanged. ExtendProgram and
Close (ProgramData and buffer, plus a wrong-authority close
refusal) run on a throwaway program. Per-transaction slot,
fee, compute units, and log tail are captured from
getTransaction where the backend provides them.

Then the pinned real Memo ELF leg: the exact deployed bytes
pinned by proof/receipts/memo-v2-2026-12-23.json (checked in
as proof/fixtures/memo-v2.so, sha256 asserted against
memo_bridge.MEMO_ELF_SHA256 before use) are preloaded at the
canonical Memo program id and executed as signed transactions
-- valid signer, multibyte UTF-8, overlong and surrogate
rejections, unsigned account, unsigned second account, and
zero accounts valid/invalid -- with each outcome and error
kind compared against the Lean model's Python mirror
(memo_bridge.memo_model_full). The program account is read
back over RPC, tied to the pin, and a receipt issued against
the local validator for the canonical id must verify fresh.
Preload, not loader deploy, stated plainly: the Memo ELF is
sBPF v0 under the immutable loader, and the current
upgradeable loader refuses pre-v3 deploys, so the bytes enter
genesis state directly (Agave --bpf-program; Surfpool
surfnet_setAccount cheatcode, owner BPFLoader2, executable).
That exercises validator execution of the real bytes and the
receipt read path at the canonical id; it does not exercise
deploying them, and says nothing about mainnet beyond the
hash pin the fixture is checked against.

Backends: Surfpool offline (default when present; LiteSVM-based
local validator replacement, RPC transactions processed
in-process, not Agave consensus) or Agave solana-test-validator.
In the VM this was built in, Agave could not take transactions:
>= 3.1 panics asserting io_uring, and UDP send is blocked so RPC
to TPU forwarding never lands; 3.0.14 boots and produces slots
but user transactions never land there either. The Agave path is
kept for machines without those blocks and is labelled as such
in the output; do not read a Surfpool run as Agave consensus.

Labels, plainly: local only, no mainnet state, no real funds,
throwaway keys. It proves the deploy/execute/read path a receipt
needs; it says nothing about any mainnet program.

Signing is a small pure-Python Ed25519 (RFC 8032) so the leg needs
no extra packages; it is checked against the RFC test vector in
tests/test_proof_test_validator.py. Throwaway keys only: do not
sign anything of value with this code.

Run: python3 proof/test_validator.py
Needs the Agave toolchain: MERIDIAN_SOLANA_BIN, PATH, or
~/workspace/solana-home/.local/share/solana/install/active_release/bin
or ~/.local/share/solana/install/active_release/bin.
"""
import base64
import hashlib
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import chain
import compiled_program
import memo_bridge
import receipt as receipt_mod

HERE = Path(__file__).resolve().parent
SYSTEM_PROGRAM = "11111111111111111111111111111111"

# --- Ed25519 (RFC 8032), throwaway keys only -----------------------

_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q:
        x = x * _I % _Q
    if x % 2:
        x = _Q - x
    return x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_B = (_xrecover(_BY), _BY)


def _edwards(p, q):
    x1, y1 = p
    x2, y2 = q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(p, e):
    if e == 0:
        return 0, 1
    q = _scalarmult(p, e // 2)
    q = _edwards(q, q)
    if e & 1:
        q = _edwards(q, p)
    return q


def _encode_point(p):
    x, y = p
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, "little")


def ed25519_public_key(seed):
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pub = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + msg) % _L
    r_point = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(r_point + pub + msg) * a) % _L
    return r_point + s.to_bytes(32, "little")


class Keypair:
    def __init__(self, seed=None):
        self.seed = seed or secrets.token_bytes(32)
        self.pubkey = ed25519_public_key(self.seed)

    @property
    def address(self):
        return chain.b58encode(self.pubkey)

    def write_file(self, path):
        Path(path).write_text(json.dumps(
            list(self.seed + self.pubkey)))

    def sign(self, msg):
        return ed25519_sign(self.seed, msg)


# --- legacy transaction serialization ------------------------------

def _compact_u16(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def build_transaction(fee_payer, signers, instructions, blockhash):
    """instructions: [(program_id_bytes, [(pubkey_bytes, signer,
    writable)], data)]. Returns signed legacy tx bytes."""
    metas = {}

    def note(pubkey, signer, writable):
        old = metas.get(pubkey, (False, False))
        metas[pubkey] = (old[0] or signer, old[1] or writable)

    note(fee_payer.pubkey, True, True)
    for program_id, accounts, _ in instructions:
        note(program_id, False, False)
        for pubkey, signer, writable in accounts:
            note(pubkey, signer, writable)
    # Solana ordering: signer+writable, signer+readonly,
    # nonsigner+writable, nonsigner+readonly; fee payer first.
    def rank(item):
        pubkey, (signer, writable) = item
        return (0 if pubkey == fee_payer.pubkey else 1,
                0 if signer else 2, 0 if writable else 1)

    keys = [k for k, _ in sorted(metas.items(), key=rank)]
    index = {k: i for i, k in enumerate(keys)}
    num_signers = sum(1 for k in keys if metas[k][0])
    num_ro_signed = sum(1 for k in keys
                        if metas[k][0] and not metas[k][1])
    num_ro_unsigned = sum(1 for k in keys
                          if not metas[k][0] and not metas[k][1])
    msg = bytes([num_signers, num_ro_signed, num_ro_unsigned])
    msg += _compact_u16(len(keys)) + b"".join(keys) + blockhash
    msg += _compact_u16(len(instructions))
    for program_id, accounts, data in instructions:
        msg += bytes([index[program_id]])
        msg += _compact_u16(len(accounts))
        msg += bytes(index[a[0]] for a in accounts)
        msg += _compact_u16(len(data)) + data
    by_pubkey = {kp.pubkey: kp for kp in signers}
    sigs = [by_pubkey[k].sign(msg) for k in keys[:num_signers]]
    return _compact_u16(len(sigs)) + b"".join(sigs) + msg


# --- upgradeable loader deploy (no CLI) ---------------------------
# The solana CLI deploy path would not confirm its allocation tx
# against this VM's test validator (confirmed-commitment lag), so
# deploy is done with loader instructions directly: create buffer,
# initialize, write ELF in chunks, deploy with max data len.

LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
RENT_SYSVAR = "SysvarRent111111111111111111111111111111111"
CLOCK_SYSVAR = "SysvarC1ock11111111111111111111111111111111"
BUFFER_METADATA_LEN = 37


def _is_on_curve(pubkey):
    y = int.from_bytes(pubkey, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return False
    # x^2 = (y^2 - 1) / (d y^2 + 1); on curve iff rhs is a
    # quadratic residue (or zero with sign bit clear).
    rhs = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    if rhs == 0:
        return not (pubkey[31] >> 7)
    return pow(rhs, (_Q - 1) // 2, _Q) == 1


def find_program_address(seeds, program_id):
    for bump in range(255, -1, -1):
        digest = hashlib.sha256(
            b"".join(seeds) + bytes([bump]) + program_id
            + b"ProgramDerivedAddress").digest()
        if not _is_on_curve(digest):
            return digest, bump
    raise RuntimeError("no PDA bump found")


def write_buffer(url, payer, elf, authority=None):
    """Create + initialize + fill a loader buffer. The buffer
    authority defaults to the payer; a different authority is
    how the buffer-authority-mismatch refusal is produced.
    Returns (buffer_kp, steps); a failed write is the last
    step."""
    authority = authority or payer
    loader = chain.b58decode(LOADER)
    buffer_kp = Keypair()
    space = BUFFER_METADATA_LEN + len(elf)
    rent = _rpc(url, "getMinimumBalanceForRentExemption", [space])
    steps = []
    sig, status = _send(url, payer, [payer, buffer_kp], [(
        chain.b58decode(SYSTEM_PROGRAM),
        [(payer.pubkey, True, True),
         (buffer_kp.pubkey, True, True)],
        struct.pack("<IQQ", 0, rent, space) + loader)])
    steps.append({"step": "createBuffer", "sig": sig,
                  "err": status.get("err")})
    sig, status = _send(url, payer, [payer, authority], [(
        loader,
        [(buffer_kp.pubkey, False, True),
         (authority.pubkey, True, False)],
        struct.pack("<I", 0))])  # InitializeBuffer
    steps.append({"step": "initializeBuffer", "sig": sig,
                  "err": status.get("err")})
    chunk = 900
    for offset in range(0, len(elf), chunk):
        part = elf[offset:offset + chunk]
        sig, status = _send(url, payer, [payer, authority], [(
            loader,
            [(buffer_kp.pubkey, False, True),
             (authority.pubkey, True, False)],
            struct.pack("<IIQ", 1, offset, len(part)) + part)])
        if status.get("err") is not None:
            steps.append({"step": f"write@{offset}", "sig": sig,
                          "err": status.get("err")})
            return buffer_kp, steps
    steps.append({"step": f"write x{-(-len(elf) // chunk)}",
                  "err": None})
    return buffer_kp, steps


def deploy_program(url, payer, program_kp, elf):
    loader = chain.b58decode(LOADER)
    buffer_kp, steps = write_buffer(url, payer, elf)
    if any(step["err"] is not None for step in steps):
        return steps
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    # Program account: 36 bytes, owned by loader, program keypair
    # signs its creation.
    rent36 = _rpc(url, "getMinimumBalanceForRentExemption", [36])
    sig, status = _send(url, payer, [payer, program_kp], [(
        chain.b58decode(SYSTEM_PROGRAM),
        [(payer.pubkey, True, True),
         (program_kp.pubkey, True, True)],
        struct.pack("<IQQ", 0, rent36, 36) + loader)])
    steps.append({"step": "createProgramAccount", "sig": sig,
                  "err": status.get("err")})
    if status.get("err") is not None:
        return steps
    sig, status = _send(url, payer, [payer, program_kp], [(
        loader,
        [(payer.pubkey, True, True),
         (programdata, False, True),
         (program_kp.pubkey, True, True),
         (buffer_kp.pubkey, False, True),
         (chain.b58decode(RENT_SYSVAR), False, False),
         (chain.b58decode(CLOCK_SYSVAR), False, False),
         (chain.b58decode(SYSTEM_PROGRAM), False, False),
         (payer.pubkey, True, False)],
        struct.pack("<IQ", 2, len(elf)))])  # DeployWithMaxDataLen
    steps.append({"step": "deploy", "sig": sig,
                  "err": status.get("err")})
    return steps


# --- program lifecycle: upgrade, rotate authority, go immutable ---
# The receipt thesis, exercised on validator state: a receipt
# pinned to the first deploy must read stale after an upgrade
# (ELF hash moves), stale again after an authority rotation
# (authority moves, bytes do not), and the program must end
# immutable when the authority is set to none.

def upgraded_variant(elf):
    """A same-length variant standing in for a new build: one
    byte of a log string in .rodata changes, code paths do not.
    Labelled as a stand-in wherever the result is reported; a
    real second build would change more bytes, not fewer."""
    old = b"channel opened: cap "
    assert elf.count(old) == 1, "log string anchor moved"
    return elf.replace(old, b"channel opened; cap ")


def upgrade_instruction(program_kp, buffer_kp, spill_pubkey,
                        authority_pubkey):
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (program_kp.pubkey, False, True),
             (buffer_kp.pubkey, False, True),
             (spill_pubkey, False, True),
             (chain.b58decode(RENT_SYSVAR), False, False),
             (chain.b58decode(CLOCK_SYSVAR), False, False),
             (authority_pubkey, True, False)],
            struct.pack("<I", 3))  # Upgrade


def set_authority_instruction(program_kp, authority_pubkey,
                              new_authority_pubkey):
    """Loader SetAuthority (variant 4). The new authority is
    an account reference, not instruction data; omitting it
    makes the program immutable."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    accounts = [(programdata, False, True),
                (authority_pubkey, True, False)]
    if new_authority_pubkey is not None:
        accounts.append((new_authority_pubkey, False, False))
    return (loader, accounts, struct.pack("<I", 4))


def set_authority_checked_instruction(program_kp,
                                      current_pubkey,
                                      new_pubkey,
                                      new_signer=True):
    """Loader SetAuthorityChecked (variant 7): like
    SetAuthority, but the new authority must also sign.
    new_signer=False produces the missing-signature refusal."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (current_pubkey, True, False),
             (new_pubkey, new_signer, False)],
            struct.pack("<I", 7))


def extend_program_instruction(program_kp, payer_pubkey,
                               additional_bytes):
    """Loader ExtendProgram (variant 6): grow ProgramData by
    additional_bytes (minimum 10240 under current rules),
    payer funds the rent difference. Note: a future feature
    gate removes this variant and Upgrade auto-resizes; the
    leg records observed behavior rather than assuming."""
    loader = chain.b58decode(LOADER)
    programdata, _bump = find_program_address(
        [program_kp.pubkey], loader)
    return (loader,
            [(programdata, False, True),
             (program_kp.pubkey, False, True),
             (chain.b58decode(SYSTEM_PROGRAM), False, False),
             (payer_pubkey, True, True)],
            struct.pack("<II", 6, additional_bytes))


def close_instruction(account_pubkey, recipient_pubkey,
                      authority_pubkey, program_kp=None):
    """Loader Close (variant 5): close a buffer, or a
    ProgramData account (program account reference required),
    returning lamports to the recipient. Authority must sign."""
    loader = chain.b58decode(LOADER)
    accounts = [(account_pubkey, False, True),
                (recipient_pubkey, False, True),
                (authority_pubkey, True, False)]
    if program_kp is not None:
        accounts.append((program_kp.pubkey, False, True))
    return (loader, accounts, struct.pack("<I", 5))


def parse_tx_evidence(result):
    """getTransaction result -> slot/fee/CU/log tail. Pure, so
    the shape is unit-tested without a validator. Missing
    meta fields stay None: evidence is recorded where the
    backend provides it, never invented."""
    if not result:
        return {"available": False, "slot": None, "fee": None,
                "compute_units": None, "err": None,
                "log_tail": []}
    meta = result.get("meta") or {}
    logs = meta.get("logMessages") or []
    return {"available": True,
            "slot": result.get("slot"),
            "fee": meta.get("fee"),
            "compute_units": meta.get("computeUnitsConsumed"),
            "err": meta.get("err"),
            "log_tail": logs[-3:]}


# --- pinned real Memo ELF leg --------------------------------------
# Fixture provenance: the deployed account bytes at the canonical
# Memo id, fetched read-only and checked in only because their
# sha256 equals the pin in proof/receipts/memo-v2-2026-12-23.json
# (memo_bridge.MEMO_ELF_SHA256); the leg re-asserts that hash
# before preloading, so a swapped fixture fails instead of
# executing. Anyone can re-fetch the account and compare hashes.

MEMO_FIXTURE = HERE / "fixtures" / "memo-v2.so"
MEMO_LOADER = "BPFLoader2111111111111111111111111111111111"


def memo_cases(payer_pubkey, other_pubkey):
    """(label, signers, accounts, data) rows for the Memo leg.
    signers is the model's view of the account list; expected
    outcome/error kind come from memo_bridge.memo_model_full,
    never hand-written here. other_pubkey never signs."""
    return [
        ("valid-signer", (True,),
         [(payer_pubkey, True, False)], b"hi meridian"),
        ("valid-multibyte-signer", (True,),
         [(payer_pubkey, True, False)],
         "caf\u00e9 \u2014 ok".encode()),
        ("invalid-overlong-signer", (True,),
         [(payer_pubkey, True, False)], b"\xc0\x80"),
        ("invalid-surrogate-signer", (True,),
         [(payer_pubkey, True, False)], b"\xed\xa0\x80"),
        ("unsigned-account", (False,),
         [(other_pubkey, False, False)], b"hi"),
        ("unsigned-second", (True, False),
         [(payer_pubkey, True, False),
          (other_pubkey, False, False)], b"hi"),
        ("zero-accounts-valid", (), [], b"hi"),
        ("zero-accounts-invalid", (), [], b"\xff"),
    ]


def instruction_error_kind(err):
    """getSignatureStatuses err -> error kind string or None.
    Pure, so the shape is unit-tested without a validator."""
    if not err:
        return None
    detail = err.get("InstructionError") \
        if isinstance(err, dict) else None
    if isinstance(detail, list) and len(detail) == 2:
        kind = detail[1]
        if isinstance(kind, str):
            return kind
        if isinstance(kind, dict) and kind:
            return next(iter(kind))
    return str(err)


def _memo_leg(url, payer):
    """Execute the preloaded pinned Memo ELF and tie it back.

    Preload happens at validator start (see run()); this leg
    only sends transactions and reads state back."""
    elf = MEMO_FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    memo_key = chain.b58decode(memo_bridge.MEMO_PROGRAM_ID)
    other = Keypair().pubkey
    rows = []
    for label, signers, accounts, data in memo_cases(
            payer.pubkey, other):
        model = memo_bridge.memo_model_full(signers, data)
        sig, status = _send(url, payer, [payer],
                            [(memo_key, accounts, data)])
        err = status.get("err")
        actual_kind = instruction_error_kind(err)
        rows.append({
            "label": label,
            "signers": list(signers),
            "data_hex": data.hex(),
            "sig": sig,
            "err": err,
            "model_ok": model["ok"],
            "actual_ok": err is None,
            "model_error_kind": model["error_kind"],
            "actual_error_kind": actual_kind,
            "agree": model["ok"] == (err is None)
                     and model["error_kind"] == actual_kind,
            "evidence": _tx_evidence(url, sig),
        })
    info = _read_program(
        url, memo_bridge.MEMO_PROGRAM_ID,
        lambda i: i.get("bytecode_sha256")
        == memo_bridge.MEMO_ELF_SHA256)
    tie = chain.tie(memo_bridge.MEMO_PROGRAM_ID,
                    memo_bridge.MEMO_ELF_SHA256, url, fetched=info)
    receipt = receipt_mod.build_receipt(
        memo_bridge.MEMO_PROGRAM_ID, url,
        label="local validator pinned Memo (preload)",
        commitment="confirmed")
    verdict = _receipt_verdict(url, receipt, "fresh")
    return {
        "program_id": memo_bridge.MEMO_PROGRAM_ID,
        "fixture": "proof/fixtures/memo-v2.so",
        "elf_bytes": len(elf),
        "elf_sha256": elf_sha,
        "pin_sha256": memo_bridge.MEMO_ELF_SHA256,
        "fixture_matches_pin":
            elf_sha == memo_bridge.MEMO_ELF_SHA256,
        "sbpf_version": elf[0x30] if len(elf) > 0x30 else None,
        "loader_deploy_attempted": False,
        "note": "preloaded into genesis state at the canonical "
                "id, not deployed through the upgradeable "
                "loader: the ELF is sBPF v0 under the immutable "
                "loader and the current upgradeable loader "
                "refuses pre-v3 deploys. Execution and the "
                "receipt read path are exercised on the real "
                "pinned bytes; deploying them is not",
        "readback": {
            "found": info.get("found"),
            "owner": info.get("owner"),
            "loader": info.get("loader"),
            "executable": info.get("executable"),
            "bytecode_len": info.get("bytecode_len"),
            "bytecode_sha256": info.get("bytecode_sha256"),
            # Agave genesis preload wraps the ELF in the
            # upgradeable loader with the system program as
            # authority, which cannot sign an upgrade; report
            # that as no usable authority and keep the raw value.
            "upgrade_authority": None if info.get(
                "upgrade_authority") in (
                    None, "11111111111111111111111111111111")
                else info.get("upgrade_authority"),
            "upgrade_authority_raw": info.get("upgrade_authority"),
        },
        "tie_verdict": tie["verdict"],
        "receipt_verdict": verdict["verdict"],
        "receipt_elf_sha256":
            receipt["program"]["bytecode_sha256"],
        "cases": rows,
        "all_agree": all(r["agree"] for r in rows),
    }


def _tx_evidence(url, sig, tries=20):
    for _ in range(tries):
        try:
            result = _rpc(url, "getTransaction", [sig, {
                "encoding": "json", "commitment": "confirmed",
                "maxSupportedTransactionVersion": 0}])
        except (OSError, RuntimeError, ValueError):
            result = None
        if result:
            return parse_tx_evidence(result)
        time.sleep(0.5)
    return parse_tx_evidence(None)


def _account_state(url, address):
    """(lamports, data_len) at processed commitment (the
    transactions above are already confirmed processed;
    confirmed reads lag a fresh validator and would report
    pre-extend / pre-close state), or (0, 0) when the
    account is absent/closed."""
    value = _rpc(url, "getAccountInfo", [address, {
        "encoding": "base64", "commitment": "processed"}])["value"]
    if value is None:
        return 0, 0
    return value["lamports"], len(base64.b64decode(
        value["data"][0]))


def _read_program(url, program_id, predicate, tries=60):
    info = {"found": False}
    for _ in range(tries):
        info = chain.program_bytes(
            program_id, url, commitment="confirmed")
        if info.get("found") and predicate(info):
            return info
        time.sleep(1)
    return info


# --- toolchain + validator process ---------------------------------

def find_solana_bin():
    env = os.environ.get("MERIDIAN_SOLANA_BIN")
    candidates = [Path(env)] if env else []
    found = shutil.which("solana-test-validator")
    if found:
        candidates.append(Path(found).parent)
    candidates += [
        # Agave >= 3.1 hard-asserts io_uring on Linux and panics
        # where seccomp blocks it; 3.0.x runs in such VMs.
        Path.home() / "workspace" / "solana-home-3.0" / ".local"
        / "share" / "solana" / "install" / "active_release" / "bin",
        Path.home() / "workspace" / "solana-home" / ".local"
        / "share" / "solana" / "install" / "active_release" / "bin",
        Path.home() / ".local" / "share" / "solana" / "install"
        / "active_release" / "bin",
    ]
    for cand in candidates:
        if (cand / "solana-test-validator").exists() \
                and (cand / "solana").exists():
            return cand
    return None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _rpc(url, method, params, timeout=30):
    return chain.rpc(method, params, url, timeout=timeout)


def _wait_health(url, proc, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(
                f"test-validator exited early rc={proc.returncode}")
        try:
            if _rpc(url, "getHealth", [], timeout=5) == "ok":
                return
        except (OSError, RuntimeError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("test-validator did not become healthy")


def _confirm(url, sig, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = _rpc(url, "getSignatureStatuses",
                   [[sig], {"searchTransactionHistory": True}])
        status = out["value"][0]
        if status and status.get("confirmationStatus") in (
                "processed", "confirmed", "finalized"):
            return status
        time.sleep(0.5)
    raise RuntimeError(f"tx {sig} not confirmed in {timeout}s")


def _send(url, fee_payer, signers, instructions):
    blockhash = chain.b58decode(_rpc(
        url, "getLatestBlockhash",
        [{"commitment": "processed"}])["value"]["blockhash"])
    tx = build_transaction(fee_payer, signers, instructions,
                           blockhash)
    sig = _rpc(url, "sendTransaction",
               [base64.b64encode(tx).decode(),
                {"encoding": "base64", "skipPreflight": True,
                 "preflightCommitment": "processed"}])
    return sig, _confirm(url, sig)


def find_surfpool():
    env = os.environ.get("MERIDIAN_SURFPOOL_BIN")
    candidates = [Path(env)] if env else []
    found = shutil.which("surfpool")
    if found:
        candidates.append(Path(found))
    candidates.append(Path.home() / "workspace" / "surfpool-home"
                      / ".local" / "bin" / "surfpool")
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def _receipt_verdict(url, receipt, expected, tries=30):
    """Poll receipt.py verify at confirmed commitment.

    Confirmed reads can lag a just-landed upgrade or rotation
    by a slot or two; the verdict sequence is only meaningful
    once the read catches up, so poll for the expected verdict
    and return the last result either way.
    """
    result = None
    for _ in range(tries):
        result = receipt_mod.verify_receipt(
            receipt, url, commitment="confirmed")
        if result["verdict"] == expected:
            break
        time.sleep(1)
    return {
        "verdict": result["verdict"],
        "tie": result["tie"]["verdict"],
        "staleness": result["staleness"]["status"],
        "authority_changes": result.get("authority_changes"),
        "metadata_changes": result.get("metadata_changes"),
    }


def run(elf_path=None, cap=1_000_000, settle_to=400_000,
        keep_ledger=False, backend=None):
    """Full local run. Returns a JSON-able receipt leg dict.

    Backend: "surfpool" (offline, LiteSVM-based local validator
    replacement; RPC txs processed in-process) or "agave"
    (solana-test-validator; needs UDP for TPU forwarding and, on
    Agave >= 3.1, io_uring -- both blocked in some VMs, which is
    why surfpool is the default when present)."""
    backend = backend or os.environ.get(
        "MERIDIAN_VALIDATOR_BACKEND") or (
            "surfpool" if find_surfpool() else "agave")
    solana_bin = find_solana_bin()
    surfpool = find_surfpool()
    if backend == "agave" and solana_bin is None:
        return {"level": "not-run",
                "reason": "solana-test-validator not found; set "
                          "MERIDIAN_SOLANA_BIN"}
    if backend == "surfpool" and surfpool is None:
        return {"level": "not-run",
                "reason": "surfpool not found; set "
                          "MERIDIAN_SURFPOOL_BIN"}
    elf_path = Path(elf_path) if elf_path \
        else compiled_program.CHECKED_IN_SO
    elf = elf_path.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    # e_flags low byte is the sBPF version. Current clusters
    # only accept v3 deploys, so fail loudly before deploying
    # anything else instead of reading a loader rejection as a
    # lifecycle result.
    sbpf_version = elf[0x30] if len(elf) > 0x30 else None
    if sbpf_version != 3:
        return {"level": "not-run",
                "reason": f"settlement ELF is sBPF v"
                          f"{sbpf_version}, not v3; current "
                          "clusters reject pre-v3 deploys"}
    # The Memo fixture must be the pinned deployed bytes before
    # anything preloads it; a mismatch is a hard stop, not a
    # leg that quietly executes other bytes.
    memo_elf = MEMO_FIXTURE.read_bytes()
    if hashlib.sha256(memo_elf).hexdigest() \
            != memo_bridge.MEMO_ELF_SHA256:
        return {"level": "memo-fixture-pin-mismatch",
                "reason": "proof/fixtures/memo-v2.so sha256 "
                          "does not match the pinned Memo ELF "
                          "hash; refusing to preload it"}

    rpc_port, faucet_port, gossip_port = (_free_port() for _ in range(3))
    url = f"http://127.0.0.1:{rpc_port}"
    payer, program_kp, channel_kp = Keypair(), Keypair(), Keypair()
    provider = Keypair().pubkey

    with tempfile.TemporaryDirectory(prefix="meridian-validator-") \
            as tmp:
        tmp = Path(tmp)
        payer.write_file(tmp / "payer.json")
        program_kp.write_file(tmp / "program.json")
        # Genesis-fund the throwaway payer. The faucet airdrop path
        # fails in this VM (TransactionDataTooLarge from the RPC
        # faucet client), and genesis funding is deterministic.
        (tmp / "payer-account.json").write_text(json.dumps({
            "pubkey": payer.address,
            "account": {"lamports": 10_000_000_000,
                        "data": ["", "base64"],
                        "owner": SYSTEM_PROGRAM,
                        "executable": False, "rentEpoch": 0}}))
        log = open(tmp / "validator.log", "wb")
        if backend == "surfpool":
            cmd = [str(surfpool), "start", "--offline",
                   "--no-tui", "--no-deploy",
                   "--port", str(rpc_port),
                   "--ws-port", str(faucet_port),
                   "--airdrop", payer.address,
                   "--airdrop-amount", "10000000000"]
            env = dict(os.environ, NO_DNA="1")
        else:
            cmd = [str(solana_bin / "solana-test-validator"),
                   "--reset", "--ledger", str(tmp / "ledger"),
                   "--rpc-port", str(rpc_port),
                   "--faucet-port", str(faucet_port),
                   "--gossip-port", str(gossip_port),
                   "--account", payer.address,
                   str(tmp / "payer-account.json"),
                   # Genesis preload of the pinned Memo bytes at
                   # the canonical id, upgrades disabled; the
                   # upgradeable loader refuses this v0 ELF.
                   "--bpf-program", memo_bridge.MEMO_PROGRAM_ID,
                   str(MEMO_FIXTURE), "--quiet"]
            env = None
        proc = subprocess.Popen(cmd, stdout=log,
                                stderr=subprocess.STDOUT, env=env,
                                cwd=tmp)
        try:
            _wait_health(url, proc)
            if backend == "surfpool":
                # Same genesis-state preload as Agave's
                # --bpf-program, via Surfpool's cheatcode:
                # canonical id, immutable-loader owner,
                # executable, exact pinned bytes. Labelled a
                # cheatcode wherever the result is reported.
                _rpc(url, "surfnet_setAccount", [
                    memo_bridge.MEMO_PROGRAM_ID, {
                        "lamports": 1_000_000_000,
                        "data": memo_elf.hex(),
                        "executable": True,
                        "owner": MEMO_LOADER,
                        "rentEpoch": 0}])
            # Confirmed commitment lags processed by ~30 slots on
            # a fresh test validator; a confirmed blockhash is not
            # in the queue yet and txs die BlockhashNotFound.
            # Warm up, then use processed throughout.
            if backend == "agave":
                deadline = time.time() + 120
                while time.time() < deadline:
                    if _rpc(url, "getSlot",
                            [{"commitment": "confirmed"}]) > 10:
                        break
                    time.sleep(1)
            version = _rpc(url, "getVersion", [])
            balance = _rpc(url, "getBalance",
                           [payer.address])["value"]
            if balance < 1_000_000_000:
                raise RuntimeError(
                    f"genesis payer balance too low: {balance}")

            deploy_steps = deploy_program(
                url, payer, program_kp, elf)
            if any(step["err"] is not None
                   for step in deploy_steps):
                return {"level": "deploy-failed",
                        "steps": deploy_steps}
            program_id = program_kp.address
            program_bytes = program_kp.pubkey

            rent = _rpc(url, "getMinimumBalanceForRentExemption",
                        [compiled_program.CHANNEL_LEN])
            steps = []
            create = (struct.pack("<IQQ", 0, rent,
                                  compiled_program.CHANNEL_LEN)
                      + program_bytes)
            sig, status = _send(url, payer, [payer, channel_kp], [(
                chain.b58decode(SYSTEM_PROGRAM),
                [(payer.pubkey, True, True),
                 (channel_kp.pubkey, True, True)], create)])
            steps.append({"step": "createAccount", "sig": sig,
                          "err": status.get("err")})
            sig, status = _send(url, payer, [payer], [(
                program_bytes,
                [(payer.pubkey, True, True),
                 (provider, False, False),
                 (channel_kp.pubkey, False, True)],
                b"\x00" + struct.pack("<Q", cap))])
            steps.append({"step": "open", "sig": sig,
                          "err": status.get("err")})
            sig, status = _send(url, payer, [payer], [(
                program_bytes,
                [(channel_kp.pubkey, False, True),
                 (provider, False, False)],
                b"\x01" + struct.pack("<QQ", settle_to, 1))])
            steps.append({"step": "settle", "sig": sig,
                          "err": status.get("err")})
            sig, status = _send(url, payer, [payer], [(
                program_bytes,
                [(channel_kp.pubkey, False, True),
                 (provider, False, False)],
                b"\x01" + struct.pack("<QQ", cap + 1, 2))])
            steps.append({"step": "settle-over-cap", "sig": sig,
                          "err": status.get("err")})

            acct = _rpc(url, "getAccountInfo",
                        [channel_kp.address,
                         {"encoding": "base64",
                          "commitment": "confirmed"}])["value"]
            channel = compiled_program.parse_channel(
                base64.b64decode(acct["data"][0]))

            # Receipt read: deployed bytes + authority from RPC,
            # tied against the checked-in ELF hash.
            # Default RPC commitment is finalized, which lags a
            # fresh test validator by ~32 slots; the program
            # account reads not-found there. Read confirmed and
            # poll briefly.
            info = {"found": False}
            for _ in range(60):
                info = chain.program_bytes(
                    program_id, url, commitment="confirmed")
                if info.get("found"):
                    break
                time.sleep(1)
            tie = chain.tie(program_id, elf_sha, url, fetched=info)
            slot = _rpc(url, "getSlot",
                        [{"commitment": "confirmed"}])
            # Real receipt verdicts, produced by receipt.py
            # itself against validator state at confirmed
            # commitment, not hand-compared hash/authority.
            # The receipt's rpc_url is this local validator;
            # it is a lifecycle artifact, never a mainnet
            # receipt.
            receipt1 = receipt_mod.build_receipt(
                program_id, url, label="local validator "
                "settlement (lifecycle)", commitment="confirmed")
            receipt_verdicts = [_receipt_verdict(
                url, receipt1, "fresh")]

            # Lifecycle: upgrade to a variant ELF, execute the
            # upgraded bytes, rotate the upgrade authority, then
            # set it to none. Each transition is read back over
            # RPC; the first receipt's pins must mismatch after
            # the upgrade and after the rotation.
            variant = upgraded_variant(elf)
            variant_sha = hashlib.sha256(variant).hexdigest()
            buffer_kp, buffer_steps = write_buffer(
                url, payer, variant)
            life_steps = [{"step": "upgradeBuffer",
                           "err": next(
                               (s["err"] for s in buffer_steps
                                if s["err"] is not None), None)}]
            # Refusals before the happy path: wrong authority
            # cannot upgrade or rotate, a checked rotation
            # without the new authority signing fails, and a
            # buffer written under another authority cannot be
            # upgraded from even by the real authority. After
            # all four, deployed bytes and authority must be
            # unchanged and the first receipt still fresh:
            # "only the authority can upgrade" shown, not
            # assumed.
            mallory = Keypair()
            new_authority = Keypair()
            refusal_steps = []
            sig, status = _send(url, payer, [payer, mallory], [
                upgrade_instruction(program_kp, buffer_kp,
                                    payer.pubkey, mallory.pubkey)])
            refusal_steps.append({
                "step": "upgradeWrongAuthority", "sig": sig,
                "err": status.get("err")})
            sig, status = _send(url, payer, [payer, mallory], [
                set_authority_instruction(
                    program_kp, mallory.pubkey,
                    new_authority.pubkey)])
            refusal_steps.append({
                "step": "setAuthorityWrongAuthority", "sig": sig,
                "err": status.get("err")})
            sig, status = _send(url, payer, [payer], [
                set_authority_checked_instruction(
                    program_kp, payer.pubkey,
                    new_authority.pubkey, new_signer=False)])
            refusal_steps.append({
                "step": "setAuthorityCheckedUnsignedNew",
                "sig": sig, "err": status.get("err")})
            mallory_buffer_kp, mallory_buffer_steps = \
                write_buffer(url, payer, variant,
                             authority=mallory)
            refusal_steps.append({
                "step": "malloryBuffer",
                "err": next(
                    (s["err"] for s in mallory_buffer_steps
                     if s["err"] is not None), None)})
            sig, status = _send(url, payer, [payer], [
                upgrade_instruction(program_kp,
                                    mallory_buffer_kp,
                                    payer.pubkey, payer.pubkey)])
            refusal_steps.append({
                "step": "upgradeBufferAuthorityMismatch",
                "sig": sig, "err": status.get("err")})
            unchanged = _read_program(
                url, program_id,
                lambda i: i.get("bytecode_sha256") == elf_sha
                and i.get("upgrade_authority") == payer.address)
            refusal_receipt = _receipt_verdict(
                url, receipt1, "fresh")
            sig, status = _send(url, payer, [payer], [
                upgrade_instruction(program_kp, buffer_kp,
                                    payer.pubkey, payer.pubkey)])
            life_steps.append({"step": "upgrade", "sig": sig,
                               "err": status.get("err")})
            upgraded = _read_program(
                url, program_id,
                lambda i: i.get("bytecode_sha256") == variant_sha)
            receipt_verdicts.append(_receipt_verdict(
                url, receipt1, "stale"))
            receipt2 = receipt_mod.build_receipt(
                program_id, url, label="local validator "
                "settlement (lifecycle)", commitment="confirmed")
            receipt_verdicts.append(_receipt_verdict(
                url, receipt2, "fresh"))
            # Execute the upgraded bytes: fresh channel, open.
            channel2_kp = Keypair()
            sig, status = _send(url, payer, [payer, channel2_kp], [(
                chain.b58decode(SYSTEM_PROGRAM),
                [(payer.pubkey, True, True),
                 (channel2_kp.pubkey, True, True)], create)])
            life_steps.append({"step": "createAccount2",
                               "sig": sig,
                               "err": status.get("err")})
            sig, status = _send(url, payer, [payer], [(
                program_bytes,
                [(payer.pubkey, True, True),
                 (provider, False, False),
                 (channel2_kp.pubkey, False, True)],
                b"\x00" + struct.pack("<Q", cap))])
            life_steps.append({"step": "openAfterUpgrade",
                               "sig": sig,
                               "err": status.get("err")})
            sig, status = _send(
                url, payer, [payer, new_authority], [
                    set_authority_checked_instruction(
                        program_kp, payer.pubkey,
                        new_authority.pubkey)])
            life_steps.append({"step": "rotateAuthorityChecked",
                               "sig": sig,
                               "err": status.get("err")})
            rotated = _read_program(
                url, program_id,
                lambda i: i.get("upgrade_authority")
                == new_authority.address)
            receipt_verdicts.append(_receipt_verdict(
                url, receipt2, "stale"))
            sig, status = _send(
                url, payer, [payer, new_authority], [
                    set_authority_instruction(
                        program_kp, new_authority.pubkey, None)])
            life_steps.append({"step": "setAuthorityNone",
                               "sig": sig,
                               "err": status.get("err")})
            final = _read_program(
                url, program_id,
                lambda i: i.get("upgrade_authority") is None)
            receipt3 = receipt_mod.build_receipt(
                program_id, url, label="local validator "
                "settlement (lifecycle)", commitment="confirmed")
            receipt_verdicts.append(_receipt_verdict(
                url, receipt3, "fresh"))
            # Enforcement, not just a null read: with the
            # authority set to none, a fresh buffer holding the
            # original ELF is offered as an upgrade signed by
            # the original deployer. The loader must refuse it
            # and the deployed bytes must stay the variant.
            buffer2_kp, buffer2_steps = write_buffer(
                url, payer, elf)
            enforcement_steps = [{
                "step": "upgradeBufferAfterImmutable",
                "err": next(
                    (s["err"] for s in buffer2_steps
                     if s["err"] is not None), None)}]
            sig, status = _send(url, payer, [payer], [
                upgrade_instruction(program_kp, buffer2_kp,
                                    payer.pubkey, payer.pubkey)])
            enforcement_steps.append({
                "step": "upgradeAfterImmutable", "sig": sig,
                "err": status.get("err")})
            after_rejected = _read_program(
                url, program_id,
                lambda i: i.get("upgrade_authority") is None
                and i.get("bytecode_sha256") == variant_sha)
            # Loader completion on a throwaway program: the
            # main program ends immutable and has no authority
            # left to sign a close, so ExtendProgram and Close
            # run here. Extend grows ProgramData space; close
            # returns its lamports and removes the account; a
            # buffer closes the same way, after a wrong-
            # authority close refusal.
            throwaway_kp = Keypair()
            throwaway_steps = deploy_program(
                url, payer, throwaway_kp, elf)
            loader = chain.b58decode(LOADER)
            throwaway_pd, _bump = find_program_address(
                [throwaway_kp.pubkey], loader)
            throwaway_pd_addr = chain.b58encode(throwaway_pd)
            _lamports, space_before = _account_state(
                url, throwaway_pd_addr)
            sig, status = _send(url, payer, [payer], [
                extend_program_instruction(
                    throwaway_kp, payer.pubkey, 10240)])
            extend_step = {"step": "extendProgram", "sig": sig,
                           "err": status.get("err")}
            _lamports, space_after = _account_state(
                url, throwaway_pd_addr)
            payer_before, _space = _account_state(
                url, payer.address)
            sig, status = _send(url, payer, [payer], [
                close_instruction(throwaway_pd, payer.pubkey,
                                  payer.pubkey,
                                  program_kp=throwaway_kp)])
            close_step = {"step": "closeProgramData",
                          "sig": sig, "err": status.get("err")}
            pd_lamports_after, pd_space_after = _account_state(
                url, throwaway_pd_addr)
            payer_after, _space = _account_state(
                url, payer.address)
            close_buffer_kp, _close_buffer_steps = write_buffer(
                url, payer, b"\x7fELF")
            sig, status = _send(url, payer, [payer, mallory], [
                close_instruction(close_buffer_kp.pubkey,
                                  payer.pubkey, mallory.pubkey)])
            close_refusal_step = {
                "step": "closeBufferWrongAuthority", "sig": sig,
                "err": status.get("err")}
            sig, status = _send(url, payer, [payer], [
                close_instruction(close_buffer_kp.pubkey,
                                  payer.pubkey, payer.pubkey)])
            close_buffer_step = {"step": "closeBuffer",
                                 "sig": sig,
                                 "err": status.get("err")}
            buffer_lamports_after, _space = _account_state(
                url, close_buffer_kp.address)
            loader_completion = {
                "throwaway_program_id": throwaway_kp.address,
                "deploy_err": next(
                    (s["err"] for s in throwaway_steps
                     if s["err"] is not None), None),
                "extend": extend_step,
                "programdata_space_before": space_before,
                "programdata_space_after_extend": space_after,
                "extend_grew_space": space_after
                    == space_before + 10240,
                "close_programdata": close_step,
                "programdata_lamports_after_close":
                    pd_lamports_after,
                "programdata_space_after_close": pd_space_after,
                "recipient_lamports_delta":
                    payer_after - payer_before,
                "close_buffer_wrong_authority":
                    close_refusal_step,
                "close_buffer": close_buffer_step,
                "buffer_lamports_after_close":
                    buffer_lamports_after,
                "note": "extend and close exercised on a "
                        "throwaway program; the main lifecycle "
                        "program ends immutable. ExtendProgram "
                        "is current loader behavior; a future "
                        "gate removes it and Upgrade "
                        "auto-resizes, so the claim is "
                        "observed behavior on this backend, "
                        "not a permanent interface promise",
            }
            # Pinned real Memo ELF, preloaded at the canonical
            # id at validator start, executed and tied back.
            memo = _memo_leg(url, payer)
            memo["preload"] = (
                "surfpool surfnet_setAccount cheatcode"
                if backend == "surfpool" else
                "agave genesis --bpf-program")
            # Per-transaction evidence where the backend
            # provides it: slot, fee, compute units, log tail
            # from getTransaction at confirmed commitment.
            evidence_sigs = {}
            for step_list in (steps, life_steps, refusal_steps,
                              enforcement_steps):
                for entry in step_list:
                    if entry.get("sig"):
                        evidence_sigs[entry["step"]] = \
                            entry["sig"]
            evidence_sigs["extendProgram"] = extend_step["sig"]
            evidence_sigs["closeProgramData"] = \
                close_step["sig"]
            tx_evidence = {
                name: _tx_evidence(url, sig)
                for name, sig in evidence_sigs.items()}
            lifecycle = {
                "variant_note": "same-length variant ELF, one "
                                "log-string byte changed; stands "
                                "in for a new build",
                "variant_elf_sha256": variant_sha,
                "steps": life_steps,
                "upgraded_elf_sha256":
                    upgraded.get("bytecode_sha256"),
                "receipt_stale_after_upgrade":
                    upgraded.get("bytecode_sha256") != elf_sha
                    and upgraded.get("bytecode_sha256")
                    == variant_sha,
                "authority_after_rotation":
                    rotated.get("upgrade_authority"),
                "receipt_stale_after_rotation":
                    rotated.get("upgrade_authority")
                    not in (None, payer.address),
                "final_upgrade_authority":
                    final.get("upgrade_authority"),
                "immutable_at_end":
                    final.get("upgrade_authority") is None
                    and final.get("bytecode_sha256")
                    == variant_sha,
                "receipt_verdicts": receipt_verdicts,
                "receipt_verdict_sequence": [
                    v["verdict"] for v in receipt_verdicts],
                "final_receipt_authority":
                    receipt3["program"]["upgrade_authority"],
                "enforcement_steps": enforcement_steps,
                "upgrade_after_immutable_rejected":
                    enforcement_steps[0]["err"] is None
                    and enforcement_steps[1]["err"] is not None,
                "elf_unchanged_after_rejected_upgrade":
                    after_rejected.get("upgrade_authority")
                    is None
                    and after_rejected.get("bytecode_sha256")
                    == variant_sha,
                "refusal_steps": refusal_steps,
                "refusals_all_rejected": all(
                    s["err"] is not None
                    for s in refusal_steps
                    if s["step"] != "malloryBuffer")
                    and refusal_steps[3]["err"] is None,
                "unchanged_after_refusals":
                    unchanged.get("bytecode_sha256") == elf_sha
                    and unchanged.get("upgrade_authority")
                    == payer.address,
                "receipt_fresh_after_refusals":
                    refusal_receipt["verdict"] == "fresh",
                "loader_completion": loader_completion,
                "tx_evidence": tx_evidence,
            }
            return {
                "level": "test-validator",
                "backend": backend,
                "labels": [
                    ("local Surfpool offline only, LiteSVM-based; "
                     "not Agave validator consensus"
                     if backend == "surfpool" else
                     "local solana-test-validator only, one node"),
                    "no mainnet state, no real funds, throwaway keys",
                    "settlement program moves no lamports/tokens; "
                    "escrow transfer is not wired",
                ],
                "validator_version": version,
                "rpc_url": url,
                "slot": slot,
                "program_id": program_id,
                "deployer": payer.address,
                "elf_sha256_checked_in": elf_sha,
                "elf_bytes": len(elf),
                "sbpf_version": sbpf_version,
                "deploy_steps": deploy_steps,
                "steps": steps,
                "channel": channel,
                "channel_owner": acct["owner"],
                "receipt": {
                    "tie": tie,
                    "programdata": info.get("programdata"),
                    "deployed_slot": info.get("deployed_slot"),
                    "upgrade_authority":
                        info.get("upgrade_authority"),
                    "authority_is_deployer":
                        info.get("upgrade_authority")
                        == payer.address,
                    "deployed_elf_sha256":
                        info.get("bytecode_sha256"),
                    "deployed_elf_len": info.get("bytecode_len"),
                    "elf_hash_matches": tie["verdict"] == "match",
                },
                "lifecycle": lifecycle,
                "memo": memo,
            }
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
            log.close()


def main():
    out = run()
    print(json.dumps(out, indent=2))
    life = out.get("lifecycle") or {}
    memo = out.get("memo") or {}
    ok = out.get("level") == "test-validator" \
        and out["receipt"]["elf_hash_matches"] \
        and out["receipt"]["authority_is_deployer"] \
        and all(s["err"] is None for s in out["steps"][:3]) \
        and out["steps"][3]["err"] is not None \
        and all(s["err"] is None for s in life.get("steps", [])) \
        and life.get("receipt_stale_after_upgrade") \
        and life.get("receipt_stale_after_rotation") \
        and life.get("immutable_at_end") \
        and life.get("upgrade_after_immutable_rejected") \
        and life.get("elf_unchanged_after_rejected_upgrade") \
        and life.get("receipt_verdict_sequence") == [
            "fresh", "stale", "fresh", "stale", "fresh"] \
        and life.get("final_receipt_authority") is None \
        and life.get("refusals_all_rejected") \
        and life.get("unchanged_after_refusals") \
        and life.get("receipt_fresh_after_refusals") \
        and (life.get("loader_completion") or {}).get(
            "extend_grew_space") \
        and (life.get("loader_completion") or {}).get(
            "close_programdata", {}).get("err") is None \
        and (life.get("loader_completion") or {}).get(
            "programdata_lamports_after_close") == 0 \
        and (life.get("loader_completion") or {}).get(
            "close_buffer", {}).get("err") is None \
        and (life.get("loader_completion") or {}).get(
            "buffer_lamports_after_close") == 0 \
        and (life.get("loader_completion") or {}).get(
            "close_buffer_wrong_authority", {}).get(
                "err") is not None \
        and memo.get("fixture_matches_pin") \
        and memo.get("all_agree") \
        and len(memo.get("cases", [])) == 8 \
        and memo.get("tie_verdict") == "match" \
        and memo.get("receipt_verdict") == "fresh" \
        and (memo.get("readback") or {}).get(
            "bytecode_sha256") == memo.get("pin_sha256") \
        and (memo.get("readback") or {}).get(
            "upgrade_authority") is None \
        and (out.get("backend") != "agave"
             or ((life.get("tx_evidence") or {}).get(
                     "settle", {}).get("compute_units")
                 or 0) > 0)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    raise SystemExit(main())
