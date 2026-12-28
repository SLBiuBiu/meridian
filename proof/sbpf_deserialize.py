"""Serialized-input deserialization correspondence proved;
three more executions kernel-decided.

Every bridge leg so far fed the pinned Memo ELF a buffer
written by proof/validator.py serialize_input and
kernel-decided the execution, but the serialization itself
was only Python: no Lean statement said what the bytes at
the input base mean, that the deserializer the model
assumes inverts the serializer, or which malformed buffers
parse to what. proof/Sbpf.lean now models the layout
(serializeInput / deserializeInput over SerEntry slots:
u64 count, unique slots with 0xFF marker / flags / key /
owner / lamports / data / 10,240 realloc bytes / alignment
pad / rent epoch, 8-byte duplicate slots, u64 instruction
length, instruction data, program id) and proves:

  deserialize_serialize / parseEntries_serEntries /
  parseUnique_ser
              deserialize after serialize is the identity
              on well-formed entries (SerEntriesWF: 32-byte
              key/owner, lamports / rent epoch / data
              length below 2^64, duplicate index below the
              entries already seen and below 255), with
              account count and instruction length below
              2^64 and a 32-byte program id.
  parseEntries_sound / deserialize_sound /
  parseUnique_spec
              a successful parse of a byte buffer is sound:
              entry count, consumed length equal to the
              serialized entries length (a multiple of 8
              per slot), duplicate indices in range,
              32-byte key/owner/program id, fields below
              2^64, exact total length
              48 + entries + instruction length.
  deserializeInput_none_of_short /
  parseEntries_dup_out_of_range /
  parseEntries_truncated_unique /
  parseUnique_none_of_short /
  deserializeInput_count_no_account
              truncation and out-of-range duplicate
              markers parse to none; a count of one with
              no account bytes parses to none.
  serializeInput_length / serializeInput_length_mod8 /
  serEntry_length_unique / serEntry_length_mod8 /
  serEntries_length_mod8 / serPadLen_align
              slot and buffer lengths, and the alignment
              invariant: every slot length is a multiple
              of 8, so the pad after the realloc headroom
              is a function of the data length alone and
              the buffer length mod 8 is the instruction
              length mod 8.
  serializeInput_bytes_lt / serEntries_bytes_lt /
  serEntry_bytes_lt / mem_toBytes_lt
              serialized buffers are byte buffers when the
              account / instruction / program-id fields
              are.
  readList_listMem / serInput_readList_full /
  serInput_count_read / serInput_initState /
  readBytes_eq_leValue
              the entry state's input memory (listMem at
              inputBase, r1 = inputBase) reads back the
              serialized buffer byte for byte and its
              account count as the u64 at offset 0.

The parser does not check pad or realloc bytes and reads
flag bytes as nonzero-is-true, matching
validator.deserialize_input; it does require the buffer to
end exactly after the program id, where deserialize_input
ignores trailing bytes (the trailing-byte differential
below records that difference). Serialize-after-deserialize
is therefore not the identity on arbitrary buffers and is
not claimed.

This leg also kernel-decides the model against the exact
bytes validator.serialize_input writes for three new
executions, in both directions (deserializeInput of the
literal buffer is the literal entries/instruction/program
id, and serializeInput of those is the literal buffer),
plus marker/truncation mutants deciding to none and a
duplicate-marker rewrite deciding to the rewritten entry,
and kernel-decides the three executions chunk by chunk:

  one-byte-data-signer
              one signing account with one data byte
              (alignment pad 7 after the realloc
              headroom), memo "hi", accepts.
  seven-byte-data-rent-epoch-signer
              one signing account with seven data bytes
              (alignment pad 1) and rent epoch 9, memo
              "hey", accepts.
  duplicate-of-first-after-signer
              unsigned account, signing account, then a
              duplicate slot for the first account;
              rejects MissingRequiredSignature after
              logging the signer.

Labels, plainly: proved is the Lean serializer /
deserializer correspondence above plus kernel-decided
facts about these exact bytes and executions. Distinct
kernel-decided inputs across the bridge legs go from
sixty-five to sixty-eight. Nothing here proves the ELF's
own deserializer agrees with this model on any input: that
agreement is exercised by the decided executions (the
acceptance model agrees on all three), and model-to-ELF
equivalence for all inputs is not proved.
"""
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import chain  # noqa: E402
import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_signer_matrix as sm  # noqa: E402
import sbpf_site_census as sc  # noqa: E402
import sbpf_slice  # noqa: E402
import sbpf_whole_text as wt  # noqa: E402
import validator  # noqa: E402

FIXTURE = ss.FIXTURE

NEW_THEOREMS = [
    "serPadLen_lt",
    "serPadLen_align",
    "serFlag_ne_zero",
    "leValue_toBytes8",
    "leValue_lt",
    "mem_toBytes_lt",
    "takeExact_append",
    "takeExact_none",
    "takeExact_spec",
    "parseU64_toBytes",
    "parseU64_spec",
    "serializeInput_length",
    "serEntry_length_mod8",
    "serEntries_length_mod8",
    "serializeInput_length_mod8",
    "parseUnique_ser",
    "parseEntries_serEntries",
    "deserialize_serialize",
    "serEntry_length_unique",
    "parseUnique_spec",
    "parseEntries_sound",
    "deserialize_sound",
    "deserializeInput_none_of_short",
    "parseEntries_dup_out_of_range",
    "parseUnique_none_of_short",
    "parseEntries_truncated_unique",
    "deserializeInput_count_no_account",
    "serFlag_lt",
    "serEntry_bytes_lt",
    "serEntries_bytes_lt",
    "serializeInput_bytes_lt",
    "readList_congr",
    "readList_listMem",
    "readBytes_eq_leValue",
    "serInput_readList_full",
    "serInput_count_read",
    "serInput_initState",
]

AXIOM_THEOREMS = [*sc.AXIOM_THEOREMS, *NEW_THEOREMS]


def _account(key, signer=True, data=b"", rent_epoch=0):
    return {"key": key, "owner": bytes(32),
            "lamports": 1_000_000, "data": data,
            "is_signer": signer, "is_writable": True,
            "executable": False, "rent_epoch": rent_epoch}


KEY1 = bytes([1]) * 32
KEY2 = bytes([2]) * 32

# (label, accounts, effective signers, memo data,
# account description)
CASES = [
    ("one-byte-data-signer",
     [_account(KEY1, data=b"x")], (True,), b"hi",
     "one account, key 0x01 * 32, owner zero, lamports "
     "1000000, writable, signer true, one data byte "
     "(alignment pad 7); memo data \"hi\""),
    ("seven-byte-data-rent-epoch-signer",
     [_account(KEY1, data=b"1234567", rent_epoch=9)],
     (True,), b"hey",
     "one account, key 0x01 * 32, owner zero, lamports "
     "1000000, writable, signer true, seven data bytes "
     "(alignment pad 1), rent epoch 9; memo data "
     "\"hey\""),
    ("duplicate-of-first-after-signer",
     [_account(KEY1, signer=False), _account(KEY2),
      _account(KEY1, signer=False)],
     (False, True, False), b"hi",
     "three accounts: key 0x01 * 32 unsigned, key "
     "0x02 * 32 signer, duplicate slot for index 0; "
     "memo data \"hi\""),
]

# Interpreter-only ring: neighbouring data-length pads, a
# duplicate of the second (signing) account, and a
# trailing byte after the program id (the ELF and
# deserialize_input ignore it; the Lean deserializeInput
# rejects it, recorded per row).
DIFFERENTIALS = [
    ("two-byte-data-signer",
     [_account(KEY1, data=b"xy")], (True,), b"hi",
     None),
    ("six-byte-data-signer",
     [_account(KEY1, data=b"123456", rent_epoch=10)],
     (True,), b"hi", None),
    ("duplicate-of-second-signer",
     [_account(KEY1), _account(KEY2), _account(KEY2)],
     (True, True, True), b"hi", None),
    ("trailing-byte-after-program-id",
     [_account(KEY1, data=b"x")], (True,), b"hi",
     "trailing"),
]

LIMITS = [
    "proved is the Lean serializer/deserializer "
    "correspondence (deserialize after serialize is the "
    "identity on SerEntriesWF entries; successful parses "
    "of byte buffers are sound in the stated ways; "
    "truncation and out-of-range duplicate markers parse "
    "to none; slot/buffer length and alignment facts; "
    "serialized buffers are byte buffers; the entry "
    "state's input memory reads back the buffer and its "
    "account count) plus kernel-decided facts: the Lean "
    "model deserializes the exact bytes "
    "validator.serialize_input writes for the three "
    "decided cases to the stated entries and serializes "
    "them back to those bytes, the marker/truncation "
    "mutants decide to none, the duplicate-marker "
    "rewrite decides to the rewritten entry, and the "
    "three executions are decided chunk by chunk; "
    "whole-program model-to-ELF equivalence for the Memo "
    "acceptance rule is not proved -- the correspondence "
    "is between the Lean serializer/deserializer pair, "
    "the Python serializer's concrete bytes and the "
    "model's input memory, not a proof that the ELF's "
    "own deserializer agrees with the model on any "
    "input, and sixty-eight kernel-decided inputs "
    "agreeing exactly does not prove it for any other "
    "input",
    "the roundtrip is conditional: SerEntriesWF (32-byte "
    "key/owner, lamports/rent epoch/data length below "
    "2^64, duplicate index below the entries already "
    "seen and below 255), account count and instruction "
    "length below 2^64, 32-byte program id; a duplicate "
    "index at or above 255 cannot be represented (the "
    "Python serializer's bytearray append raises there "
    "too) and is outside the stated correspondence",
    "the parser does not check pad or realloc bytes and "
    "reads flag bytes as nonzero-is-true, matching "
    "validator.deserialize_input, so "
    "serialize-after-deserialize is not the identity on "
    "arbitrary buffers and is not claimed; the Lean "
    "deserializeInput also requires the buffer to end "
    "exactly after the program id where "
    "deserialize_input (and, exercised in the "
    "differential ring, the ELF) ignores trailing "
    "bytes -- that difference is recorded, not hidden",
    "the alignment pad is modelled as a function of the "
    "data length alone (serPadLen); the Python "
    "serializer/deserializer align by absolute offset, "
    "and the two readings coincide on buffers whose "
    "slots start 8-aligned, which the length theorems "
    "prove for serialized entries and the soundness "
    "theorem proves for consumed prefixes; buffers "
    "whose slots do not start 8-aligned are outside "
    "the correspondence",
    "the three decided executions pin one shape each: "
    "one-byte account data (pad 7), seven-byte account "
    "data with rent epoch 9 (pad 1), and a duplicate "
    "slot for index 0 after a signer; neighbouring "
    "pads, a duplicate of the second account and the "
    "trailing-byte shape are interpreter-exercised only "
    "in the differential ring, and no theorem here "
    "states how the ELF's deserializer treats other "
    "account counts, duplicate indices, keys, owners, "
    "lamports, rent epochs, flags or data lengths",
    "each execution chunk, overlay boundary and "
    "deserialize decide runs in its own Lean process in "
    "a bounded pool of two against a content-hash-keyed "
    "olean cache (a changed Sbpf.lean hash is never "
    "reused); a fragment process killed silently "
    "(nonzero exit, no output -- an OOM kill, never a "
    "decide verdict, which always prints) is retried up "
    "to three attempts with the count recorded per "
    "chunk/boundary/decide in the receipt; recorded "
    "seconds are wall time on the build machine, not a "
    "bound",
    "that the paged natural literals are the pinned ELF "
    "/ input bytes is not a Lean theorem: the paging is "
    "Python-side, re-derived from the checked-in "
    "fixture whose sha256 matches the pin (pages "
    "concatenate to the text/image/input bytes, "
    "asserted in tests), and the deserialize decides "
    "use the literal buffer bytes re-derived from "
    "validator.serialize_input in tests",
    "the serialized inputs are the bridge fixture, not "
    "validator transactions; LiteSVM/Agave agreement "
    "for these shapes is not re-run here, and how a "
    "real transaction's account metas merge into this "
    "serialization is outside the decided facts",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def entries_of(accounts):
    """SerEntry list for an account list, with the
    serializer's duplicate detection: a repeated key
    becomes a duplicate slot for its first index."""
    seen = {}
    entries = []
    for i, acct in enumerate(accounts):
        if acct["key"] in seen:
            entries.append(("duplicate", seen[acct["key"]]))
        else:
            seen[acct["key"]] = i
            entries.append(("unique", acct))
    return entries


def pad_len(data_len):
    return (8 - data_len % 8) % 8


def slot_len(entry):
    kind, value = entry
    if kind == "duplicate":
        return 8
    return 10336 + len(value["data"]) + pad_len(
        len(value["data"]))


def lean_serialize(entries, ix, prog):
    """Python mirror of the Lean serializeInput, for
    cross-checking against validator.serialize_input."""
    out = bytearray(len(entries).to_bytes(8, "little"))
    for kind, value in entries:
        if kind == "duplicate":
            out.append(value)
            out += b"\0" * 7
            continue
        acct = value
        out.append(0xFF)
        out.append(1 if acct["is_signer"] else 0)
        out.append(1 if acct["is_writable"] else 0)
        out.append(1 if acct["executable"] else 0)
        out += b"\0" * 4
        out += acct["key"] + acct["owner"]
        out += acct["lamports"].to_bytes(8, "little")
        out += len(acct["data"]).to_bytes(8, "little")
        out += acct["data"]
        out += b"\0" * validator.MAX_PERMITTED_DATA_INCREASE
        out += b"\0" * pad_len(len(acct["data"]))
        out += acct.get("rent_epoch", 0).to_bytes(
            8, "little")
    out += len(ix).to_bytes(8, "little")
    out += ix + prog
    return bytes(out)


def deserialize_facts(accounts, data, program_key, buf):
    entries = entries_of(accounts)
    rows = []
    offset = 8
    for kind, value in entries:
        row = {"kind": kind, "offset": offset,
               "slot_len": slot_len((kind, value))}
        if kind == "duplicate":
            row["duplicate_of"] = value
            row["marker"] = value
        else:
            row.update({
                "marker": 0xFF,
                "key_hex": value["key"].hex(),
                "owner_hex": value["owner"].hex(),
                "lamports": value["lamports"],
                "data_hex": value["data"].hex(),
                "data_len": len(value["data"]),
                "pad_len": pad_len(len(value["data"])),
                "is_signer": bool(value["is_signer"]),
                "is_writable": bool(value["is_writable"]),
                "executable": bool(value["executable"]),
                "rent_epoch": value.get("rent_epoch", 0),
            })
        rows.append(row)
        offset += row["slot_len"]
    parsed = validator.deserialize_input(buf)
    python_matches = (
        len(parsed["accounts"]) == len(entries)
        and parsed["instruction_data"] == data
        and parsed["program_id"] == program_key
        and all(
            (entry[0] == "duplicate"
             and acct == {"duplicate_of": entry[1]})
            or (entry[0] == "unique"
                and acct["key"] == entry[1]["key"]
                and acct["owner"] == entry[1]["owner"]
                and acct["lamports"]
                == entry[1]["lamports"]
                and acct["data"] == entry[1]["data"]
                and acct["is_signer"]
                == bool(entry[1]["is_signer"])
                and acct["is_writable"]
                == bool(entry[1]["is_writable"])
                and acct["executable"]
                == bool(entry[1]["executable"])
                and acct["rent_epoch"]
                == entry[1].get("rent_epoch", 0))
            for entry, acct in zip(
                entries, parsed["accounts"],
                strict=True)))
    return {
        "entries": rows,
        "entry_count": len(entries),
        "entries_len": offset - 8,
        "ix_len": len(data),
        "ix_offset": offset,
        "program_id_offset": offset + 8 + len(data),
        "input_len": len(buf),
        "length_formula_holds": len(buf) == 48
            + (offset - 8) + len(data),
        "lean_model_serialize_matches_validator":
            lean_serialize(entries, data, program_key)
            == buf,
        "validator_deserialize_matches_entries":
            python_matches,
    }


def deserialize_cases(elf):
    loaded = wt.whole_text(elf)["_loaded"]
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    cases = []
    for label, accounts, signers, data, account in CASES:
        row = ss._run_case(loaded, program_key,
                           ("payer",), signers, data,
                           chunked=True, accounts=accounts)
        cases.append({
            "label": label,
            "account": account,
            "deserialize": deserialize_facts(
                accounts, data, program_key, row["_buf"]),
            **row,
        })
    return cases


def differentials(elf):
    loaded = wt.whole_text(elf)["_loaded"]
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    rows = []
    for label, accounts, signers, data, mutation \
            in DIFFERENTIALS:
        buf = None
        if mutation == "trailing":
            buf = validator.serialize_input(
                program_key, accounts, data) + b"\0"
        row = ss._run_case(loaded, program_key,
                           ("payer",), signers, data,
                           accounts=accounts,
                           buf_override=buf)
        interp = row.pop("interpreter")
        buf_used = row.pop("_buf")
        rows.append({
            "label": label,
            "mutation": mutation,
            **row,
            "deserialize": deserialize_facts(
                accounts, data, program_key,
                validator.serialize_input(
                    program_key, accounts, data)),
            "trailing_bytes": len(buf_used) - len(
                validator.serialize_input(
                    program_key, accounts, data)),
            "validator_deserialize_ignores_trailing":
                validator.deserialize_input(buf_used)
                ["instruction_data"] == data,
            "interpreter": {
                k: interp[k] for k in (
                    "ok", "error_kind", "halt", "fault",
                    "r0", "logs", "syscalls", "steps",
                    "trace_sha256", "trace_distinct_pcs",
                    "final_pc")},
        })
    return rows


def _byte_list_literal(name, data):
    """Byte list as 1024-byte pages of packed naturals
    (toBytes page_len packed), the same paging the
    chunk decides use: one 20,730-element list literal
    exhausts elaborator heartbeats and kernel memory,
    paged packed naturals do not. Concatenating the
    page bytes reproduces data exactly (asserted in
    tests)."""
    pages = ss.pages_of(data) or [b""]
    lines = [f"def {name} : List Nat :="]
    for i, page in enumerate(pages):
        prefix = "  " if i == 0 else "  ++ "
        lines.append(
            f"{prefix}toBytes {len(page)} "
            f"{wt.packed_literal(page)}")
    return lines


def _entries_literal(entries):
    parts = []
    for kind, value in entries:
        if kind == "duplicate":
            parts.append(f".duplicate {value}")
        else:
            acct = value
            parts.append(
                ".unique ⟨"
                f"{list(acct['key'])}, "
                f"{list(acct['owner'])}, "
                f"{acct['lamports']}, "
                f"{list(acct['data'])}, "
                f"{str(bool(acct['is_signer'])).lower()}, "
                f"{str(bool(acct['is_writable'])).lower()}, "
                f"{str(bool(acct['executable'])).lower()}, "
                f"{acct.get('rent_epoch', 0)}⟩")
    return "[" + ", ".join(parts) + "]"


def render_deserialize_fragment(case, accounts, data,
                                program_key, mode):
    """Lean fragment kernel-deciding the deserialization
    correspondence on one case's exact serialized bytes.
    mode: deserialize / serialize (the two directions),
    marker-zero / truncated (mutants deciding to none),
    duplicate-marker-one (the duplicate slot rewritten
    to index 1, deciding to the rewritten entry; only
    the duplicate case)."""
    buf = case["_buf"]
    entries = entries_of(accounts)
    expected_entries = entries
    if mode == "marker-zero":
        buf = buf[:8] + b"\0" + buf[9:]
    elif mode == "truncated":
        buf = buf[:-1]
    elif mode == "duplicate-marker-one":
        dup_rows = [r for r in
                    case["deserialize"]["entries"]
                    if r["kind"] == "duplicate"]
        if len(dup_rows) != 1:
            raise ValueError(
                "duplicate-marker-one needs one "
                "duplicate slot")
        offset = dup_rows[0]["offset"]
        if buf[offset] != 0:
            raise ValueError("duplicate marker is not 0")
        buf = buf[:offset] + b"\1" + buf[offset + 1:]
        expected_entries = [
            ("duplicate", 1) if kind == "duplicate"
            else (kind, value)
            for kind, value in entries]
    elif mode not in ("deserialize", "serialize"):
        raise ValueError(f"unknown mode {mode}")
    lines = [
        "-- Generated by proof/sbpf_deserialize.py from",
        "-- validator.serialize_input bytes; do not edit",
        "-- by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
    ]
    lines += _byte_list_literal("caseBytes", buf)
    lines += [
        "",
        "def caseEntries : List SerEntry := "
        + _entries_literal(expected_entries),
        f"def caseIx : List Nat := {list(data)}",
        f"def caseProg : List Nat := {list(program_key)}",
        "",
        "set_option maxRecDepth 100000 in",
    ]
    if mode == "deserialize" \
            or mode == "duplicate-marker-one":
        lines.append(
            "example : deserializeInput caseBytes "
            "= some (caseEntries, caseIx, caseProg)")
    elif mode == "serialize":
        lines.append(
            "example : serializeInput caseEntries caseIx "
            "caseProg = caseBytes")
    else:
        lines.append(
            "example : deserializeInput caseBytes = none")
    lines += [
        "    := by decide +kernel",
        "",
        "end MeridianSbpf",
        "",
    ]
    return "\n".join(lines)


def deserialize_kernel_check(cases):
    """Kernel-decide, per case, deserialize and
    serialize of the exact serialized bytes, the
    marker-zero and truncated mutants (both none), and
    the duplicate-marker rewrite on the duplicate case,
    each in its own Lean process in the bounded pool of
    two against the content-hash olean cache."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    program_key = chain.b58decode(mb.MEMO_PROGRAM_ID)
    accounts_by_label = {label: (accounts, data)
                         for label, accounts, _s, data,
                         _a in CASES}
    jobs_spec = []
    for case in cases:
        accounts, data = accounts_by_label[case["label"]]
        modes = ["deserialize", "serialize",
                 "marker-zero", "truncated"]
        if any(r["kind"] == "duplicate" for r in
               case["deserialize"]["entries"]):
            modes.append("duplicate-marker-one")
        for mode in modes:
            jobs_spec.append((
                f"{case['label']}/{mode}",
                render_deserialize_fragment(
                    case, accounts, data, program_key,
                    mode)))
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        olean_dir, cache = ss.ensure_sbpf_olean(lean,
                                                tmp)
        if olean_dir is None:
            return {"checked": True, "ok": False,
                    "stage": "Sbpf.lean olean build",
                    "stderr_tail": cache["stderr_tail"],
                    "olean_cache": cache}
        env = {**os.environ,
               "LEAN_PATH": str(olean_dir)}

        def make_job(name, text):
            def run_job():
                path = tmp / (
                    "deserialize-"
                    + name.replace("/", "-") + ".lean")
                path.write_text(text)
                start = time.monotonic()
                run, attempts = ss.run_lean_retry(
                    lean, path, env, tmp)
                return {
                    "name": name,
                    "attempts": attempts,
                    "seconds": round(
                        time.monotonic() - start, 1),
                    "ok": run.returncode == 0,
                    "output_tail": (run.stdout
                                    + run.stderr)[-500:],
                }
            return run_job

        results = ss.run_kernel_pool([
            make_job(name, text)
            for name, text in jobs_spec])
    return {"checked": True,
            "ok": all(r["ok"] for r in results),
            "workers": ss.KERNEL_WORKERS,
            "olean_cache": cache,
            "decides": results}


def _proved(cases, kernel):
    proved = [
        "deserialize_serialize with parseEntries_"
        "serEntries and parseUnique_ser: deserializeInput "
        "after serializeInput is the identity on "
        "SerEntriesWF entries (32-byte key/owner, "
        "lamports/rent epoch/data length below 2^64, "
        "duplicate index below the entries already seen "
        "and below 255) with account count and "
        "instruction length below 2^64 and a 32-byte "
        "program id (Lean model)",
        "parseEntries_sound, deserialize_sound and "
        "parseUnique_spec: a successful parse of a byte "
        "buffer has the stated entry count, consumed "
        "length equal to the serialized entries length, "
        "duplicate indices in range, 32-byte "
        "key/owner/program id, fields below 2^64 and "
        "exact total length 48 + entries + instruction "
        "length (Lean model)",
        "deserializeInput_none_of_short, parseEntries_"
        "dup_out_of_range, parseEntries_truncated_unique, "
        "parseUnique_none_of_short and deserializeInput_"
        "count_no_account: short buffers, out-of-range "
        "duplicate markers, truncated unique slots and a "
        "count of one with no account bytes parse to "
        "none (Lean model)",
        "serializeInput_length, serializeInput_length_"
        "mod8, serEntry_length_unique, serEntry_length_"
        "mod8, serEntries_length_mod8 and serPadLen_"
        "align: slot lengths are multiples of 8 (unique "
        "10336 + data + pad, duplicate 8), the alignment "
        "pad is a function of the data length alone, and "
        "the buffer length mod 8 is the instruction "
        "length mod 8 (Lean model)",
        "serializeInput_bytes_lt with serEntries_bytes_"
        "lt, serEntry_bytes_lt and mem_toBytes_lt: "
        "serialized buffers are byte buffers when the "
        "account/instruction/program-id fields are "
        "(Lean model)",
        "readList_listMem, serInput_readList_full, "
        "serInput_count_read, serInput_initState and "
        "readBytes_eq_leValue: the entry state's input "
        "memory at inputBase (r1 = inputBase) reads back "
        "the serialized buffer byte for byte and its "
        "account count as the u64 at offset 0 "
        "(Lean model)",
    ]
    for case in cases:
        interp = case["interpreter"]
        facts = case["deserialize"]
        proved.append(
            f"kernel decide over the {case['label']} "
            f"serialized buffer ({facts['input_len']} "
            f"bytes, {facts['entry_count']} entries): "
            "deserializeInput of the exact bytes "
            "validator.serialize_input writes is the "
            "stated entries/instruction/program id and "
            "serializeInput of those is those bytes; the "
            "marker-zero and truncated mutants decide to "
            "none"
            + ("; the duplicate marker rewritten 0 -> 1 "
               "decides to the entry list with duplicate "
               "index 1"
               if any(r["kind"] == "duplicate" for r in
                      facts["entries"]) else "")
            + " (these bytes)")
        proved.append(
            f"kernel decide over the {case['label']} "
            f"execution in {len(case['chunks'])} chunk(s) "
            f"of at most {ss.CHUNK_STEPS:,} steps: "
            "runFastTraceFuel of the paged whole text on "
            f"the paged serialized input "
            f"({case['account']}) ends each chunk in "
            "exactly the interpreter checkpoint state "
            "with the exact interpreter pc-trace segment, "
            f"and halts with r0 {interp['r0']} and log "
            f"byte lists {interp['log_bytes']}; "
            f"{interp['steps']:,} steps in total, "
            f"syscalls {interp['syscalls']} "
            "(this input, this execution)")
    proved.append(
        "distinct kernel-decided inputs across the "
        "bridge legs go from sixty-five to sixty-eight; "
        "the deserialization correspondence is between "
        "the Lean serializer/deserializer pair, the "
        "Python serializer's concrete bytes and the "
        "model's input memory, and does not prove the "
        "ELF's own deserializer agrees with the model "
        "on any input -- model-to-ELF equivalence is "
        "not proved")
    return proved


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    whole = wt.whole_text(elf)
    bound = ss.dst_bound(elf)
    all_slots = sc.sim.al.sb.ds.all_slot_dst_bound(elf)
    cases = deserialize_cases(elf)
    diffs = differentials(elf)
    kernel = ss.kernel_check(elf, whole, cases)
    overlay = sm.overlay_kernel_check(cases)
    deser_kernel = deserialize_kernel_check(cases)
    kernel = {**kernel, "overlay": overlay,
              "deserialize": deser_kernel,
              "ok": bool(kernel.get("ok"))
              and bool(overlay.get("ok"))
              and bool(deser_kernel.get("ok"))}
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf",
        AXIOM_THEOREMS)
    escapes = proofseat.audit_lean([HERE / "Sbpf.lean"])
    proved = _proved(cases, kernel) if (
        kernel.get("ok")
        and axioms.get("standard_only")
        and escapes["escapes"] == []
        and bound["bound_holds"]
        and all_slots["bound_holds"]
        and all(case["agree"] for case in cases)
        and all(case["deserialize"][
            "lean_model_serialize_matches_validator"]
            and case["deserialize"][
                "validator_deserialize_matches_entries"]
            and case["deserialize"]["length_formula_holds"]
            for case in cases)
        and whole["unsupported_starts"] == 0) else []
    return {
        "kind": "memo-deserialize",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_len": len(elf),
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean"],
        "whole_text": {
            k: whole[k] for k in (
                "entry_pc", "slots",
                "instruction_starts",
                "unsupported_starts", "text_sha256",
                "decoded_sha256", "syscall_counts")},
        "dst_bound": bound,
        "all_slot_dst_bound": all_slots,
        "trace_base": ss.TRACE_BASE,
        "page_size": ss.PAGE_SIZE,
        "chunk_steps": ss.CHUNK_STEPS,
        "cases": [ss._public_case(c) for c in cases],
        "deserialize": {
            c["label"]: c["deserialize"] for c in cases},
        "differentials": diffs,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "escape_audit": {"escapes": escapes["escapes"]},
        "proved": proved,
        "proved_note": "proved is the Lean "
                       "serializer/deserializer "
                       "correspondence plus "
                       "kernel-decided facts about the "
                       "three serialized buffers and "
                       "executions; the ELF's own "
                       "deserializer agreeing with the "
                       "model in general, and "
                       "equivalence for all inputs, are "
                       "not proved",
        "exercised": [
            "interpreter differentials around the "
            "decided cases: "
            + "; ".join(
                f"{d['label']} "
                f"{d['interpreter']['steps']} steps "
                f"halt={d['interpreter']['halt']} "
                f"fault={d['interpreter']['fault']} "
                f"syscalls={d['interpreter']['syscalls']} "
                f"final_pc={d['interpreter']['final_pc']} "
                f"model-agrees={d['agree']} "
                f"trailing-bytes={d['trailing_bytes']}"
                for d in diffs),
            "tamper mutants on each decided case's "
            "final chunk (packed trace segment + 1, "
            "flipped halt r0) are rejected by the "
            "kernel decide: "
            + ", ".join(
                f"{m['case']}/{m['tamper']} "
                f"rejected={m['rejected']}"
                for m in kernel.get("mutants", []))
            + "; the flipped-compact-byte mutant at "
            "the last boundary of each multi-chunk "
            "case decides fOverlayEqBool = false: "
            + ", ".join(
                f"{m['case']}/boundary"
                f"{m['boundary']} "
                f"rejected={m['rejected']}"
                for m in overlay.get("mutants", [])),
            "deserialize decides: "
            + ", ".join(
                f"{d['name']} ok={d['ok']} "
                f"({d['seconds']}s)"
                for d in deser_kernel.get(
                    "decides", [])),
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    lines = [
        "# Memo serialized-input deserialization "
        "correspondence",
        "",
        f"Program: `{receipt['program_id']}` (Memo), "
        f"pinned ELF sha256 `{receipt['elf_sha256']}`, "
        f"pin match {receipt['elf_pin_matches']}.",
        "",
        "The Lean serializeInput/deserializeInput pair "
        "models the runtime input buffer layout; "
        "deserialize after serialize is the identity on "
        "well-formed entries (deserialize_serialize), "
        "successful parses of byte buffers are sound "
        "(deserialize_sound, parseEntries_sound), "
        "truncation and out-of-range duplicate markers "
        "parse to none, and the entry state's input "
        "memory reads back the buffer and its account "
        "count (serInput_readList_full, "
        "serInput_count_read, serInput_initState). "
        "Distinct kernel-decided inputs go from "
        "sixty-five to sixty-eight. The ELF's own "
        "deserializer agreeing with the model in "
        "general is not proved.",
        "",
    ]
    for case in receipt["cases"]:
        interp = case["interpreter"]
        facts = receipt["deserialize"][case["label"]]
        entry_rows = []
        for row in facts["entries"]:
            if row["kind"] == "duplicate":
                entry_rows.append(
                    f"duplicate {row['duplicate_of']}")
            else:
                entry_rows.append(
                    f"unique data_len {row['data_len']} "
                    f"pad {row['pad_len']}")
        lines.append(
            f"- {case['label']}: data "
            f"{case['data_hex']}, input "
            f"{facts['input_len']} bytes, "
            f"{facts['entry_count']} entries "
            f"({', '.join(entry_rows)}), "
            f"{interp['steps']} steps in "
            f"{len(case['chunks'])} chunks, "
            f"{interp['trace_distinct_pcs']} distinct "
            f"pcs, halt {interp['halt']}, fault "
            f"{interp['fault']}, r0 {interp['r0']}, "
            f"final pc {interp['final_pc']}, logs "
            f"{interp['logs']}, syscalls "
            f"{interp['syscalls']}.")
    deser_kernel = receipt["kernel_check"]["deserialize"]
    lines.append(
        "- deserialize decides: "
        + ", ".join(
            f"{d['name']} ok {d['ok']} "
            f"({d['seconds']}s)"
            for d in deser_kernel.get("decides", []))
        + ".")
    lines += [
        "",
        "## Proved (Lean model + kernel-decided facts)",
        "",
    ]
    lines += [f"- {item}" for item in receipt["proved"]] \
        or ["- nothing: kernel or axiom audit did not "
            "pass"]
    lines += ["", "## Exercised", ""]
    lines += [f"- {item}" for item in receipt["exercised"]]
    lines += ["", "## Unchecked / limits", ""]
    lines += [f"- {item}" for item in receipt["unchecked"]]
    lines += ["", "Not an audit. Whole-program "
              "model-to-ELF equivalence is not proved.",
              ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the Memo deserialization "
                    "correspondence receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(
        render_summary(receipt))
    for case in receipt["cases"]:
        interp = case["interpreter"]
        print(f"{case['label']}: {interp['steps']} "
              f"steps, {len(case['chunks'])} chunks, "
              f"halt {interp['halt']}, fault "
              f"{interp['fault']}, agree "
              f"{case['agree']}")
    print(f"proved {len(receipt['proved'])} theorem "
          f"groups, kernel ok "
          f"{receipt['kernel_check'].get('ok')}, "
          "deserialize ok "
          f"{receipt['kernel_check']['deserialize'].get('ok')}")
    ok = (receipt["elf_pin_matches"]
          and receipt["proved"]
          and all(case["agree"]
                  for case in receipt["cases"]))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
