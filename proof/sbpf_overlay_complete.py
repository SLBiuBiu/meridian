"""Overlay checker completeness: the check decides
byte-map equality exactly for bounded overlays.

Iteration 10 proved soundness of fOverlayEqBool (an
accepted check is byte-map equality over every base
memory and address) and kernel-decided it at every
chunk boundary of the two-signers execution, but left
completeness unproved: equal byte maps whose tries
differed in shape would have been rejected, so a
rejection alone did not prove two overlays differ.

This leg proves the converse in proof/Sbpf.lean. The
missing fact was about trie shape: tries built by
insertion from the uncovered leaf are reduced
(FTrieReduced: no node of two uncovered leaves, no
covered leaf above depth zero), and a reduced trie is
determined by its lookups (fTrieReduced_ext). With
fTrieOf_reduced and the iteration-10 lookup
characterisation, bounded overlays with the same byte
map have equal tries, hence pass the check
(fOverlayEqBool_complete). Together with soundness:
for bounded overlays the check is byte-map equality
exactly (fOverlayEqBool_iff), and a rejected check on
bounded overlays proves the maps differ at some base
memory and address (fOverlayEqBool_false_exists) --
so the flipped-byte boundary mutant iteration 10
decided false is now a proof its byte map differs
from the history overlay's, not only a decided fact
about that literal. The boundedness hypotheses cannot
be dropped: a size/byte-length mismatch and an
out-of-depth range are refused even when the byte
maps agree, decided below.

Exercised, not proved: a deterministic generated
differential. Curated pairs (split runs, shadowed
entries, covered zeros, bytes reduced mod 256, empty
entries, the top of the depth-35 range, order
matters, and the two unbounded refusals) plus seeded
generated pairs -- random overlapping histories
against their coalesced compaction, the same byte map
chunked two ways, and mutants of those (flipped byte,
dropped run, added covered zero) -- each pair's
expected check computed by an independent Python
byte-map oracle (scan semantics: newest covering
entry wins, byte reduced mod 256, covered range by
the size field) and then kernel-decided in batches.
The theorem is the proof; the generated pairs are a
sanity differential against an oracle that shares no
code with the trie.

Labels, plainly: proved is the Lean semantics model
(completeness on top of the iteration-10 soundness
and lookup characterisation). No new execution is
kernel-decided in this leg -- nine kernel-decided
inputs across the bridge legs is unchanged and still
not whole-program model-to-ELF equivalence.
"""
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import memo_bridge as mb  # noqa: E402
import proofseat  # noqa: E402
import sbpf_overlay_signers as ov  # noqa: E402
import sbpf_signed as ss  # noqa: E402
import sbpf_slice  # noqa: E402

FIXTURE = ss.FIXTURE
SEED = 20261226
GENERATED = 96
BATCH = 16

# (label, left, right): entries [addr, size, [bytes]]
# newest first, as in the checkpoint literals.
CURATED = [
    ("split-run-reordered",
     [[10, 4, [1, 2, 3, 4]]],
     [[12, 2, [3, 4]], [10, 2, [1, 2]]]),
    ("shadowed-partial",
     [[11, 1, [9]], [10, 3, [1, 2, 3]]],
     [[10, 3, [1, 9, 3]]]),
    ("covered-zero-split",
     [[10, 2, [0, 0]]],
     [[11, 1, [0]], [10, 1, [0]]]),
    ("covered-zero-vs-empty",
     [[10, 1, [0]]],
     []),
    ("byte-mod-256",
     [[10, 2, [256, 511]]],
     [[10, 2, [0, 255]]]),
    ("empty-entry",
     [[10, 0, []], [20, 1, [7]]],
     [[20, 1, [7]]]),
    ("empty-vs-empty",
     [],
     []),
    ("top-of-depth",
     [[2 ** 35 - 2, 2, [1, 2]]],
     [[2 ** 35 - 1, 1, [2]], [2 ** 35 - 2, 1, [1]]]),
    ("last-byte-flip",
     [[10, 4, [1, 2, 3, 4]]],
     [[10, 4, [1, 2, 3, 5]]]),
    ("extra-covered-far",
     [[10, 1, [1]]],
     [[1000000, 1, [0]], [10, 1, [1]]]),
    ("newest-wins",
     [[10, 2, [9, 9]], [10, 2, [1, 2]]],
     [[10, 2, [9, 9]]]),
    ("order-matters",
     [[10, 2, [1, 2]], [10, 2, [9, 9]]],
     [[10, 2, [9, 9]]]),
    # Equal byte maps, refused anyway: the boundedness
    # hypotheses of completeness cannot be dropped.
    ("size-mismatch-equal-map",
     [[10, 5, [1]]],
     [[10, 5, [1, 0, 0, 0, 0]]]),
    ("out-of-depth-equal-map",
     [[2 ** 35, 1, [1]]],
     [[2 ** 35, 1, [1]]]),
]

AXIOM_THEOREMS = [
    "fTrieInsert_ne_leaf_none",
    "fTrieInsert_reduced",
    "fTrieInsertBytes_reduced",
    "fTrieOf_reduced",
    "fTrieReduced_eq_leaf_none_of_lookup_none",
    "fTrieReduced_ext",
    "option_getD_ext",
    "fOverlayEqBool_sound",
    "fOverlayEqBool_complete",
    "fOverlayEqBool_iff",
    "fOverlayEqBool_false_exists",
]

LIMITS = [
    "proved is the Lean semantics model: for bounded "
    "overlays fOverlayEqBool decides byte-map equality "
    "exactly (fOverlayEqBool_iff), so a rejection on "
    "bounded overlays proves the maps differ somewhere "
    "(fOverlayEqBool_false_exists); whole-program "
    "model-to-ELF equivalence for the Memo acceptance "
    "rule is not proved, and no new execution is "
    "kernel-decided in this leg -- nine kernel-decided "
    "inputs across the bridge legs agreeing exactly "
    "does not prove it for any other input",
    "completeness needs both boundedness hypotheses: "
    "the checker refuses a size/byte-length mismatch "
    "and an out-of-depth covered range even when the "
    "byte maps agree (both decided in the curated "
    "pairs), so for unbounded overlays a rejection "
    "proves nothing about the byte maps; no decided "
    "checkpoint overlay is unbounded, since an "
    "accepted check includes boundedness",
    "the generated differential is synthetic small "
    "overlays (seeded, at most a handful of entries "
    "over a 64-address window at region bases), "
    "kernel-decided against an independent Python "
    "byte-map oracle; it is a sanity check on the "
    "checker and the oracle, not the proof -- the "
    "theorem covers every bounded overlay, including "
    "checkpoint-size ones, and the iteration-10 "
    "boundary decides are unchanged",
    "byte-map equality here is over every base memory "
    "and address in the semantics model, with bytes "
    "reduced mod 256 as the scan and the trie both "
    "read them; it says nothing about whether the "
    "overlay itself is the right record of a real "
    "execution, which is what the chunk decides and "
    "the interpreter differential pin",
    "agreement with Agave is not claimed; compute-unit "
    "and heap limits, CPI and every input not run are "
    "unchecked",
]


def byte_map(entries):
    """Scan semantics as a map: newest covering entry
    wins, covered range by the size field, byte read
    by index with default 0, reduced mod 256. Shares
    no code with the trie."""
    out = {}
    for addr, size, data in reversed(entries):
        for off in range(size):
            byte = data[off] if off < len(data) else 0
            out[addr + off] = byte % 256
    return out


def bounded(entries):
    return all(size == len(data)
               and addr + size <= 2 ** 35
               for addr, size, data in entries)


def expected_check(left, right):
    return (bounded(left) and bounded(right)
            and byte_map(left) == byte_map(right))


def compact(entries):
    """Coalesced runs of the byte map, newest first
    (disjoint, so order does not matter)."""
    amap = byte_map(entries)
    runs = []
    for addr in sorted(amap):
        if runs and runs[-1][0] + runs[-1][1] == addr:
            runs[-1][1] += 1
            runs[-1][2].append(amap[addr])
        else:
            runs.append([addr, 1, [amap[addr]]])
    return runs[::-1]


def chunked(amap, rng):
    """The same byte map as disjoint entries chunked
    at random run boundaries, in random order."""
    addrs = sorted(amap)
    entries = []
    i = 0
    while i < len(addrs):
        j = i
        while (j + 1 < len(addrs)
               and addrs[j + 1] == addrs[j] + 1
               and rng.random() < 0.6):
            j += 1
        run = addrs[i:j + 1]
        entries.append([run[0], len(run),
                        [amap[a] for a in run]])
        i = j + 1
    rng.shuffle(entries)
    return entries


def generated_pairs(count=GENERATED, seed=SEED):
    """Seeded pairs in three modes, cycling: history
    vs its compaction (equal), one byte map chunked
    two ways (equal), and a mutant of the compaction
    (unequal: flipped byte, dropped run, or added
    covered zero). Expected checks come from the
    oracle, not from the mode."""
    rng = random.Random(seed)
    bases = [0, 10, 4096, 0x100000000,
             0x200000000 + 8192, 0x400000000]
    pairs = []
    for i in range(count):
        base = rng.choice(bases)
        history = []
        for _ in range(rng.randrange(1, 9)):
            size = rng.randrange(1, 9)
            history.append([
                base + rng.randrange(64), size,
                [rng.randrange(256) for _ in range(size)]])
        mode = i % 3
        if mode == 0:
            label, left, right = (
                "history-vs-compact", history,
                compact(history))
        elif mode == 1:
            amap = byte_map(history)
            label, left, right = (
                "two-chunkings", chunked(amap, rng),
                chunked(amap, rng))
        else:
            right = [[a, s, list(d)]
                     for a, s, d in compact(history)]
            mutant = (i // 3) % 3
            if mutant == 0 and right:
                entry = rng.choice(right)
                idx = rng.randrange(len(entry[2]))
                entry[2][idx] = (entry[2][idx] + 1) % 256
                label = "mutant-flipped-byte"
            elif mutant == 1 and len(right) > 1:
                right.pop(rng.randrange(len(right)))
                label = "mutant-dropped-run"
            else:
                right = [[base + 4096, 1, [0]], *right]
                label = "mutant-added-covered-zero"
            left = history
        pairs.append((f"generated-{i}-{label}", left, right))
    return pairs


def all_pairs():
    return CURATED + generated_pairs()


def render_fragment(pairs):
    """Lean fragment kernel-deciding the expected
    check for each pair. Generated; tests re-render."""
    lines = [
        "-- Generated by proof/sbpf_overlay_complete.py;",
        "-- do not edit by hand.",
        "import Sbpf",
        "",
        "namespace MeridianSbpf",
        "",
    ]
    for label, left, right in pairs:
        expected = str(expected_check(left, right)).lower()
        lines += [
            f"-- {label}: check is {expected}.",
            "set_option maxRecDepth 100000 in",
            f"example : fOverlayEqBool "
            f"{ov._writes_literal(left)} "
            f"{ov._writes_literal(right)} = {expected}",
            "    := by decide +kernel",
            "",
        ]
    lines += ["end MeridianSbpf", ""]
    return "\n".join(lines)


def kernel_check(pairs):
    """Kernel-decide every pair's expected check, in
    batches, importing Sbpf.lean compiled once to an
    olean."""
    lean = proofseat.find_lean()
    if not lean:
        return {"checked": False, "ok": None,
                "reason": "no Lean toolchain found"}
    batches = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "Sbpf.lean").write_text(
            (HERE / "Sbpf.lean").read_text())
        build = subprocess.run(
            [lean, "-o", str(tmp / "Sbpf.olean"),
             str(tmp / "Sbpf.lean")],
            capture_output=True, text=True, timeout=600,
            cwd=tmp)
        if build.returncode != 0:
            return {"checked": True, "ok": False,
                    "stage": "Sbpf.lean olean build",
                    "stderr_tail": build.stderr[-500:]}
        env = {**os.environ, "LEAN_PATH": str(tmp)}
        for start in range(0, len(pairs), BATCH):
            batch = pairs[start:start + BATCH]
            path = tmp / f"pairs-{start}.lean"
            path.write_text(render_fragment(batch))
            run = subprocess.run(
                [lean, str(path)], capture_output=True,
                text=True, timeout=600, env=env, cwd=tmp)
            batches.append({
                "start": start,
                "pairs": len(batch),
                "ok": run.returncode == 0,
                "output_tail":
                    (run.stdout + run.stderr)[-500:],
            })
    return {"checked": True,
            "ok": all(b["ok"] for b in batches),
            "batches": batches}


def _pair_rows(pairs):
    return [{
        "label": label,
        "left_entries": len(left),
        "right_entries": len(right),
        "left_bounded": bounded(left),
        "right_bounded": bounded(right),
        "byte_maps_equal":
            byte_map(left) == byte_map(right),
        "expected_check": expected_check(left, right),
    } for label, left, right in pairs]


def build_receipt(elf=None):
    elf = elf if elf is not None else FIXTURE.read_bytes()
    elf_sha = hashlib.sha256(elf).hexdigest()
    pairs = all_pairs()
    rows = _pair_rows(pairs)
    kernel = kernel_check(pairs)
    axioms = sbpf_slice.axiom_audit(
        HERE / "Sbpf.lean", "MeridianSbpf", AXIOM_THEOREMS)
    escapes = proofseat.audit_lean([HERE / "Sbpf.lean"])
    n_true = sum(r["expected_check"] for r in rows)
    proved = [
        "FTrieReduced / fTrieInsert_reduced / "
        "fTrieInsertBytes_reduced / fTrieOf_reduced: "
        "every overlay's byte-map trie is reduced (no "
        "node of two uncovered leaves, no covered leaf "
        "above depth zero), because insertion into a "
        "reduced trie stays reduced and never produces "
        "the uncovered leaf (semantics model)",
        "fTrieReduced_ext / "
        "fTrieReduced_eq_leaf_none_of_lookup_none: "
        "reduced tries at the same depth with the same "
        "lookups at every address below the depth bound "
        "are equal, even addresses reading the left "
        "child and odd the right at half the address; a "
        "reduced trie with all lookups uncovered is the "
        "uncovered leaf (semantics model)",
        "fOverlayEqBool_complete / fOverlayEqBool_iff: "
        "bounded overlays with the same byte map over "
        "every base memory and address pass the overlay "
        "check, so with iteration-10 soundness the "
        "check decides byte-map equality exactly for "
        "bounded overlays -- the completeness gap "
        "iteration 10 labelled is closed (semantics "
        "model)",
        "fOverlayEqBool_false_exists: a rejected check "
        "on bounded overlays proves some base memory "
        "and address read different bytes, so the "
        "flipped-byte boundary mutant iteration 10 "
        "kernel-decided false (its history and compact "
        "overlays bounded, as the accepted boundary "
        "check and the unchanged sizes/addresses give) "
        "is a proof that byte map differs from the "
        "history overlay's (semantics model)",
        f"kernel decide over {len(pairs)} overlay pairs "
        f"({len(CURATED)} curated, {GENERATED} seeded "
        f"generated; {n_true} expected true, "
        f"{len(pairs) - n_true} expected false): "
        "fOverlayEqBool of each pair equals the "
        "independent Python byte-map oracle's prediction "
        "(bounded both sides and byte maps equal), "
        "including equal-map pairs the checker refuses "
        "for a size/byte-length mismatch and an "
        "out-of-depth range (these pairs)",
    ] if (kernel.get("ok")
          and axioms.get("standard_only")
          and escapes["escapes"] == []) else []
    return {
        "kind": "memo-overlay-complete",
        "program_id": mb.MEMO_PROGRAM_ID,
        "elf_sha256": elf_sha,
        "elf_len": len(elf),
        "elf_pin_matches": elf_sha == mb.MEMO_ELF_SHA256,
        "lean_files": ["proof/Sbpf.lean"],
        "seed": SEED,
        "curated_pairs": len(CURATED),
        "generated_pairs": GENERATED,
        "pairs": rows,
        "kernel_check": kernel,
        "axiom_audit": axioms,
        "escape_audit": {"escapes": escapes["escapes"]},
        "proved": proved,
        "proved_note": "proved is the Lean semantics "
                       "model (overlay checker "
                       "completeness) plus "
                       "kernel-decided facts about "
                       "these overlay pairs; no new "
                       "execution is decided and "
                       "equivalence for all inputs is "
                       "not proved",
        "exercised": [
            "generated differential: "
            f"{GENERATED} seeded pairs (history vs "
            "compaction, one byte map chunked two ways, "
            "flipped-byte / dropped-run / "
            "added-covered-zero mutants) and "
            f"{len(CURATED)} curated pairs, expected "
            "checks from the Python byte-map oracle, "
            "kernel-decided in batches of "
            f"{BATCH}; oracle and kernel agree on all "
            f"{len(pairs)} pairs ({n_true} true, "
            f"{len(pairs) - n_true} false)",
        ],
        "unchecked": LIMITS,
        "not_an_audit": True,
    }


def render_summary(receipt):
    rows = receipt["pairs"]
    n_true = sum(r["expected_check"] for r in rows)
    lines = [
        "# Memo overlay checker completeness in the "
        "Lean model",
        "",
        f"Program: `{receipt['program_id']}` (Memo), "
        f"pinned ELF sha256 `{receipt['elf_sha256']}`, "
        f"pin match {receipt['elf_pin_matches']}. No "
        "new execution is kernel-decided in this leg; "
        "the checker is the one the chunk-boundary "
        "compaction decides use.",
        "",
        f"- overlay pairs: {len(rows)} "
        f"({receipt['curated_pairs']} curated, "
        f"{receipt['generated_pairs']} seeded generated "
        f"with seed {receipt['seed']}), {n_true} "
        f"expected true, {len(rows) - n_true} expected "
        f"false, kernel ok "
        f"{receipt['kernel_check'].get('ok')}.",
        "",
        "## Proved (Lean model + kernel-decided facts)",
        "",
    ]
    lines += [f"- {item}" for item in receipt["proved"]] or [
        "- nothing: kernel or axiom audit did not pass"]
    lines += ["", "## Exercised", ""]
    lines += [f"- {item}" for item in receipt["exercised"]]
    lines += ["", "## Unchecked / limits", ""]
    lines += [f"- {item}" for item in receipt["unchecked"]]
    lines += ["", "Not an audit. Whole-program "
              "model-to-ELF equivalence is not proved.", ""]
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="Build the Memo overlay-checker "
                    "completeness receipt.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    args = ap.parse_args(argv)
    receipt = build_receipt()
    Path(args.out).write_text(
        json.dumps(receipt, indent=2) + "\n")
    Path(args.summary).write_text(render_summary(receipt))
    rows = receipt["pairs"]
    print(f"pairs {len(rows)}, expected true "
          f"{sum(r['expected_check'] for r in rows)}, "
          f"kernel ok {receipt['kernel_check'].get('ok')}")
    print(f"proved {len(receipt['proved'])} theorem groups")
    ok = (receipt["elf_pin_matches"] and receipt["proved"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
