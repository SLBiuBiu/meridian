"""Behavior leg: model, layouts and the differential comparator.

No network and no LiteSVM here: the live run is exercised when a
receipt is issued with --behavior, and the checked-in receipt's
cases are asserted in test_proof_receipt. These tests pin the
model the live run is checked against, so a model edit that
changes a prediction fails loudly instead of silently agreeing
with whatever the program does.
"""
import base64
import hashlib
import itertools
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))

import behavior  # noqa: E402
import chain  # noqa: E402


class Ed25519(unittest.TestCase):
    def test_throwaway_payer_address(self):
        # Cross-checked against the JS driver's derivation when
        # the leg was built; the live run also asserts the
        # driver derives the same addresses the model names.
        pub = behavior.ed25519_pubkey(behavior._seed("payer"))
        self.assertEqual(
            chain.b58encode(pub),
            "4meRgxau2y3LJKWJCMnM4k6E9qmBdTzQApv7rw2GmBcK")

    def test_seed_length_checked(self):
        with self.assertRaises(ValueError):
            behavior.ed25519_pubkey(b"short")


class Layouts(unittest.TestCase):
    def test_mint_round_trip(self):
        keys, _cases = behavior.token_cases()
        mint = {"initialized": True, "decimals": 6,
                "supply": 940_000,
                "mint_authority": keys["payer"],
                "freeze_authority": None}
        raw = behavior.encode_mint(mint)
        self.assertEqual(len(raw), behavior.MINT_LEN)
        decoded = behavior.decode_mint(raw)
        self.assertEqual(decoded["supply"], 940_000)
        self.assertEqual(decoded["decimals"], 6)
        self.assertEqual(decoded["mint_authority"],
                         chain.b58encode(keys["payer"]))
        self.assertIsNone(decoded["freeze_authority"])

    def test_account_round_trip_and_stale_delegate(self):
        keys, _cases = behavior.token_cases()
        acct = behavior._blank_account()
        acct.update(initialized=True, mint=keys["mint"],
                    owner=keys["payer"], amount=640_000, state=1,
                    delegate=None,
                    delegate_stale=keys["mallory"])
        raw = behavior.encode_account(acct)
        self.assertEqual(len(raw), behavior.ACCOUNT_LEN)
        self.assertIsNone(behavior.decode_account(raw)["delegate"])
        # Zero tag, stale pubkey bytes still in the slot.
        self.assertEqual(struct.unpack_from("<I", raw, 72)[0], 0)
        self.assertEqual(raw[76:108], keys["mallory"])

    def test_instruction_coption_is_one_byte_tag(self):
        keys, _cases = behavior.token_cases()
        self.assertEqual(behavior._ix_coption(None), b"\x00")
        self.assertEqual(behavior._ix_coption(keys["mallory"]),
                         b"\x01" + keys["mallory"])


class ModelSequence(unittest.TestCase):
    def test_case_shape(self):
        _keys, cases = behavior.token_cases()
        self.assertEqual(len(cases), 25)
        names = [c["name"] for c in cases]
        self.assertEqual(len(set(names)), len(names))
        failures = [c for c in cases if not c["expect_ok"]]
        self.assertEqual(len(failures), 9)
        for case in failures:
            self.assertTrue(case["expect_reason"], case["name"])

    def test_failure_cases_leave_model_unchanged(self):
        _keys, cases = behavior.token_cases()
        for prev, case in itertools.pairwise(cases):
            if not case["expect_ok"]:
                self.assertEqual(case["model"], prev["model"],
                                 case["name"])

    def test_invariants_hold_every_case(self):
        for program_id in behavior.modeled_programs():
            _keys, cases = behavior.token_cases(program_id)
            self.assertEqual(len(cases), 25)
            for case in cases:
                inv = case["invariants"]
                self.assertTrue(inv["supply_conservation"],
                                case["name"])
                self.assertTrue(inv["balances_within_supply"],
                                case["name"])
                self.assertTrue(inv["account_states_valid"],
                                case["name"])

    def test_freeze_thaw_sequence_modelled(self):
        _keys, cases = behavior.token_cases()
        by_name = {c["name"]: c for c in cases}
        frozen = behavior.decode_account(
            by_name["freeze_src"]["model"]["src"])
        thawed = behavior.decode_account(
            by_name["thaw_src"]["model"]["src"])
        self.assertEqual(frozen["state"], 2)
        self.assertEqual(thawed["state"], 1)
        self.assertFalse(
            by_name["transfer_from_frozen"]["expect_ok"])
        self.assertFalse(
            by_name["freeze_by_wrong_authority"]["expect_ok"])

    def test_delegate_residue_differs_by_program(self):
        # SPL Token leaves stale delegate bytes in the cleared
        # slot; Token-2022 zeroes the slot. Both byte-exact.
        _k, spl = behavior.token_cases()
        _k, t22 = behavior.token_cases(
            behavior.TOKEN_2022_PROGRAM_ID)
        spl_src = {c["name"]: c for c in spl}[
            "transfer_by_delegate"]["model"]["src"]
        t22_src = {c["name"]: c for c in t22}[
            "transfer_by_delegate"]["model"]["src"]
        self.assertNotEqual(spl_src[76:108], bytes(32))
        self.assertEqual(t22_src[76:108], bytes(32))

    def test_final_model_state(self):
        keys, cases = behavior.token_cases()
        final = cases[-1]["model"]
        mint = behavior.decode_mint(final["mint"])
        src = behavior.decode_account(final["src"])
        self.assertEqual(mint["supply"], 1_000_000)
        self.assertEqual(mint["mint_authority"],
                         chain.b58encode(keys["mallory"]))
        self.assertEqual(src["amount"], 1_000_000)
        self.assertEqual(final["dst"], "closed")


class AtaModel(unittest.TestCase):
    def test_case_shape_and_refusals(self):
        _keys, cases, derivations = behavior.ata_cases()
        self.assertEqual(len(cases), 16)
        refused = [c for c in cases if not c["expect_ok"]]
        self.assertEqual(len(refused), 10)
        # Every refusal, and the idempotent re-create, leaves
        # the modeled state exactly as the previous case left
        # it: that is the claim the live run is checked on.
        prev = None
        for case in cases:
            if prev is not None and (
                    not case["expect_ok"]
                    or case["name"].endswith("_unchanged")):
                self.assertEqual(case["model"], prev["model"],
                                 case["name"])
                self.assertEqual(case["model_owner"],
                                 prev["model_owner"],
                                 case["name"])
            prev = case
        self.assertEqual(
            len({d["address"] for d in derivations.values()}),
            len(derivations))

    def test_derivations_bind_wallet_and_mint(self):
        keys, cases, derivations = behavior.ata_cases()
        for role, d in derivations.items():
            address, bump = chain.find_program_address(
                [chain.b58decode(d["wallet"]),
                 chain.b58decode(behavior.TOKEN_PROGRAM_ID),
                 chain.b58decode(d["mint_address"])],
                behavior.ATA_PROGRAM_ID)
            self.assertEqual(address, d["address"], role)
            self.assertEqual(bump, d["bump"], role)
            self.assertEqual(chain.b58encode(keys[role]),
                             d["address"], role)
        # The off-curve wallet really is off-curve, and the
        # final model binds every created ATA to its seeds.
        self.assertFalse(chain.is_on_curve(
            chain.b58decode(derivations["ata_offcurve"]
                            ["wallet"])))
        final = cases[-1]
        self.assertEqual(final["invariants"]["created_count"], 5)
        for role, binding in final["bindings"].items():
            fields = behavior.decode_account(
                final["model"][role])
            self.assertEqual(fields["mint"],
                             binding["mint_address"], role)
            self.assertEqual(fields["owner"],
                             binding["wallet"], role)
            self.assertEqual(fields["amount"], 0, role)
        # The squat account stays wrongly bound on purpose.
        squat = behavior.decode_account(
            final["model"]["ata_squat"])
        self.assertNotEqual(
            squat["mint"],
            derivations["ata_squat"]["mint_address"])

    def test_dependency_pin_ties_to_token_receipt(self):
        receipt = json.loads(
            (ROOT / "proof" / "receipts"
             / "spl-token-2026-12-23.json").read_text())
        self.assertEqual(
            behavior.TOKEN_ELF_SHA256,
            receipt["program"]["bytecode_sha256"])
        # Missing or wrong dependency bytes refuse to run
        # rather than checking against another token program.
        out = behavior.run_ata_behavior(b"elf", None)
        self.assertEqual(out["level"], "not-run")
        out = behavior.run_ata_behavior(b"elf", b"other bytes")
        self.assertEqual(out["level"], "not-run")
        self.assertIn("does not match", out["reason"])
        self.assertIn(behavior.ATA_PROGRAM_ID,
                      behavior.modeled_programs())

    def test_ata_comparator_exact_and_corrupt(self):
        _keys, cases, _derivations = behavior.ata_cases()

        def results(corrupt=None):
            out = []
            lamports = dict(behavior.ATA_SEED_LAMPORTS)
            for case in cases:
                accounts = {}
                for role in behavior.ATA_ROLES:
                    expected = case["model"][role]
                    if expected is None:
                        accounts[role] = None
                        continue
                    raw = bytearray(expected)
                    if corrupt == (case["name"], role) and raw:
                        raw[0] ^= 1
                    if role in case["bindings"]:
                        lamports[role] = 754_475
                    accounts[role] = {
                        "lamports": lamports.get(role, 754_475),
                        "data_b64": base64.b64encode(
                            bytes(raw)).decode(),
                        "owner": case["model_owner"][role],
                        "executable": False}
                out.append({"ok": case["expect_ok"],
                            "err": None, "logs": [],
                            "compute_units": 1,
                            "accounts_after": accounts})
            return out

        compared = behavior.compare_ata_cases(cases, results())
        self.assertTrue(all(c["match"] for c in compared))
        self.assertTrue(all(c["invariants_hold"]
                            for c in compared))
        bad = behavior.compare_ata_cases(
            cases, results(corrupt=("create_second_mint",
                                    "ata_mint2")))
        by_name = {c["name"]: c for c in bad}
        self.assertFalse(by_name["create_second_mint"]["match"])
        self.assertTrue(
            by_name["create_idempotent_absent"]["match"])


def fake_results(cases, corrupt=None):
    results = []
    for case in cases:
        accounts = {}
        for role in ("mint", "src", "dst"):
            expected = case["model"][role]
            if expected == "closed":
                accounts[role] = None
            else:
                raw = bytearray(expected)
                if corrupt == (case["name"], role):
                    raw[0] ^= 1
                accounts[role] = {
                    "lamports": 10_000_000,
                    "data_b64": base64.b64encode(
                        bytes(raw)).decode(),
                    "owner": behavior.TOKEN_PROGRAM_ID,
                    "executable": False}
        results.append({"ok": case["expect_ok"], "err": None,
                        "logs": [], "compute_units": 1,
                        "accounts_after": accounts})
    return results


class Comparator(unittest.TestCase):
    def test_exact_model_matches(self):
        _keys, cases = behavior.token_cases()
        compared = behavior.compare_cases(
            cases, fake_results(cases))
        self.assertTrue(all(c["match"] for c in compared))
        self.assertTrue(all(c["invariants_hold"]
                            for c in compared))
        self.assertEqual(
            compared[0]["model_sha256"]["mint"],
            hashlib.sha256(cases[0]["model"]["mint"]).hexdigest())

    def test_one_flipped_byte_is_a_mismatch(self):
        _keys, cases = behavior.token_cases()
        compared = behavior.compare_cases(
            cases, fake_results(cases, corrupt=("burn", "dst")))
        by_name = {c["name"]: c for c in compared}
        self.assertFalse(by_name["burn"]["match"])
        self.assertTrue(by_name["transfer"]["match"])

    def test_wrong_outcome_is_a_mismatch(self):
        _keys, cases = behavior.token_cases()
        results = fake_results(cases)
        results[5]["ok"] = True  # over-balance transfer "succeeds"
        compared = behavior.compare_cases(cases, results)
        self.assertFalse(compared[5]["match"])


if __name__ == "__main__":
    unittest.main()
