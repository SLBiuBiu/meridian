import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proof"))
import behavior
import chain
import memo_bridge
import test_validator


class Ed25519Test(unittest.TestCase):
    def test_rfc8032_vector(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60")
        self.assertEqual(
            test_validator.ed25519_public_key(seed).hex(),
            "d75a980182b10ab7d54bfed3c964073a"
            "0ee172f3daa62325af021a68f707511a")
        self.assertEqual(
            test_validator.ed25519_sign(seed, b"").hex(),
            "e5564300c360ac729086e2cc806e828a"
            "84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46b"
            "d25bf5f0595bbe24655141438e7a100b")

class TransactionShapeTest(unittest.TestCase):
    def test_legacy_tx_layout(self):
        payer = test_validator.Keypair(bytes([1]) * 32)
        channel = test_validator.Keypair(bytes([2]) * 32)
        program = bytes([7]) * 32
        tx = test_validator.build_transaction(
            payer, [payer, channel],
            [(chain.b58decode(test_validator.SYSTEM_PROGRAM),
              [(payer.pubkey, True, True),
               (channel.pubkey, True, True)],
              struct.pack("<IQQ", 0, 1000, 89) + program)],
            bytes(32))
        # compact-u16 sig count, 2 sigs, header 2/0/1
        self.assertEqual(tx[0], 2)
        self.assertEqual(tx[1 + 128:1 + 128 + 3], bytes([2, 0, 1]))
        self.assertEqual(
            test_validator.ed25519_public_key(payer.seed),
            payer.pubkey)

    def test_upgraded_variant_one_byte(self):
        elf = (Path(__file__).resolve().parent.parent / "proof"
               / "settlement-program" / "deploy"
               / "meridian_settlement.so").read_bytes()
        variant = test_validator.upgraded_variant(elf)
        self.assertEqual(len(variant), len(elf))
        self.assertEqual(
            sum(a != b for a, b in zip(elf, variant, strict=True)), 1)

    def test_set_authority_shape(self):
        program = test_validator.Keypair(bytes([3]) * 32)
        current = test_validator.Keypair(bytes([4]) * 32)
        new = test_validator.Keypair(bytes([5]) * 32)
        _pid, accounts, data = \
            test_validator.set_authority_instruction(
                program, current.pubkey, new.pubkey)
        # New authority is an account reference, data is the
        # bare variant; omitting the account is immutability.
        self.assertEqual(data, struct.pack("<I", 4))
        self.assertEqual([a[0] for a in accounts[1:]],
                         [current.pubkey, new.pubkey])
        _pid, accounts, data = \
            test_validator.set_authority_instruction(
                program, current.pubkey, None)
        self.assertEqual(len(accounts), 2)

    def test_loader_completion_shapes(self):
        program = test_validator.Keypair(bytes([3]) * 32)
        current = test_validator.Keypair(bytes([4]) * 32)
        new = test_validator.Keypair(bytes([5]) * 32)
        _pid, accounts, data = \
            test_validator.set_authority_checked_instruction(
                program, current.pubkey, new.pubkey)
        self.assertEqual(data, struct.pack("<I", 7))
        self.assertEqual(accounts[1], (current.pubkey, True,
                                       False))
        self.assertEqual(accounts[2], (new.pubkey, True, False))
        _pid, accounts, _data = \
            test_validator.set_authority_checked_instruction(
                program, current.pubkey, new.pubkey,
                new_signer=False)
        self.assertEqual(accounts[2], (new.pubkey, False,
                                       False))
        _pid, accounts, data = \
            test_validator.extend_program_instruction(
                program, current.pubkey, 10240)
        self.assertEqual(data, struct.pack("<II", 6, 10240))
        self.assertEqual(len(accounts), 4)
        self.assertEqual(accounts[3], (current.pubkey, True,
                                       True))
        buffer_acct = bytes([9]) * 32
        _pid, accounts, data = \
            test_validator.close_instruction(
                buffer_acct, current.pubkey, new.pubkey)
        self.assertEqual(data, struct.pack("<I", 5))
        self.assertEqual(len(accounts), 3)
        _pid, accounts, _data = \
            test_validator.close_instruction(
                buffer_acct, current.pubkey, new.pubkey,
                program_kp=program)
        self.assertEqual(len(accounts), 4)
        self.assertEqual(accounts[3][0], program.pubkey)

    def test_parse_tx_evidence(self):
        ev = test_validator.parse_tx_evidence({
            "slot": 123,
            "meta": {"fee": 5000, "computeUnitsConsumed": 1346,
                     "err": None,
                     "logMessages": ["a", "b", "c", "d"]}})
        self.assertTrue(ev["available"])
        self.assertEqual(ev["slot"], 123)
        self.assertEqual(ev["fee"], 5000)
        self.assertEqual(ev["compute_units"], 1346)
        self.assertEqual(ev["log_tail"], ["b", "c", "d"])
        missing = test_validator.parse_tx_evidence(None)
        self.assertFalse(missing["available"])
        self.assertIsNone(missing["compute_units"])

    def test_memo_fixture_is_pinned_deployed_bytes(self):
        elf = test_validator.MEMO_FIXTURE.read_bytes()
        self.assertEqual(len(elf), 74800)
        self.assertEqual(hashlib.sha256(elf).hexdigest(),
                         memo_bridge.MEMO_ELF_SHA256)
        # sBPF v0: why the leg preloads instead of deploying
        # through the upgradeable loader.
        self.assertEqual(elf[0x30], 0)

    def test_memo_cases_match_model_expectations(self):
        payer = test_validator.Keypair(bytes([6]) * 32)
        cases = test_validator.memo_cases(
            payer.pubkey, bytes([9]) * 32)
        self.assertEqual(
            [c[0] for c in cases],
            ["valid-signer", "valid-multibyte-signer",
             "invalid-overlong-signer",
             "invalid-surrogate-signer", "unsigned-account",
             "unsigned-second", "zero-accounts-valid",
             "zero-accounts-invalid"])
        for _label, signers, accounts, data in cases:
            # The model's signer view must be the account list
            # actually sent, or the comparison is meaningless.
            self.assertEqual(
                [a[1] for a in accounts], list(signers))
            model = memo_bridge.memo_model_full(signers, data)
            self.assertEqual(
                model["ok"],
                all(signers)
                and memo_bridge.valid_utf8(data))

    def test_instruction_error_kind(self):
        self.assertIsNone(
            test_validator.instruction_error_kind(None))
        self.assertEqual(
            test_validator.instruction_error_kind(
                {"InstructionError":
                 [0, "MissingRequiredSignature"]}),
            "MissingRequiredSignature")
        self.assertEqual(
            test_validator.instruction_error_kind(
                {"InstructionError":
                 [1, {"Custom": 42}]}),
            "Custom")

    def test_token_and_ata_fixtures_are_pinned_deployed_bytes(self):
        # Pins are the hashes in the checked-in receipts
        # (spl-token-2026-12-23, associated-token-2026-12-24);
        # both ELFs are sBPF v0, which is why the legs preload
        # instead of deploying through the upgradeable loader.
        for fixture, pin, size in (
                (test_validator.TOKEN_FIXTURE,
                 test_validator.TOKEN_ELF_SHA256, 108600),
                (test_validator.ATA_FIXTURE,
                 test_validator.ATA_ELF_SHA256, 105032)):
            elf = fixture.read_bytes()
            self.assertEqual(len(elf), size)
            self.assertEqual(hashlib.sha256(elf).hexdigest(), pin)
            self.assertEqual(elf[0x30], 0)
        self.assertEqual(
            [p[0] for p in test_validator.PRELOADED_PROGRAMS],
            ["memo", "spl-token", "associated-token"])
        self.assertEqual(test_validator.fixture_pin_mismatches(),
                         [])

    def test_token_role_seeds_derive_model_keys(self):
        # The validator leg signs for the behavior model's
        # roles itself; the seeds must derive exactly the
        # pubkeys token_cases names, or the instruction data
        # (mint authority, account owner) points elsewhere.
        keys, cases = behavior.token_cases()
        self.assertEqual(len(cases), 25)
        for role, pubkey in keys.items():
            derived = test_validator.Keypair(
                behavior.token_role_seed(role))
            self.assertEqual(derived.pubkey, pubkey, role)

    def test_token_state_matches(self):
        model = {"mint": b"m" * 82, "src": b"s" * 165,
                 "dst": "closed"}
        self.assertTrue(test_validator.token_state_matches(
            model, {"mint": b"m" * 82, "src": b"s" * 165,
                    "dst": None}))
        # A closed account that still reads back bytes, and a
        # live account whose bytes drifted, both fail.
        self.assertFalse(test_validator.token_state_matches(
            model, {"mint": b"m" * 82, "src": b"s" * 165,
                    "dst": b"d" * 165}))
        self.assertFalse(test_validator.token_state_matches(
            model, {"mint": b"m" * 82, "src": b"x" * 165,
                    "dst": None}))

    def test_ata_address_matches_chain_derivation(self):
        owner = test_validator.Keypair(bytes([8]) * 32).pubkey
        mint = test_validator.Keypair(bytes([9]) * 32).pubkey
        address, bump = test_validator.ata_address(owner, mint)
        # chain.find_program_address is the independent
        # derivation the receipt metadata leg uses.
        expected, expected_bump = chain.find_program_address(
            [owner, chain.b58decode(behavior.TOKEN_PROGRAM_ID),
             mint],
            test_validator.ATA_PROGRAM_ID)
        self.assertEqual(chain.b58encode(address), expected)
        self.assertEqual(bump, expected_bump)
        self.assertFalse(chain.is_on_curve(address))

    def test_cpi_log_evidence(self):
        logs = [
            "Program ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
            " invoke [1]",
            "Program log: Create",
            "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
            " invoke [2]",
            "Program return: "
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
            " pQAAAAAAAAA=",
            "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
            " success",
            "Program 11111111111111111111111111111111 invoke [2]",
            "Program 11111111111111111111111111111111 success",
            "Program ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
            " success",
        ]
        cpi = test_validator.cpi_log_evidence(logs)
        self.assertEqual(cpi["max_depth"], 2)
        self.assertEqual(
            cpi["inner_program_ids"],
            [behavior.TOKEN_PROGRAM_ID,
             test_validator.SYSTEM_PROGRAM])
        self.assertEqual(len(cpi["invokes"]), 3)
        self.assertEqual(len(cpi["return_data"]), 1)
        self.assertEqual(cpi["return_data"][0]["program_id"],
                         behavior.TOKEN_PROGRAM_ID)
        # The account-size answer is a u64: 165, the token
        # account length, little-endian.
        self.assertEqual(cpi["return_data"][0]["data_len"], 8)
        empty = test_validator.cpi_log_evidence([])
        self.assertEqual(empty["max_depth"], 0)
        self.assertEqual(empty["inner_program_ids"], [])
        self.assertEqual(empty["return_data"], [])

    def test_parse_tx_evidence_inner_instructions(self):
        ev = test_validator.parse_tx_evidence({
            "slot": 7,
            "meta": {"fee": 5000, "computeUnitsConsumed": 13409,
                     "err": None,
                     "logMessages": [
                         "Program X invoke [1]",
                         "Program Y invoke [2]"],
                     "innerInstructions": [{
                         "index": 0,
                         "instructions": [
                             {"stackHeight": 2},
                             {"stackHeight": 2}]}]}})
        self.assertEqual(ev["inner_instruction_count"], 2)
        self.assertEqual(ev["inner_max_stack_height"], 2)
        self.assertEqual(ev["cpi"]["max_depth"], 2)
        missing = test_validator.parse_tx_evidence(None)
        self.assertIsNone(missing["inner_instruction_count"])
        self.assertEqual(missing["cpi"]["max_depth"], 0)

    def test_find_bin_or_none(self):
        found = test_validator.find_solana_bin()
        self.assertTrue(found is None or
                        (found / "solana-test-validator").exists())


@unittest.skipUnless(
    os.environ.get("MERIDIAN_TEST_VALIDATOR") == "1",
    "integration: set MERIDIAN_TEST_VALIDATOR=1 with Agave installed")
class TestValidatorIntegrationTest(unittest.TestCase):
    def test_deploy_execute_receipt(self):
        out = test_validator.run()
        self.assertEqual(out["level"], "test-validator", out)
        self.assertTrue(out["receipt"]["elf_hash_matches"], out)
        self.assertTrue(
            out["receipt"]["authority_is_deployer"], out)
        self.assertEqual(
            [s["err"] for s in out["steps"][:3]], [None] * 3)
        self.assertIsNotNone(out["steps"][3]["err"])
        self.assertEqual(out["channel"]["spent"], 400_000)
        self.assertEqual(out["channel"]["open"], 1)
        life = out["lifecycle"]
        self.assertEqual([s["err"] for s in life["steps"]],
                         [None] * len(life["steps"]))
        self.assertTrue(life["receipt_stale_after_upgrade"])
        self.assertTrue(life["receipt_stale_after_rotation"])
        self.assertTrue(life["immutable_at_end"])
        self.assertTrue(life["upgrade_after_immutable_rejected"])
        self.assertTrue(
            life["elf_unchanged_after_rejected_upgrade"])
        self.assertEqual(
            life["receipt_verdict_sequence"],
            ["fresh", "stale", "fresh", "stale", "fresh"])
        self.assertIsNone(life["final_receipt_authority"])
        self.assertTrue(life["refusals_all_rejected"])
        self.assertTrue(life["unchanged_after_refusals"])
        self.assertTrue(life["receipt_fresh_after_refusals"])
        loader = life["loader_completion"]
        self.assertTrue(loader["extend_grew_space"])
        self.assertEqual(
            loader["programdata_lamports_after_close"], 0)
        self.assertEqual(loader["buffer_lamports_after_close"], 0)
        self.assertIsNotNone(
            loader["close_buffer_wrong_authority"]["err"])
        settle = life["tx_evidence"]["settle"]
        self.assertTrue(settle["available"])
        self.assertGreater(settle["compute_units"], 0)
        self.assertGreater(settle["fee"], 0)
        memo = out["memo"]
        self.assertTrue(memo["fixture_matches_pin"], memo)
        self.assertEqual(memo["sbpf_version"], 0)
        self.assertFalse(memo["loader_deploy_attempted"])
        self.assertTrue(memo["all_agree"], memo["cases"])
        self.assertEqual(len(memo["cases"]), 8)
        self.assertEqual(memo["tie_verdict"], "match")
        self.assertEqual(memo["receipt_verdict"], "fresh")
        self.assertEqual(
            memo["readback"]["bytecode_sha256"],
            memo_bridge.MEMO_ELF_SHA256)
        self.assertIsNone(
            memo["readback"]["upgrade_authority"])
        token = out["token"]
        self.assertTrue(token["fixture_matches_pin"], token)
        self.assertEqual(token["sbpf_version"], 0)
        self.assertFalse(token["loader_deploy_attempted"])
        self.assertTrue(token["all_agree"], token["cases"])
        self.assertEqual(len(token["cases"]), 25)
        self.assertTrue(all(c["state_match"]
                            for c in token["cases"]))
        self.assertEqual(token["tie_verdict"], "match")
        self.assertEqual(token["receipt_verdict"], "fresh")
        self.assertEqual(token["readback"]["bytecode_sha256"],
                         test_validator.TOKEN_ELF_SHA256)
        self.assertIsNone(token["readback"]["upgrade_authority"])
        self.assertTrue(token["dst_closed"])
        self.assertEqual(token["final_mint"]["supply"], 1_000_000)
        self.assertEqual(token["final_src"]["amount"], 1_000_000)
        ata = out["associated_token"]
        self.assertTrue(ata["fixture_matches_pin"], ata)
        self.assertEqual(ata["sbpf_version"], 0)
        self.assertFalse(ata["loader_deploy_attempted"])
        self.assertTrue(ata["all_agree"], ata["cases"])
        self.assertEqual(
            [c["label"] for c in ata["cases"]],
            ["create", "create-again", "create-idempotent"])
        self.assertIsNotNone(ata["cases"][1]["err"])
        self.assertEqual(ata["tie_verdict"], "match")
        self.assertEqual(ata["receipt_verdict"], "fresh")
        self.assertEqual(ata["readback"]["bytecode_sha256"],
                         test_validator.ATA_ELF_SHA256)
        self.assertIsNone(ata["readback"]["upgrade_authority"])
        self.assertEqual(ata["cpi_max_depth"], 2)
        self.assertEqual(
            set(ata["cpi_inner_program_ids"]),
            {behavior.TOKEN_PROGRAM_ID,
             test_validator.SYSTEM_PROGRAM})
        self.assertEqual(len(ata["return_data"]), 1)
        self.assertEqual(ata["return_data"][0]["program_id"],
                         behavior.TOKEN_PROGRAM_ID)
        self.assertEqual(ata["account_owner"],
                         behavior.TOKEN_PROGRAM_ID)
        self.assertEqual(ata["account_data_len"],
                         behavior.ACCOUNT_LEN)
        self.assertEqual(ata["decoded"]["amount"], 0)
        self.assertEqual(ata["decoded"]["state"], 1)
        self.assertTrue(
            ata["unchanged_after_refusal_and_idempotent"])


if __name__ == "__main__":
    unittest.main()
