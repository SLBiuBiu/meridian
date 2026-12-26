import hashlib
import os
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "proof"))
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


if __name__ == "__main__":
    unittest.main()
