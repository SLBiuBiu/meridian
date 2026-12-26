"""Authority classification + verified-build leg tests.

No network: classification and the verified-build pin take
fetched account fixtures shaped like chain._account output.
Curve and PDA vectors are the live values read 2026-12-26.
"""
import base64
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent
                       / "proof"))

import authority
import chain
import receipt
import sbpf

TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
TOKEN_2022_AUTHORITY = \
    "AeLmXCbPaQHGWRLr2saFsEVfmMNuKnxRAbWCT9P5twgz"
TOKEN_2022_RECORD = "6q6H47cif1dfAr7cHDn8pPZyrdVwPKtTJ28FjfnNbUb6"
# SPL Name Service authority, on-curve when probed 2026-12-26.
ON_CURVE = "NAMESwRMGCgyHhZoMZHXz1jNt4VhGUQ69FBiEKPZTSr"


def account(data=b"", owner="11111111111111111111111111111111",
            lamports=1):
    return {"owner": owner, "lamports": lamports,
            "space": len(data), "executable": False,
            "data": [base64.b64encode(data).decode(), "base64"]}


def record_bytes(program_id=TOKEN_2022,
                 signer=TOKEN_2022_AUTHORITY,
                 deploy_slot=427147035, bump=253):
    def string(text):
        raw = text.encode()
        return struct.pack("<I", len(raw)) + raw
    return (bytes.fromhex("ce65c2888771730c")
            + chain.b58decode(program_id)
            + chain.b58decode(signer)
            + string("0.5.2")
            + string("https://github.com/solana-program/"
                     "token-2022")
            + string("8867f751c0f69367ba03af4f85510b5611989491")
            + struct.pack("<I", 2)
            + string("--library-name") + string("spl_token_2022")
            + struct.pack("<Q", deploy_slot)
            + bytes([bump]))


class CurveTest(unittest.TestCase):
    def test_known_vectors(self):
        self.assertFalse(chain.is_on_curve(
            chain.b58decode(TOKEN_2022_AUTHORITY)))
        self.assertTrue(chain.is_on_curve(
            chain.b58decode(ON_CURVE)))
        self.assertTrue(chain.is_on_curve(bytes(32)))

    def test_classification_labels(self):
        none = authority.classify_authority(None)
        self.assertEqual(none["classification"], "none")
        pda = authority.classify_authority(
            TOKEN_2022_AUTHORITY,
            fetched=(account(), 10))
        self.assertEqual(pda["classification"], "off-curve PDA")
        self.assertIn("only a CPI", pda["note"])
        key = authority.classify_authority(
            ON_CURVE, fetched=(account(), 10))
        self.assertEqual(key["classification"],
                         "on-curve keypair")


class VerifiedBuildTest(unittest.TestCase):
    def test_pda_vector(self):
        address, bump = chain.find_program_address(
            [authority.VERIFY_SEED,
             chain.b58decode(TOKEN_2022_AUTHORITY),
             chain.b58decode(TOKEN_2022)],
            authority.VERIFY_PROGRAM)
        self.assertEqual(address, TOKEN_2022_RECORD)
        self.assertEqual(bump, 253)

    def test_parse_round_trip(self):
        parsed = authority.parse_build_params(record_bytes())
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["address"], TOKEN_2022)
        self.assertEqual(parsed["signer"],
                         TOKEN_2022_AUTHORITY)
        self.assertEqual(parsed["args"],
                         ["--library-name", "spl_token_2022"])
        self.assertEqual(parsed["recorded_deploy_slot"],
                         427147035)
        self.assertEqual(parsed["trailing_bytes"], 0)

    def test_parse_failures_named_not_crash(self):
        for data in (b"", b"\0" * 80,
                     record_bytes()[:90],
                     record_bytes()[:72]
                     + struct.pack("<I", 99999)):
            parsed = authority.parse_build_params(data)
            self.assertFalse(parsed["valid"])
            self.assertIn("reason", parsed)

    def test_lag_relation(self):
        leg = authority.verified_build_leg(
            TOKEN_2022, TOKEN_2022_AUTHORITY, 460497271,
            fetched=(account(record_bytes(),
                             owner=authority.VERIFY_PROGRAM),
                     486180477))
        self.assertEqual(leg["status"], "present")
        self.assertEqual(leg["deploy_slot_relation"],
                         "recorded-before-deployment")
        self.assertIn("does not cover these bytes", leg["note"])
        self.assertEqual(
            leg["data_sha256"],
            hashlib.sha256(record_bytes()).hexdigest())

    def test_absent_and_not_derivable(self):
        absent = authority.verified_build_leg(
            TOKEN_2022, TOKEN_2022_AUTHORITY, 460497271,
            fetched=(None, 1))
        self.assertEqual(absent["status"], "absent")
        self.assertEqual(absent["address"], TOKEN_2022_RECORD)
        none = authority.verified_build_leg(
            TOKEN_2022, None, 460497271)
        self.assertEqual(none["status"], "not-derivable")
        self.assertIn("absence is not claimed", none["reason"])

    def test_leg_changes(self):
        pinned = {
            "classification": {
                "classification": "off-curve PDA",
                "on_curve": False,
                "account_owner": "11111111111111111111111111111111",
                "account_space": 0},
            "verified_build": {"status": "absent"}}
        current = {
            "classification": dict(pinned["classification"]),
            "verified_build": {
                "status": "present", "data_sha256": "ab" * 32,
                "record": {"recorded_deploy_slot": 5}}}
        self.assertEqual(
            authority.leg_changes(pinned, current),
            ["verified-build-changed",
             "verified-build-deploy-slot-moved"])
        # Lamport movement alone never stales.
        moved = {"classification": dict(
            pinned["classification"], account_lamports=99),
            "verified_build": {"status": "absent"}}
        self.assertEqual(authority.leg_changes(pinned, moved),
                         [])


class SlotRelationEdgeCases(unittest.TestCase):
    """Issue #12: boundaries of the deploy-slot comparison.

    Fixtures only, no live RPC. Equal is the only relation
    under which the record names the live deployment; one
    slot either side already does not, and equal still does
    not check bytes against the recorded repo.
    """

    def _leg(self, recorded, deployed):
        return authority.verified_build_leg(
            TOKEN_2022, TOKEN_2022_AUTHORITY, deployed,
            fetched=(account(
                record_bytes(deploy_slot=recorded),
                owner=authority.VERIFY_PROGRAM), 10))

    def test_equal_slot_names_this_deployment(self):
        leg = self._leg(1000, 1000)
        self.assertEqual(leg["deploy_slot_relation"], "equal")
        self.assertIn("names this deployment", leg["note"])
        self.assertIn("source correspondence is still "
                      "unchecked", leg["note"])

    def test_one_slot_before_and_after(self):
        before = self._leg(999, 1000)
        self.assertEqual(before["deploy_slot_relation"],
                         "recorded-before-deployment")
        self.assertIn("does not cover these bytes",
                      before["note"])
        after = self._leg(1001, 1000)
        self.assertEqual(after["deploy_slot_relation"],
                         "recorded-after-deployment")
        self.assertIn("does not describe these bytes",
                      after["note"])

    def test_unknown_deployed_slot(self):
        leg = self._leg(1000, None)
        self.assertEqual(leg["deploy_slot_relation"],
                         "unknown-deployed-slot")
        self.assertIn("cannot be tied", leg["note"])

    def test_relation_helper_boundaries(self):
        rel = authority.deploy_slot_relation
        self.assertEqual(rel(5, 5), "equal")
        self.assertEqual(rel(4, 5),
                         "recorded-before-deployment")
        self.assertEqual(rel(6, 5),
                         "recorded-after-deployment")
        self.assertEqual(rel(5, None),
                         "unknown-deployed-slot")
        self.assertEqual(rel(None, 5),
                         "unknown-deployed-slot")

    def test_no_authority_absence_not_claimed(self):
        cls = authority.classify_authority(None)
        self.assertEqual(cls["classification"], "none")
        self.assertIsNone(cls["on_curve"])
        leg = authority.verified_build_leg(
            TOKEN_2022, None, 1000)
        self.assertEqual(leg["status"], "not-derivable")
        self.assertIn("absence is not claimed", leg["reason"])
        self.assertNotIn("address", leg)

    def test_redeploy_moves_relation_without_record_change(
            self):
        # Same record, same authority, program redeployed one
        # slot later: equal becomes recorded-before, and the
        # receipt stales even though the record bytes did not
        # move.
        pinned = {
            "classification": {
                "classification": "off-curve PDA",
                "on_curve": False,
                "account_owner":
                    "11111111111111111111111111111111",
                "account_space": 0},
            "verified_build": {
                "status": "present", "data_sha256": "ab" * 32,
                "deployed_slot": 1000,
                "deploy_slot_relation": "equal",
                "record": {"recorded_deploy_slot": 1000}}}
        current = copy.deepcopy(pinned)
        current["verified_build"]["deployed_slot"] = 1001
        current["verified_build"]["deploy_slot_relation"] = \
            "recorded-before-deployment"
        self.assertEqual(
            authority.leg_changes(pinned, current),
            ["deployment-slot-moved",
             "verified-build-relation-changed"])


class CheckedInGovernanceReceipt(unittest.TestCase):
    def test_eighth_receipt_equal_relation(self):
        root = Path(__file__).resolve().parent.parent
        path = (root / "proof" / "receipts"
                / "spl-governance-2026-12-26.json")
        r = json.loads(path.read_text())
        self.assertEqual(
            r["program_id"],
            "GovER5Lthms3bLBqWub97yVrMmEogzX7xNjdXpPPCVZw")
        vb = r["authority"]["verified_build"]
        self.assertEqual(
            r["authority"]["classification"]["classification"],
            "off-curve PDA")
        self.assertEqual(vb["status"], "present")
        self.assertEqual(vb["deploy_slot_relation"], "equal")
        self.assertEqual(
            vb["record"]["recorded_deploy_slot"],
            r["program"]["deployed_slot"])
        self.assertTrue(vb["address_matches_program"])
        self.assertTrue(vb["signer_matches_authority"])
        self.assertIsNone(r["behavior"])
        self.assertEqual(receipt.audit_receipt(r)["status"],
                         "consistent")


class ReceiptIntegration(unittest.TestCase):
    def _receipt(self):
        elf = sbpf.make_elf(sbpf.encode(0x95))
        info = {"program_id": TOKEN_2022, "found": True,
                "slot": 100, "owner": chain.UPGRADEABLE_LOADER,
                "executable": True, "loader": "upgradeable",
                "programdata": "Pd111",
                "upgrade_authority": TOKEN_2022_AUTHORITY,
                "deployed_slot": 460497271,
                "bytecode_len": len(elf),
                "bytecode_sha256":
                    hashlib.sha256(elf).hexdigest(),
                "is_elf": True}
        leg = {
            "program_id": TOKEN_2022,
            "classification": authority.classify_authority(
                TOKEN_2022_AUTHORITY, fetched=(account(), 100)),
            "verified_build": authority.verified_build_leg(
                TOKEN_2022, TOKEN_2022_AUTHORITY, 460497271,
                fetched=(account(
                    record_bytes(),
                    owner=authority.VERIFY_PROGRAM), 100)),
            "unchecked": ["fixture unchecked"]}
        return receipt.assemble_receipt(
            info, elf, dict(info, slot=101),
            "2026-12-26T00:00:00Z", label="Fixture",
            authority_leg=leg), info

    def test_leg_in_statement_exercised_audit_summary(self):
        r, _info = self._receipt()
        self.assertIn("off-curve PDA",
                      r["attestation"]["statement"])
        self.assertIn("recorded-before-deployment",
                      r["attestation"]["statement"])
        self.assertTrue(any("does not cover these bytes" in e
                            for e in r["exercised"]))
        self.assertEqual(receipt.audit_receipt(r)["status"],
                         "consistent")
        summary = receipt.render_summary(r)
        self.assertIn("## Authority leg", summary)
        self.assertIn("no rebuild", summary)

    def test_tampered_record_is_inconsistent(self):
        r, _info = self._receipt()
        r["authority"]["verified_build"]["record"][
            "git_url"] = "https://example.invalid/x"
        # git_url is not itself hashed in the file; the data
        # hash pin is what verify re-reads. Tampering the
        # signer breaks audit cross-checks.
        r["authority"]["verified_build"]["record"][
            "signer"] = ON_CURVE
        audit = receipt.audit_receipt(r)
        self.assertEqual(audit["status"], "inconsistent")
        self.assertTrue(any("record.signer" in p
                            for p in audit["problems"]))

    def test_verified_build_appearing_stales(self):
        r, info = self._receipt()
        current = {
            "program_id": TOKEN_2022,
            "classification": r["authority"]["classification"],
            "verified_build": {"status": "absent"},
            "unchecked": []}
        out = receipt.verify_against(
            r, info, current_authority=current)
        self.assertEqual(out["verdict"], "stale")
        self.assertIn("verified-build-changed",
                      out["authority_changes"])

    def test_classification_change_stales(self):
        r, info = self._receipt()
        current = copy.deepcopy(r["authority"])
        current["classification"]["classification"] = \
            "on-curve keypair"
        current["classification"]["on_curve"] = True
        out = receipt.verify_against(
            r, info, current_authority=current)
        self.assertEqual(out["verdict"], "stale")
        self.assertIn(
            "authority-classification-changed:classification",
            out["authority_changes"])
        self.assertIn(
            "authority-classification-changed:on_curve",
            out["authority_changes"])

    def test_lamport_only_movement_stays_fresh(self):
        r, info = self._receipt()
        current = copy.deepcopy(r["authority"])
        current["classification"]["account_lamports"] = 999999
        out = receipt.verify_against(
            r, info, current_authority=current)
        self.assertEqual(out["authority_changes"], [])
        self.assertEqual(out["verdict"], "fresh")

    def test_deployment_slot_move_stales(self):
        r, info = self._receipt()
        current = copy.deepcopy(r["authority"])
        current["verified_build"]["deployed_slot"] += 1
        out = receipt.verify_against(
            r, info, current_authority=current)
        self.assertEqual(out["verdict"], "stale")
        self.assertIn("deployment-slot-moved",
                      out["authority_changes"])

    def test_tampered_relation_or_label_is_inconsistent(
            self):
        r, _info = self._receipt()
        for mutate, marker in (
                (lambda x: x["authority"]["verified_build"]
                 .update(deploy_slot_relation="equal"),
                 "deploy_slot_relation"),
                (lambda x: x["authority"]["classification"]
                 .update(classification="on-curve keypair"),
                 "classification.classification"),
                (lambda x: x["authority"]["verified_build"]
                 .update(deployed_slot=1),
                 "verified_build.deployed_slot"),
                (lambda x: x["authority"]["verified_build"]
                 .update(address_matches_program=False),
                 "address_matches_program")):
            tampered = copy.deepcopy(r)
            mutate(tampered)
            audit = receipt.audit_receipt(tampered)
            self.assertEqual(audit["status"], "inconsistent",
                             marker)
            self.assertTrue(
                any(marker in p for p in audit["problems"]),
                audit["problems"])


class CommitmentThreading(unittest.TestCase):
    def test_commitment_reaches_account_reads(self):
        seen = []
        real = chain._account

        def fake(pubkey, url, commitment=None):
            seen.append(commitment)
            return None, 7

        chain._account = fake
        try:
            import metadata
            metadata.pin_seed(TOKEN_2022, "idl",
                              commitment="confirmed")
            authority.classify_authority(
                TOKEN_2022_AUTHORITY, commitment="confirmed")
        finally:
            chain._account = real
        self.assertEqual(seen, ["confirmed", "confirmed"])


if __name__ == "__main__":
    unittest.main()
