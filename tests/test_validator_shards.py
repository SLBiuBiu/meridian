"""CI validator sharding: matrix partitions the leg registry.

The workflow matrix is parsed with a regex (no yaml dependency
in the test env). If a leg is added to LEG_NAMES without a
shard, or an SPL/Token-2022 pair is split across shards (the
assert sections compare the pair's fresh accounts, and the
ATA legs read their token leg's mint), these tests fail here
rather than in the Agave workflow.
"""
import importlib.util
import pathlib
import re
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "proof"))
sys.path.insert(0, str(ROOT / "tools"))

import test_validator  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "check_validator_output",
    ROOT / "tools" / "check_validator_output.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def matrix_shards():
    text = (ROOT / ".github" / "workflows"
            / "validator.yml").read_text()
    shards = {}
    for name, legs in re.findall(
            r'- shard: (\S+)\n\s+legs: "([^"]+)"', text):
        shards[name] = [leg.strip() for leg in legs.split(",")]
    return shards


class MatrixTests(unittest.TestCase):
    def test_shards_partition_registry(self):
        shards = matrix_shards()
        self.assertGreaterEqual(len(shards), 2)
        flat = [leg for legs in shards.values() for leg in legs]
        self.assertEqual(sorted(flat),
                         sorted(test_validator.LEG_NAMES))
        self.assertEqual(len(flat), len(set(flat)),
                         "leg in more than one shard")

    def test_dependencies_and_pairs_share_a_shard(self):
        shards = matrix_shards()
        owner = {leg: name for name, legs in shards.items()
                 for leg in legs}
        for leg, deps in test_validator.LEG_DEPENDENCIES.items():
            for dep in deps:
                self.assertEqual(owner[leg], owner[dep],
                                 f"{leg} split from {dep}")
        for leg in test_validator.LEG_NAMES:
            if leg.startswith("token_2022"):
                pair = "token" + leg[len("token_2022"):]
            elif leg.endswith("_2022"):
                pair = leg[:-len("_2022")]
            else:
                continue
            if pair not in owner:
                continue  # unpaired leg (e.g. Token-2022 extensions)
            self.assertEqual(owner[leg], owner[pair],
                             f"{leg} split from {pair}")

    def test_gate_job_requires_shards(self):
        text = (ROOT / ".github" / "workflows"
                / "validator.yml").read_text()
        self.assertIn("agave-validator-gate:", text)
        self.assertIn("needs: agave-test-validator", text)
        self.assertIn("check_validator_output.py --union", text)
        self.assertIn("fail-fast: false", text)


def fake_output(legs):
    out = {"backend": "agave", "sbpf_version": 3,
           "legs_run": list(legs)}
    for leg in legs:
        out[leg] = {}
    if "lifecycle" in legs:
        out["receipt"] = {}
        out["slot"] = 1
    return out


class UnionTests(unittest.TestCase):
    def test_union_rejects_dropped_leg(self):
        shards = matrix_shards()
        outputs = [fake_output(legs)
                   for legs in list(shards.values())[:-1]]
        with self.assertRaises(AssertionError) as ctx:
            checker.check_union(outputs)
        self.assertIn("dropped", str(ctx.exception))

    def test_union_rejects_duplicated_leg(self):
        outputs = [fake_output(["memo"]), fake_output(["memo"])]
        with self.assertRaises(AssertionError) as ctx:
            checker.check_union(outputs)
        self.assertIn("more than one shard", str(ctx.exception))

    def test_union_rejects_unknown_leg(self):
        with self.assertRaises(AssertionError):
            checker.check_union([fake_output(["nope"])])

    def test_shard_mode_rejects_wrong_legs_run(self):
        out = fake_output(["memo"])
        with self.assertRaises(AssertionError):
            checker.check_legs(out, ("lifecycle",))

    def test_every_leg_has_gate_or_section(self):
        # Legs without a workflow assert section are gated by
        # _run_ok in proof/test_validator.py; pin that split so
        # a new leg cannot land with neither.
        sectioned = set(checker.SECTION_CHECKS)
        unsectioned = set(test_validator.LEG_NAMES) - sectioned
        self.assertTrue(all(
            leg.startswith(("token_multisig", "token_2022_multisig"))
            for leg in unsectioned), unsectioned)


if __name__ == "__main__":
    unittest.main()
