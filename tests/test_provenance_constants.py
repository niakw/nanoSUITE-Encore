import ast
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_DNS_SHA = "697e8f7c362954353ea2275dd1bde907c54d19c7"
EXPECTED_FIREWALL_SHA = "f46893df0efabc1d93ce98b373a76e7d85f320cd"
EXPECTED_SDK_SHA = "4122b714c7e7a9449d403812b9d640bf7a55af3f"
EXPECTED_BEARSSL_SHA = "7bea48e5e850ab4cafbe68d3765cdaba13a86d6f"


def constant(path: Path, name: str):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found in {path}")


class ProvenanceConstantTests(unittest.TestCase):
    def test_dns_source_sha_matches_lock_generator_transform_and_generated_header(self):
        lock = json.loads((ROOT / "COMPONENTS.lock").read_text(encoding="utf-8"))
        self.assertEqual(
            lock["components"]["dns"]["integration_source_sha"],
            EXPECTED_DNS_SHA,
        )
        self.assertEqual(
            constant(ROOT / "tools/generate_dns_policy.py", "SOURCE_SHA"),
            EXPECTED_DNS_SHA,
        )
        self.assertEqual(
            constant(ROOT / "tools/prepare_ps5_tree.py", "DNS_INTEGRATION_SHA"),
            EXPECTED_DNS_SHA,
        )
        generated = (ROOT / "src/generated/dns_mandatory_masks.inc").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            f"Source: niakw/nanoDNS-Encore @ {EXPECTED_DNS_SHA}",
            generated,
        )

    def test_firewall_and_sdk_transform_pins_match_lock_and_documented_sdk(self):
        lock = json.loads((ROOT / "COMPONENTS.lock").read_text(encoding="utf-8"))
        self.assertEqual(
            lock["components"]["firewall"]["integration_source_sha"],
            EXPECTED_FIREWALL_SHA,
        )
        self.assertEqual(
            constant(ROOT / "tools/prepare_ps5_tree.py", "FIREWALL_SHA"),
            EXPECTED_FIREWALL_SHA,
        )
        self.assertEqual(
            constant(ROOT / "tools/prepare_ps5_tree.py", "PS5_SDK_SHA"),
            EXPECTED_SDK_SHA,
        )

    def test_bearssl_manifest_pin_matches_parent_build_script(self):
        self.assertEqual(
            constant(ROOT / "tools/prepare_ps5_tree.py", "BEARSSL_SHA"),
            EXPECTED_BEARSSL_SHA,
        )
        parent_script = (
            ROOT / "tests" / "fixtures" / "bearssl_ref.txt"
        )
        self.assertTrue(parent_script.is_file())
        self.assertEqual(
            parent_script.read_text(encoding="utf-8").strip(),
            EXPECTED_BEARSSL_SHA,
        )


if __name__ == "__main__":
    unittest.main()
