import ast
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_DNS_SHA = "697e8f7c362954353ea2275dd1bde907c54d19c7"
EXPECTED_FIREWALL_SHA = "a6da4a5b90b8733bad747afda3ab817f6415b5f0"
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

    def test_transform_refuses_dirty_tracked_sources_and_revalidates_lock(self):
        prepare = ROOT / "tools/prepare_ps5_tree.py"
        source = prepare.read_text(encoding="utf-8")
        self.assertIn("def require_clean_tracked_tree(", source)
        self.assertIn('"diff", "--quiet", "--"', source)
        self.assertIn('"diff", "--cached", "--quiet", "--"', source)
        self.assertIn('require_clean_tracked_tree(suite, "nanoSUITE")', source)
        self.assertIn(
            'require_clean_tracked_tree(firewall, "pinned nanoFIREWALL")',
            source,
        )
        self.assertIn("def validate_component_lock(", source)
        self.assertIn("validate_component_lock(suite)", source)
        self.assertIn("check_components.py", source)

    def test_bearssl_manifest_pin_is_explicitly_verified_by_transform(self):
        prepare = ROOT / "tools/prepare_ps5_tree.py"
        self.assertEqual(
            constant(prepare, "BEARSSL_SHA"),
            EXPECTED_BEARSSL_SHA,
        )
        source = prepare.read_text(encoding="utf-8")
        self.assertIn('firewall / "tools" / "build_bearssl.sh"', source)
        self.assertIn('if f"ref={BEARSSL_SHA}" not in bearssl_text:', source)
        self.assertIn('f"BEARSSL_BUILD_SHA := {BEARSSL_SHA}\\n"', source)
        self.assertNotIn('BEARSSL_BUILD_SHA ?=', source)
        self.assertIn(
            "-DNF_BEARSSL_BUILD_SHA='\\\"$(BEARSSL_BUILD_SHA)\\\"'",
            source,
        )


if __name__ == "__main__":
    unittest.main()
