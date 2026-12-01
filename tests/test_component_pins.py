import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools" / "check_components.py"
LOCK = ROOT / "COMPONENTS.lock"


class ComponentPinContractTests(unittest.TestCase):
    def run_checker(self, path: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(CHECKER), str(path)],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )

    def test_canonical_lock_is_accepted(self):
        result = self.run_checker(LOCK)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("components lock: OK", result.stdout)

    def test_dns_integration_source_drift_is_rejected(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["dns"]["integration_source_sha"] = "0" * 40
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dns.integration_source_sha", result.stdout)

    def test_firewall_integration_source_drift_is_rejected(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["firewall"]["integration_source_sha"] = "1" * 40
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("firewall.integration_source_sha", result.stdout)

    def test_validated_release_sha_drift_is_rejected_even_when_well_formed(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["dns"]["validated_release_sha"] = "a" * 40
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dns.validated_release_sha", result.stdout)

    def test_artifact_digest_drift_is_rejected_even_when_well_formed(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["firewall"]["artifact_sha256"] = "b" * 64
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("firewall.artifact_sha256", result.stdout)

    def test_top_level_metadata_drift_is_rejected(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["target"] = "OTHER"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("target", result.stdout)

    def test_extra_component_metadata_is_rejected(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["dns"]["unexpected"] = "drift"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dns keys drifted", result.stdout)

    def test_extra_top_level_metadata_is_rejected(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["unexpected"] = "drift"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("top-level keys drifted", result.stdout)

    def test_malformed_component_container_is_rejected_cleanly(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"] = []
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("components must be an object", result.stdout)
        self.assertNotIn("Traceback", result.stdout)

    def test_malformed_component_entry_is_rejected_cleanly(self):
        data = json.loads(LOCK.read_text(encoding="utf-8"))
        data["components"]["dns"] = "not-an-object"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "COMPONENTS.lock"
            path.write_text(json.dumps(data), encoding="utf-8")
            result = self.run_checker(path)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dns must be an object", result.stdout)
        self.assertNotIn("Traceback", result.stdout)


if __name__ == "__main__":
    unittest.main()
