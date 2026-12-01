#!/usr/bin/env python3
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "suite_privilege_ps5.c").read_text(encoding="utf-8")
HEADER = (ROOT / "src" / "suite_privilege_ps5.h").read_text(encoding="utf-8")


class PrivilegeBoundaryContract(unittest.TestCase):
    def test_integration_only_reads_process_authid(self):
        self.assertIn("kernel_get_ucred_authid(getpid())", SOURCE)
        self.assertNotIn("kernel_set_ucred_authid", SOURCE)
        self.assertNotIn("kernel_set_ucred_authid", HEADER)

    def test_authid_is_explicitly_diagnostic_not_admission(self):
        self.assertIn("result is not DNS admission authority", HEADER)
        self.assertIn("DNS capability is proven by the actual listener/bind path", HEADER)
        self.assertNotIn("prepare_network_privileges", SOURCE)
        self.assertNotIn("verify_network_privileges", SOURCE)

    def test_zero_getter_result_is_unproven(self):
        self.assertIn("if (current == 0)", SOURCE)
        self.assertIn("return SUITE_AUTHID_UNPROVEN;", SOURCE)

    def test_reference_match_and_difference_are_observations(self):
        self.assertIn(
            "#define SUITE_PS5_REFERENCE_AUTHID "
            "UINT64_C(0x4801000000000013)",
            HEADER,
        )
        self.assertIn("SUITE_AUTHID_REFERENCE_MATCH", SOURCE)
        self.assertIn("SUITE_AUTHID_DIFFERENT", SOURCE)
        self.assertIn("suite_authid_observation_name", SOURCE)


if __name__ == "__main__":
    unittest.main()
