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

    def test_zero_getter_result_is_unproven(self):
        self.assertIn("if (current == 0)", SOURCE)
        zero = SOURCE.index("if (current == 0)")
        unknown = SOURCE.index("return -1;", zero)
        compare = SOURCE.index(
            "current == SUITE_PS5_PRIVILEGED_AUTHID", unknown
        )
        self.assertLess(zero, unknown)
        self.assertLess(unknown, compare)

    def test_only_exact_loader_authid_is_ready(self):
        self.assertIn(
            "#define SUITE_PS5_PRIVILEGED_AUTHID "
            "UINT64_C(0x4801000000000013)",
            HEADER,
        )
        self.assertIn(
            "return current == SUITE_PS5_PRIVILEGED_AUTHID ? 0 : 1;",
            SOURCE,
        )


if __name__ == "__main__":
    unittest.main()
