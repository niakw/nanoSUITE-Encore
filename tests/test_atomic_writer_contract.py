#!/usr/bin/env python3
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONFIG = (ROOT / "src" / "suite_config.c").read_text(encoding="utf-8")
STATUS = (ROOT / "src" / "suite_status_ps5.c").read_text(encoding="utf-8")


class AtomicWriterContract(unittest.TestCase):
    def test_firewall_projection_temp_cleanup_is_initialized(self):
        self.assertIn("char tmpname[128] = {0};", CONFIG)
        self.assertIn(
            "if(result!=SUITE_CONFIG_OK&&tmpname[0])",
            CONFIG,
        )
        self.assertIn(
            "if(n<0||(size_t)n>=sizeof(tmpname))goto done;",
            CONFIG,
        )

    def test_status_temp_cleanup_is_initialized(self):
        self.assertIn("char temp[128] = {0};", STATUS)
        self.assertIn(
            "if(rc!=0&&dfd>=0&&temp[0])",
            STATUS,
        )
        self.assertIn(
            "if(n<0||(size_t)n>=sizeof(temp))",
            STATUS,
        )

    def test_atomic_writers_keep_nofollow_and_exclusive_temp_creation(self):
        self.assertIn(
            "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW",
            CONFIG,
        )
        self.assertIn(
            "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW",
            STATUS,
        )
        self.assertIn("renameat(", CONFIG)
        self.assertIn("renameat(", STATUS)


if __name__ == "__main__":
    unittest.main()
