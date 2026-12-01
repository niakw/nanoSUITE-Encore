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

    def test_atomic_writers_verify_temp_identity_before_write(self):
        for source in (CONFIG, STATUS):
            self.assertIn("fstat(fd,&st)!=0", source)
            self.assertIn("!S_ISREG(st.st_mode)", source)
            self.assertIn("st.st_nlink!=1", source)
        self.assertLess(CONFIG.index("fstat(fd,&st)!=0"), CONFIG.index("write_all(fd,rendered"))
        self.assertLess(STATUS.index("fstat(fd,&st)!=0"), STATUS.index("write_all(fd,wire"))

    def test_projection_writer_verifies_directory_identity(self):
        open_at = CONFIG.index("dfd=open(directory,O_RDONLY|O_DIRECTORY|O_NOFOLLOW)")
        fstat_at = CONFIG.index("fstat(dfd,&st)!=0", open_at)
        temp_at = CONFIG.index("openat(dfd,tmpname", fstat_at)
        self.assertLess(open_at, fstat_at)
        self.assertLess(fstat_at, temp_at)
        self.assertIn("!S_ISDIR(st.st_mode)", CONFIG[fstat_at:temp_at])


if __name__ == "__main__":
    unittest.main()
