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
        config_writer = CONFIG.split(
            "suite_config_result suite_config_write_firewall_projection(", 1
        )[1].split("const char *suite_config_result_name(", 1)[0]
        status_writer = STATUS.split(
            "int suite_status_ps5_publish(", 1
        )[1].split("int suite_status_ps5_remove(", 1)[0]
        for source in (config_writer, status_writer):
            self.assertIn("fstat(fd,&st)!=0", source)
            self.assertIn("!S_ISREG(st.st_mode)", source)
            self.assertIn("st.st_nlink!=1", source)
        self.assertLess(
            config_writer.index("fstat(fd,&st)!=0"),
            config_writer.index('stream=fdopen(fd,"wb")'),
        )
        self.assertLess(
            status_writer.index("fstat(fd,&st)!=0"),
            status_writer.index("write_all(fd,wire"),
        )

    def test_projection_writer_verifies_directory_identity(self):
        writer = CONFIG.split(
            "suite_config_result suite_config_write_firewall_projection(", 1
        )[1].split("const char *suite_config_result_name(", 1)[0]
        open_at = writer.index("dfd=open(directory,O_RDONLY|O_DIRECTORY|O_NOFOLLOW)")
        fstat_at = writer.index("fstat(dfd,&st)!=0", open_at)
        temp_at = writer.index("openat(dfd,tmpname", fstat_at)
        self.assertLess(open_at, fstat_at)
        self.assertLess(fstat_at, temp_at)
        self.assertIn("!S_ISDIR(st.st_mode)", writer[fstat_at:temp_at])


if __name__ == "__main__":
    unittest.main()
