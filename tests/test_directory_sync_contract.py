from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DirectorySyncContractTests(unittest.TestCase):
    def test_status_and_config_tolerate_only_unsupported_directory_fsync(self):
        for relative in ("src/suite_status_ps5.c", "src/suite_config.c"):
            source = (ROOT / relative).read_text(encoding="utf-8")
            self.assertIn("static int sync_directory_if_supported(int fd)", source)
            self.assertIn("if (fsync(fd) == 0) return 0;", source)
            self.assertIn("if (saved == EINVAL) return 0;", source)
            self.assertIn("if (saved == ENOTSUP) return 0;", source)
            self.assertIn("if (saved == EOPNOTSUPP) return 0;", source)
            self.assertIn("errno = saved;", source)
            self.assertIn("return -1;", source)
            self.assertNotIn("if(fsync(dfd)!=0)", source)

    def test_file_fsync_remains_mandatory(self):
        status = (ROOT / "src/suite_status_ps5.c").read_text(encoding="utf-8")
        config = (ROOT / "src/suite_config.c").read_text(encoding="utf-8")
        self.assertIn("write_all(fd,wire,sizeof(wire))!=0||fsync(fd)!=0", status)
        self.assertIn("write_all(fd,rendered,length)!=0||fsync(fd)!=0", config)


if __name__ == "__main__":
    unittest.main()
