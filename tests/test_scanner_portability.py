import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ScannerPortabilityTest(unittest.TestCase):
    def test_archive_entry_filter_escapes_slashes_for_busybox_awk(self):
        source = (ROOT / "module/bin/scan_packages.sh").read_text(encoding="utf-8")
        self.assertIn(r"lib\/[^\/]+\/[^\/]+\.so", source)
        self.assertNotIn(r"lib\/[^/]+\/[^/]+\.so", source)


if __name__ == "__main__":
    unittest.main()
