import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ScannerPortabilityTest(unittest.TestCase):
    def test_archive_entry_filter_escapes_slashes_for_busybox_awk(self):
        source = (ROOT / "module/bin/scan_packages.sh").read_text(encoding="utf-8")
        self.assertIn(r"lib\/[^\/]+\/[^\/]+\.so", source)
        self.assertNotIn(r"lib\/[^/]+\/[^/]+\.so", source)

    def test_action_uses_configured_append_scan(self):
        source = (ROOT / "module/action.sh").read_text(encoding="utf-8")
        self.assertIn('echo "action=scan --append"', source)
        self.assertIn('mipushctl" scan --append\n', source)
        self.assertNotIn('scan --append --full', source)

    def test_hyperos4_profile_is_exposed_and_matches_device_identity(self):
        profile = (ROOT / "module/defaults/profiles/hyperos4.properties").read_text(encoding="utf-8")
        self.assertIn("prop.ro.mi.os.version.name=OS4.0", profile)
        self.assertIn("prop.ro.mi.os.version.code=4", profile)
        self.assertIn("prop.ro.mi.os.version.incremental=OS4.0.0.23.XOCCNXM", profile)
        webui = (ROOT / "module/webroot/index.html").read_text(encoding="utf-8")
        self.assertIn('option value="hyperos4"', webui)
        self.assertIn('"hyperos4"', webui)


if __name__ == "__main__":
    unittest.main()
