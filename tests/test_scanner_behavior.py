"""Run scan_packages.sh against stubbed Android commands and real ZIP fixtures."""

import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SH = shutil.which("sh")
UNZIP = shutil.which("unzip")

STUBS = {
    "cmd": 'case "$*" in *-f*) cat "$FIX/packages-f" ;; *) cat "$FIX/installed" ;; esac\n',
    "pm": '[ "$1" = path ] && [ -f "$FIX/path/$2" ] && cat "$FIX/path/$2"\n',
    "dumpsys": '[ ! -f "$FIX/dump/$2" ] || cat "$FIX/dump/$2"\n',
    "chown": "exit 0\n",
}

SDK_DEX = b"dex\n035\x00junk\x00Lcom/xiaomi/mipush/sdk/MiPushClient;\x00tail"
LOOSE_DEX = b"dex\n035\x00xmpush_channel\x00mipush\x00RECEIVE_MESSAGE\x00MESSAGE_ARRIVED\x00"
PLAIN_DEX = b"dex\n035\x00Lcom/example/Main;\x00"
SDK_LIB = b"\x7fELF\x00com/xiaomi/push/service/XMPushService\x00"


@unittest.skipUnless(SH and UNZIP, "needs a POSIX sh and unzip on PATH")
class ScannerBehaviorTest(unittest.TestCase):
    def setUp(self):
        self.box = Path(tempfile.mkdtemp(prefix="mpsn-scan-"))
        self.addCleanup(shutil.rmtree, self.box, ignore_errors=True)
        self.state = self.box / "state"
        self.fix = self.box / "fix"
        for directory in ("state", "tmp", "bin", "fix/path", "fix/dump", "apk"):
            (self.box / directory).mkdir(parents=True)
        for name, body in STUBS.items():
            stub = self.box / "bin" / name
            stub.write_bytes(("#!/bin/sh\n" + body).encode())
            stub.chmod(0o755)
        source = (ROOT / "module/bin/scan_packages.sh").read_text(encoding="utf-8")
        source = source.replace("/data/adb/mipush-spoof-next", self.state.as_posix())
        source = source.replace("/data/local/tmp/", (self.box / "tmp").as_posix() + "/")
        self.script = self.box / "scan_packages.sh"
        self.script.write_bytes(source.encode())
        self.packages = []
        self.installed = []

    def add_package(self, name, entries=None, dump="", listed=True, readable=True):
        self.installed.append(name)
        apk = self.box / "apk" / f"{name}.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
            for entry, data in (entries or {}).items():
                archive.writestr(entry, data)
        if listed:
            self.packages.append(f"package:{apk.as_posix()}={name}")
        if readable:
            (self.fix / "path" / name).write_bytes(f"package:{apk.as_posix()}\n".encode())
        (self.fix / "dump" / name).write_bytes(dump.encode())

    def scan(self, *arguments, previous=None, options=None):
        (self.fix / "packages-f").write_bytes(("\n".join(self.packages) + "\n").encode())
        (self.fix / "installed").write_bytes(
            "".join(f"package:{name}\n" for name in self.installed).encode())
        output = self.state / "packages.auto.txt"
        if previous is not None:
            output.write_bytes("".join(f"{name}\n" for name in previous).encode())
        if options is not None:
            (self.state / "options.conf").write_bytes(options.encode())
        env = dict(os.environ)
        env.update({
            "MPSN_ASH_STANDALONE": "1",
            "MPSN_BUSYBOX": "false",
            "FIX": self.fix.as_posix(),
            "PATH": str(self.box / "bin") + os.pathsep + env["PATH"],
        })
        result = subprocess.run([SH, self.script.as_posix(), *arguments], env=env,
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.log = (self.state / "logs" / "scan.log").read_text(encoding="utf-8")
        return output.read_text(encoding="utf-8").split()

    def test_keeta_is_never_added_or_retained(self):
        keeta = "com.sankuai.sailor.afooddelivery"
        self.add_package(keeta, {"classes.dex": SDK_DEX})
        self.assertEqual(self.scan("--append", previous=[keeta]), [])
        self.assertEqual(self.scan("--full"), [])

    def test_only_qualified_sdk_markers_match(self):
        self.add_package("com.real.dex", {"classes.dex": SDK_DEX})
        self.add_package("com.real.multidex", {"classes.dex": PLAIN_DEX, "classes2.dex": SDK_DEX})
        self.add_package("com.real.manifest", dump="  com.real.manifest.permission.MIPUSH_RECEIVE\n")
        self.add_package("com.aggregator", {"classes.dex": LOOSE_DEX},
                         dump="  Action: com.vendor.RECEIVE_MESSAGE\n  mipush_enabled\n")
        self.add_package("com.plain", {"classes.dex": PLAIN_DEX})
        self.assertEqual(self.scan(),
                         ["com.real.dex", "com.real.manifest", "com.real.multidex"])
        self.assertIn("status=ok\n", self.log)

    def test_scan_deep_controls_resource_and_native_search(self):
        self.add_package("com.native", {"classes.dex": PLAIN_DEX, "lib/arm64-v8a/libpush.so": SDK_LIB})
        self.add_package("com.resource", {"resources.arsc": b"\x02\x00com.xiaomi.mipush.sdk\x00"})
        self.assertEqual(self.scan(), ["com.native", "com.resource"])
        shallow = "scan_system_apps=true\nscan_deep=false\nscan_max_apk_bytes=0\n"
        self.assertEqual(self.scan(options=shallow), [])
        self.assertEqual(self.scan("--full", options=shallow), ["com.native", "com.resource"])

    def test_rebuild_keeps_candidates_it_could_not_inspect(self):
        self.add_package("com.broken", readable=False)
        self.add_package("com.newbroken", readable=False)
        self.add_package("com.stale", {"classes.dex": PLAIN_DEX})
        self.add_package("com.real", {"classes.dex": SDK_DEX})
        result = self.scan(previous=["com.broken", "com.stale", "com.gone"])
        self.assertEqual(result, ["com.broken", "com.real"])
        self.assertIn("status=ok_with_skips\n", self.log)
        self.assertIn("retained=1\n", self.log)
        self.assertIn("new_detected=1\n", self.log)
        self.assertIn("unverified=com.newbroken\n", self.log)

    def test_oversized_apk_does_not_drop_existing_candidate(self):
        self.add_package("com.big", {"classes.dex": SDK_DEX})
        limited = "scan_system_apps=true\nscan_deep=true\nscan_max_apk_bytes=10\n"
        self.assertEqual(self.scan(previous=["com.big"], options=limited), ["com.big"])
        self.assertEqual(self.scan(previous=[], options=limited), [])

    def test_append_prunes_verified_misses_and_preserves_unverified_and_manual_rules(self):
        self.add_package("com.stale", {"classes.dex": PLAIN_DEX})
        self.add_package("com.known", {"classes.dex": SDK_DEX})
        self.add_package("com.fresh", {"classes.dex": SDK_DEX})
        self.add_package("com.system.kept", listed=False)
        self.add_package("com.broken", readable=False)
        manual = self.state / "packages.txt"
        manual.write_bytes(b"com.stale\n!com.fresh\n")
        result = self.scan("--append", previous=["com.stale", "com.known", "com.gone",
                                                 "com.system.kept", "com.broken"])
        self.assertEqual(result, ["com.broken", "com.fresh", "com.known", "com.system.kept"])
        self.assertEqual(manual.read_bytes(), b"com.stale\n!com.fresh\n")
        self.assertIn("pruned_stale=1\n", self.log)
        self.assertIn("stale=com.stale\n", self.log)
        self.assertIn("matched=2\n", self.log)
        self.assertIn("new_detected=1\n", self.log)
        self.assertIn("retained=2\n", self.log)
        self.assertIn("pruned_uninstalled=1\n", self.log)


if __name__ == "__main__":
    unittest.main()
