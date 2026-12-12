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
    "cmd": '''case "$2" in
        query-receivers) cat "$FIX/receivers" ;;
        list) case "$*" in *--show-versioncode*) sed "s/$/ versionCode:123/" "$FIX/packages-f" ;; *-f*) cat "$FIX/packages-f" ;; *) cat "$FIX/installed" ;; esac ;;
        *) exit 1 ;;
    esac
    ''',
    "busybox": 'exec "$@"\n',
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
        cli = (ROOT / "module/bin/mipushctl").read_text(encoding="utf-8")
        self.cli = self.box / "mipushctl"
        self.cli.write_bytes(cli.replace("/data/adb/mipush-spoof-next", self.state.as_posix()).encode())
        shutil.copytree(ROOT / "module/defaults", self.box / "defaults")
        self.receivers = self.fix / "receivers"
        self.receivers.touch()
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
            "MPSN_BUSYBOX": "busybox",
            "FIX": self.fix.as_posix(),
            "PATH": str(self.box / "bin") + os.pathsep + env["PATH"],
        })
        self.env = env
        result = subprocess.run([SH, self.script.as_posix(), *arguments], env=env,
                                capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.log = (self.state / "logs" / "scan.log").read_text(encoding="utf-8")
        lines = output.read_text(encoding="utf-8").splitlines()
        self.pending = [line.split()[1] for line in lines if line.startswith("#review ")]
        enabled = [line for line in lines if not line.startswith("#")]
        self.assertTrue(all(line.endswith(" #receiver") for line in enabled), enabled)
        return [line.split()[0] for line in enabled]

    def ctl(self, *args, expected=0):
        result = subprocess.run([SH, self.cli.as_posix(), *args], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout.strip()

    def test_blacklisted_app_is_listed_but_stays_off(self):
        keeta = "com.sankuai.sailor.afooddelivery"
        self.add_package(keeta, {"classes.dex": SDK_DEX})
        self.receivers.write_text(keeta + "/.Receiver\n")
        for arguments in (["--append"], ["--full"]):
            self.assertEqual(self.scan(*arguments, previous=[keeta + " #receiver"]), [])
            self.assertEqual(self.pending, [keeta])
            self.assertIn(f"candidate={keeta} reason=registered_receiver rule=blacklist "
                          "mode=inherit action=skip", self.log)
            self.assertIn("\nactive=0\n", self.log)
        self.assertEqual(self.ctl("app-status", keeta), "blacklisted")
        self.assertTrue(self.ctl("apps").startswith(f"blacklisted\t{keeta}\t"))
        self.ctl("enable", keeta + ":push", expected=2)
        self.ctl("mode", keeta, "full", expected=2)
        self.ctl("app", keeta, "enable", expected=2)
        self.assertEqual(self.ctl("app-status", keeta + "beta"), "inactive")
        # Without a readable list nothing can be cleared.
        (self.box / "defaults" / "blacklist.conf").unlink()
        self.assertEqual(self.ctl("app-status", "com.example.app"), "blacklisted")

    def test_registered_receiver_turns_apps_on_by_default(self):
        self.receivers.write_text("com.direct/.Receiver\n")
        self.add_package("com.direct", readable=False)
        receiver = ('Receiver Resolver Table:\n  abcd com.owner/.Push filter ab12\n'
                    '    Action: "com.xiaomi.mipush.RECEIVE_MESSAGE"\n')
        self.add_package("com.owner", dump=receiver)
        self.add_package("com.other", dump=receiver)
        self.add_package("com.service", dump=receiver.replace("Receiver", "Service")
                         .replace("com.owner", "com.service"))
        self.assertEqual(self.scan(), ["com.direct", "com.owner"])
        self.assertEqual(self.pending, ["com.other", "com.service"])
        self.assertIn("candidate=com.owner reason=registered_receiver rule=default_on "
                      "mode=inherit action=inject", self.log)
        self.assertIn("candidate=com.other reason=metadata_marker rule=review "
                      "mode=inherit action=skip", self.log)
        self.assertIn("\nactive=2\n", self.log)
        self.assertEqual(self.ctl("inherit-mode"), "build")
        self.assertEqual(self.ctl("app-status", "com.owner"), "default")
        self.assertEqual(self.ctl("app-status", "com.other"), "pending")
        self.assertIn("default\tcom.owner\tinherit\tnone\t0\tall\t-", self.ctl("apps"))
        # Bare names come from older, looser scans and wait for a new one.
        (self.state / "packages.auto.txt").write_bytes(b"com.owner\n")
        self.assertEqual(self.ctl("app-status", "com.owner"), "pending")

    def test_default_app_can_be_turned_off_narrowed_and_restored(self):
        app = "com.example.app"
        self.add_package(app)
        self.receivers.write_text(app + "/.Receiver\n")
        self.assertEqual(self.scan(), [app])
        self.ctl("app", app, "disable")
        self.assertEqual(self.scan("--append"), [app])
        self.assertEqual(self.ctl("app-status", app), "disabled")
        self.assertIn("rule=manual_deny mode=inherit action=skip", self.log)
        self.ctl("app", app, "auto")
        self.assertEqual(self.ctl("app-status", app), "default")
        self.assertEqual(self.ctl("state", app + ":push"), "default")
        self.ctl("app", app, "main")
        self.assertEqual(self.ctl("app-status", app), "custom")
        self.assertEqual(self.ctl("state", app + ":push"), "inactive")
        self.ctl("verify", app)
        (self.box / "apk" / f"{app}.apk").write_bytes(b"updated")
        # The scope survives an update; the version and test result recorded for it do not.
        self.assertEqual(self.ctl("apps"), f"custom\t{app}\tinherit\tnone\t0\tmain\t-")
        self.assertEqual(self.ctl("state", app + ":push"), "inactive")

    def test_unreadable_metadata_keeps_the_earlier_default(self):
        self.add_package("com.on", {"classes.dex": SDK_DEX})
        self.add_package("com.off", {"classes.dex": SDK_DEX})
        stub = self.box / "bin" / "dumpsys"
        stub.write_text("#!/bin/sh\nexit 1\n")
        self.assertEqual(self.scan(previous=["com.on #receiver", "#review com.off"]), ["com.on"])
        self.assertEqual(self.pending, ["com.off"])
        self.assertIn("candidate=com.on reason=receiver_unknown rule=default_on", self.log)
        stub.write_text("#!/bin/sh\nexit 0\n")
        self.assertEqual(self.scan(), [])
        self.assertIn("cache_hits=0\n", self.log)
        self.assertEqual(self.pending, ["com.off", "com.on"])

    def test_sdk_only_downgrades_old_allow_and_requires_explicit_enable(self):
        app = "com.sdk"
        self.add_package(app, {"classes.dex": SDK_DEX})
        self.assertEqual(self.scan("--append", previous=[app]), [])
        self.assertEqual(self.pending, [app])
        self.assertIn("rule=review mode=inherit action=skip", self.log)
        self.assertIn("pending\tcom.sdk\t", self.ctl("apps"))
        self.assertEqual(self.ctl("state", app), "pending")
        self.ctl("mode", app, "full")
        self.assertEqual(self.ctl("app-status", app), "pending")
        self.ctl("app", app, "enable")
        self.assertEqual(self.scan("--append"), [])
        self.assertEqual(self.ctl("app-status", app), "enabled")
        self.ctl("app", app, "auto")
        self.assertEqual(self.ctl("app-status", app), "pending")
        (self.fix / "path" / app).unlink()
        self.assertEqual(self.scan("--append"), [])
        self.assertEqual(self.pending, [app])
        self.receivers.write_text(app + "/.Receiver\n")
        self.assertEqual(self.scan(), [app])
        self.assertEqual(self.pending, [])

    def test_legacy_grants_and_updated_apks_need_confirmation(self):
        app = "com.example.app"
        self.add_package(app, {"classes.dex": SDK_DEX})
        self.scan()
        manual = self.state / "packages.txt"
        manual.write_text(f"{app}\n!com.other\n")
        self.assertEqual(self.ctl("app-status", app), "outdated")
        self.ctl("app", app, "main")
        self.assertEqual(self.ctl("state", app), "enabled")
        self.assertEqual(self.ctl("state", app + ":push"), "pending")
        self.assertIn(f"={app} #apk 123 ", manual.read_text())
        self.ctl("verify", app)
        self.assertIn("main\t123\tverified", self.ctl("apps"))
        (self.box / "apk" / f"{app}.apk").write_bytes(b"updated")
        self.assertEqual(self.ctl("app-status", app), "outdated")
        self.ctl("verify", app, expected=1)
        self.ctl("app", app, ":push")
        self.assertEqual(self.ctl("state", app), "pending")
        self.assertEqual(self.ctl("state", app + ":push"), "enabled")
        self.assertEqual(self.ctl("state", app + ":push2"), "pending")
        self.assertNotIn("verified", self.ctl("apps"))
        self.ctl("app", app, "disable")
        self.assertEqual(self.ctl("state", app + ":push"), "disabled")
        self.assertEqual(manual.read_text(), f"!com.other\n!{app}\n")

    def test_failed_authorization_preserves_original_exclusion(self):
        self.scan()
        self.ctl("app", "com.missing", "disable")
        self.ctl("app", "com.missing", "main", expected=1)
        self.assertEqual(self.ctl("app-status", "com.missing"), "disabled")

    def test_only_qualified_sdk_markers_match(self):
        self.add_package("com.real.dex", {"classes.dex": SDK_DEX})
        self.add_package("com.real.multidex", {"classes.dex": PLAIN_DEX, "classes2.dex": SDK_DEX})
        self.add_package("com.real.manifest", dump="  com.real.manifest.permission.MIPUSH_RECEIVE\n")
        self.add_package("com.aggregator", {"classes.dex": LOOSE_DEX},
                         dump="  Action: com.vendor.RECEIVE_MESSAGE\n  mipush_enabled\n")
        self.add_package("com.plain", {"classes.dex": PLAIN_DEX})
        self.assertEqual(self.scan(), [])
        self.assertEqual(sorted(self.pending),
                         ["com.real.dex", "com.real.manifest", "com.real.multidex"])
        self.assertIn("status=ok\n", self.log)

    def test_cache_tracks_split_changes_and_never_reuses_consent(self):
        app = "com.cache"
        self.add_package(app, {"classes.dex": PLAIN_DEX})
        directory = self.box / "apk" / "install=="
        directory.mkdir()
        base = directory / "base.apk"
        (self.box / "apk" / f"{app}.apk").rename(base)
        self.packages = [f"package:{base}={app}"]
        paths = self.fix / "path" / app
        paths.write_text(f"package:{base}\n")
        self.scan()
        self.scan("--append")
        self.assertIn("cache_hits=1\n", self.log)
        self.assertEqual(self.pending, [])
        split = directory / "split.apk"
        with zipfile.ZipFile(split, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"\x00" * 65536 + b"com/xiaomi.push/sdk\x00")
        paths.write_text(f"package:{base}\npackage:{split}\n")
        self.scan()
        self.assertIn("cache_hits=0\n", self.log)
        self.assertEqual(self.pending, [app])
        self.ctl("app", app, "disable")
        self.scan()
        self.assertIn("cache_hits=1\n", self.log)
        self.assertIn("rule=manual_deny mode=inherit action=skip", self.log)
        self.scan(options="scan_deep=false\nscan_max_apk_bytes=0\n")
        self.assertIn("cache_hits=0\n", self.log)
        self.scan(options="scan_deep=false\nscan_max_apk_bytes=1\n")
        self.assertIn("cache_hits=0\n", self.log)
        self.assertIn("unverified=com.cache\n", self.log)
        self.scan("--full")
        self.assertIn("cache_hits=0\n", self.log)
        split.unlink()
        paths.write_text(f"package:{base}\n")
        self.scan("--append", options="scan_deep=true\nscan_max_apk_bytes=0\n")
        self.assertIn("cache_hits=0\n", self.log)
        self.assertEqual(self.pending, [])

    def test_extraction_failure_cannot_be_cached_as_a_miss(self):
        self.add_package("com.partial", {"classes.dex": PLAIN_DEX})
        stub = self.box / "bin" / "unzip"
        stub.write_text('#!/bin/sh\nif [ "$3" = classes.dex ]; then echo MiPushClient; exit 2; fi\n'
                        f'exec "{UNZIP}" "$@"\n')
        stub.chmod(0o755)
        self.scan(previous=["com.partial"])
        self.assertIn("unverified=com.partial\n", self.log)
        self.assertEqual(self.pending, ["com.partial"])
        stub.unlink()
        self.scan()
        self.assertIn("cache_hits=0\n", self.log)
        self.assertEqual(self.pending, [])

    def test_scan_deep_controls_resource_and_native_search(self):
        self.add_package("com.native", {"classes.dex": PLAIN_DEX, "lib/arm64-v8a/libpush.so": SDK_LIB})
        self.add_package("com.resource", {"resources.arsc": b"\x02\x00com.xiaomi.mipush.sdk\x00"})
        self.assertEqual(self.scan(), [])
        self.assertEqual(self.pending, ["com.native", "com.resource"])
        shallow = "scan_system_apps=true\nscan_deep=false\nscan_max_apk_bytes=0\n"
        self.assertEqual(self.scan(options=shallow), [])
        self.assertEqual(self.pending, [])
        self.assertEqual(self.scan("--full", options=shallow), [])
        self.assertEqual(self.pending, ["com.native", "com.resource"])

    def test_rebuild_keeps_candidates_it_could_not_inspect(self):
        self.add_package("com.broken", readable=False)
        self.add_package("com.newbroken", readable=False)
        self.add_package("com.stale", {"classes.dex": PLAIN_DEX})
        self.add_package("com.real", {"classes.dex": SDK_DEX})
        self.receivers.write_text("com.real/.Receiver\n")
        result = self.scan(previous=["com.broken #receiver", "com.stale #receiver", "com.gone"])
        self.assertEqual(result, ["com.broken", "com.real"])
        self.assertEqual(self.pending, [])
        self.assertIn("status=ok_with_skips\n", self.log)
        self.assertIn("retained=1\n", self.log)
        self.assertIn("new_detected=1\n", self.log)
        self.assertIn("unverified=com.newbroken\n", self.log)

    def test_oversized_apk_does_not_drop_existing_candidate(self):
        self.add_package("com.big", {"classes.dex": SDK_DEX})
        limited = "scan_system_apps=true\nscan_deep=true\nscan_max_apk_bytes=10\n"
        self.assertEqual(self.scan(previous=["com.big"], options=limited), [])
        self.assertEqual(self.pending, ["com.big"])
        self.assertEqual(self.scan(previous=[], options=limited), [])

    def test_append_prunes_verified_misses_and_preserves_unverified_and_manual_rules(self):
        self.add_package("com.stale", {"classes.dex": PLAIN_DEX})
        self.add_package("com.known", {"classes.dex": SDK_DEX})
        self.add_package("com.fresh", {"classes.dex": SDK_DEX})
        self.receivers.write_text("com.fresh/.Receiver\ncom.known/.Receiver\n")
        self.add_package("com.system.kept", listed=False)
        self.add_package("com.broken", readable=False)
        manual = self.state / "packages.txt"
        manual.write_bytes(b"com.stale\n!com.fresh\n")
        result = self.scan("--append", previous=["com.stale", "com.known", "com.gone",
                                                 "com.system.kept #receiver", "com.broken"])
        self.assertEqual(result, ["com.fresh", "com.known", "com.system.kept"])
        self.assertEqual(self.pending, ["com.broken"])
        self.assertEqual(manual.read_bytes(), b"com.stale\n!com.fresh\n")
        self.assertIn("pruned_stale=1\n", self.log)
        self.assertIn("stale=com.stale\n", self.log)
        self.assertIn("matched=2\n", self.log)
        self.assertIn("new_detected=1\n", self.log)
        self.assertIn("retained=2\n", self.log)
        self.assertIn("pruned_uninstalled=1\n", self.log)


if __name__ == "__main__":
    unittest.main()
