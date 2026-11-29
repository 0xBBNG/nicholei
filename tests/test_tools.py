"""Tool manager + MobSF orchestration tests (offline: file:// downloads, fake MobSF launcher)."""

import contextlib
import hashlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import yaml

from _fixtures import GOOGLE_KEY_1, GOOGLE_KEY_2, materialize  # fake values built at runtime
from nicholei.cli import main
from nicholei.template import BUNDLED_TEMPLATES
from nicholei.toolmgr import ToolError, ToolManager

HERE = Path(__file__).resolve().parent
FIX = materialize()  # fixtures with fake keys filled in
FAKE_GAPI = FIX / "fake_gapichecker.py"
DECOMPILED = FIX / "decompiled"
KEY1 = GOOGLE_KEY_1


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nicholei-tools-"))
        self.home = self.tmp / "home"
        (self.home / "tools.d").mkdir(parents=True)
        # a GitHub-style archive: everything under one top-level folder
        self.archive = self.tmp / "gapichecker-src.zip"
        self.payload = FAKE_GAPI.read_bytes()
        with zipfile.ZipFile(self.archive, "w") as zf:
            zf.writestr("GapiChecker-abc123/gmaps.py", self.payload)
            zf.writestr("GapiChecker-abc123/README.md", "fake")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_manifest(self, version="v1", digest=None, extra_steps=None, requires=None, tool_id="gapichecker"):
        """Override the bundled gapichecker manifest with one that installs the offline fake."""
        manifest = {
            "id": tool_id, "name": "Fake GapiChecker", "version": version,
            "methods": [{
                "id": "native", "requires": requires or [],
                "install": [{"download": {"url": self.archive.as_uri(), "extract": "zip", "strip-components": 1,
                                          "verify": {"gmaps.py": digest or sha256(self.payload)}}},
                            {"run": ["{{python}}", "-c", "open('installed.flag','w').write('ok')"]},
                            *(extra_steps or [])],
                "command": ["{{python}}", "{{dir}}/gmaps.py"],
                "check": ["{{python}}", "-c", "import os,sys; sys.exit(0 if os.path.exists('installed.flag') else 1)"],
            }],
        }
        (self.home / "tools.d" / f"{tool_id}.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")


class ToolManagerTests(Base):
    def test_install_verify_and_command(self):
        self.write_manifest()
        tm = ToolManager(self.home)
        self.assertEqual(tm.status("gapichecker")["state"], "missing")
        argv, env = tm.command("gapichecker")  # auto-installs
        tool_dir = self.home / "tools" / "gapichecker"
        self.assertEqual([os.path.normpath(a) for a in argv],
                         [os.path.normpath(sys.executable), str((tool_dir / "gmaps.py").resolve())])
        self.assertTrue((tool_dir / "installed.flag").is_file())
        self.assertEqual(json.loads((tool_dir / ".nicholei-tool.json").read_text())["version"], "v1")
        self.assertEqual(tm.status("gapichecker")["state"], "installed")
        self.assertEqual(tm.check("gapichecker"), (True, "ok"))

    def test_tampered_download_is_rejected_and_cleaned(self):
        self.write_manifest(digest="0" * 64)
        tm = ToolManager(self.home)
        with self.assertRaises(ToolError) as cm:
            tm.command("gapichecker")
        self.assertIn("verification failed", str(cm.exception))
        self.assertFalse((self.home / "tools" / "gapichecker").exists())
        with self.assertRaises(ToolError):  # failure is remembered, not retried per key
            tm.command("gapichecker")

    def test_zip_slip_is_rejected(self):
        with zipfile.ZipFile(self.archive, "w") as zf:
            zf.writestr("top/../../evil.py", "x")
        self.write_manifest()
        with self.assertRaises(ToolError) as cm:
            ToolManager(self.home).install("gapichecker")
        self.assertIn("unsafe archive path", str(cm.exception))
        self.assertFalse((self.tmp / "evil.py").exists())

    def test_version_bump_triggers_reinstall(self):
        self.write_manifest(version="v1")
        ToolManager(self.home).install("gapichecker")
        self.write_manifest(version="v2")
        tm = ToolManager(self.home)
        self.assertEqual(tm.status("gapichecker")["state"], "outdated")
        tm.command("gapichecker")
        self.assertEqual(tm.record("gapichecker")["version"], "v2")

    def test_manifest_change_without_version_bump_reinstalls(self):
        self.write_manifest(version="v1")
        ToolManager(self.home).install("gapichecker")
        self.write_manifest(version="v1", extra_steps=[{"run": ["{{python}}", "-c", "open('pinned.flag','w')"]}])
        tm = ToolManager(self.home)
        self.assertEqual(tm.status("gapichecker")["state"], "outdated")
        tm.command("gapichecker")
        self.assertTrue((self.home / "tools" / "gapichecker" / "pinned.flag").is_file())

    def test_legacy_home_and_record_are_adopted(self):
        from nicholei import config

        legacy = self.tmp / "legacy-home"
        (legacy / "tools" / "gapichecker").mkdir(parents=True)
        (legacy / "reports").mkdir()
        (legacy / "reports" / "abc.json").write_text("{}", encoding="utf-8")
        self.write_manifest(version="v1")
        tm = ToolManager(self.home)
        tm.install("gapichecker")
        rec = tm.tool_dir("gapichecker") / ".nicholei-tool.json"
        rec.rename(rec.with_name(".mobnuclei-tool.json"))  # as written before the rename

        # record written under the old name is adopted: no reinstall
        tm2 = ToolManager(self.home)
        self.assertEqual(tm2.status("gapichecker")["state"], "installed")
        self.assertTrue(rec.exists())

        old = config.LEGACY_HOME
        config.LEGACY_HOME = legacy
        try:
            target = self.tmp / "new-home"
            self.assertIsNone(config.migrate_legacy_home(target, explicit=True))  # --home given: untouched
            self.assertTrue(legacy.exists())
            msg = config.migrate_legacy_home(target, explicit=False)
            self.assertIn("moved", msg)
            self.assertTrue((target / "reports" / "abc.json").exists())
            self.assertFalse(legacy.exists())
            legacy.mkdir()
            self.assertIsNone(config.migrate_legacy_home(target, explicit=False))  # never overwrites
        finally:
            config.LEGACY_HOME = old

    def test_no_install_and_missing_requirements(self):
        self.write_manifest()
        with self.assertRaises(ToolError) as cm:
            ToolManager(self.home, auto_install=False).command("gapichecker")
        self.assertIn("nicholei -install gapichecker", str(cm.exception))
        self.write_manifest(requires=["definitely-not-a-real-binary-xyz"])
        with self.assertRaises(ToolError) as cm:
            ToolManager(self.home).command("gapichecker")
        self.assertIn("no install method available", str(cm.exception))

    def test_override_wins(self):
        self.write_manifest()
        tm = ToolManager(self.home, overrides={"gapichecker": str(FAKE_GAPI)})
        self.assertEqual(tm.command("gapichecker")[0], [sys.executable, str(FAKE_GAPI.resolve())])
        self.assertFalse((self.home / "tools" / "gapichecker").exists())

    def test_bundled_gapichecker_manifest_is_pinned(self):
        m = ToolManager(self.tmp / "empty-home").manifests["gapichecker"]
        self.assertRegex(m.version, r"^[0-9a-f]{40}$")
        for method in m.methods:
            download = method.install[0]["download"]
            self.assertIn(m.version, download["url"])
            self.assertEqual(download["verify"]["gmaps.rb"],
                             "4c38a0b4309fdbcd28dd9cceb39f4510c0699a84952b0ecfd953980e1127693f")
        self.assertEqual([x.id for x in m.methods], ["native", "docker"])


class StandaloneScanTests(Base):
    """`nicholei -a app.apk` with nothing pre-installed: MobSF is started, tools are installed."""

    def make_apk(self) -> Path:
        apk = self.tmp / "demo.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            for p in DECOMPILED.rglob("*"):
                if p.is_file():
                    zf.write(p, p.relative_to(DECOMPILED).as_posix())
        return apk

    def run_cli(self, *args):
        out = self.tmp / "findings.json"
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = main(["-nc", "--offline", "--home", str(self.home), "-je", str(out), *args])
        self.assertEqual(rc, 0, stderr.getvalue())
        return json.loads(out.read_text(encoding="utf-8")), stderr.getvalue()

    def test_full_pipeline_from_apk_only(self):
        self.write_manifest()
        apk = self.make_apk()
        mobsf_log = self.tmp / "mobsf-requests.log"
        os.environ["FAKE_MOBSF_LOG"] = str(mobsf_log)
        try:
            findings, log = self.run_cli("-a", str(apk), "--mobsf-mode", "local",
                                         "--mobsf-bin", str(FIX / "fake_mobsf.py"))
        finally:
            os.environ.pop("FAKE_MOBSF_LOG", None)

        ids = {(f["template-id"], f["severity"]) for f in findings}
        self.assertIn(("android-vulnerable-os-version", "high"), ids)          # from the MobSF report
        self.assertIn(("google-api-key-exposed", "info"), ids)
        self.assertIn(("google-api-key-unrestricted", "high"), ids)            # managed tool auto-installed
        self.assertIn("installing Fake GapiChecker", log)
        self.assertIn("starting local MobSF", log)
        requests_seen = mobsf_log.read_text(encoding="utf-8")
        self.assertIn("POST /api/v1/upload", requests_seen)
        self.assertIn("POST /api/v1/scan", requests_seen)

        # report cached by APK md5 -> second run does not start MobSF again
        md5 = hashlib.md5(apk.read_bytes()).hexdigest()
        self.assertTrue((self.home / "reports" / f"{md5}.json").is_file())
        mobsf_log.unlink()
        findings2, log2 = self.run_cli("-a", str(apk), "--mobsf-mode", "local", "--mobsf-bin", str(FIX / "fake_mobsf.py"))
        self.assertIn("using cached MobSF report", log2)
        self.assertNotIn("starting local MobSF", log2)
        self.assertFalse(mobsf_log.exists())
        self.assertEqual(len(findings2), len(findings))

    def test_auto_started_mobsf_is_stopped(self):
        from nicholei.mobsf_service import MobSFService

        svc = MobSFService(mode="local", home=self.home, local_binary=str(FIX / "fake_mobsf.py"))
        url, key = svc.start()
        port = int(url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            pass
        svc.stop()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()

    def test_hung_first_start_is_restarted(self):
        from nicholei import mobsf_service
        from nicholei.mobsf_service import MobSFService

        marker = self.tmp / "hung.marker"
        os.environ["FAKE_MOBSF_HANG_ONCE"] = str(marker)
        old = mobsf_service.STALL_SECONDS
        mobsf_service.STALL_SECONDS = 4
        messages = []

        class Log:
            def __getattr__(self, level):
                return lambda msg: messages.append((level, msg))

        svc = MobSFService(mode="local", home=self.home, local_binary=str(FIX / "fake_mobsf.py"), log=Log())
        try:
            url, _key = svc.start()
            self.assertTrue(marker.exists())
            self.assertTrue(any(l == "warn" and "restarting it once" in m for l, m in messages), messages)
            self.assertTrue(any("MobSF ready" in m for _, m in messages))
        finally:
            svc.stop()
            mobsf_service.STALL_SECONDS = old
            os.environ.pop("FAKE_MOBSF_HANG_ONCE", None)

    def test_install_command_and_tool_listing(self):
        self.write_manifest()
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = main(["-nc", "--home", str(self.home), "-install", "gapichecker"])
        self.assertEqual(rc, 0, stderr.getvalue())
        self.assertIn("gapichecker: ok", stderr.getvalue())
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            main(["-nc", "--home", str(self.home), "-tools", "--mobsf-mode", "off"])
        self.assertRegex(stdout.getvalue(), r"gapichecker\s+installed")


if __name__ == "__main__":
    unittest.main()
