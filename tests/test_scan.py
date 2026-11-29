"""End-to-end tests: CLI -> engine -> bundled templates, fully offline.

GapiChecker is replaced by tests/fixtures/fake_gapichecker.py (via --tool, which runs .py files with
the current interpreter); it prints the real tool's output format.
"""

import contextlib
import http.server
import io
import json
import threading
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

import yaml

from _fixtures import GOOGLE_KEY_1, GOOGLE_KEY_2, materialize  # fake values built at runtime
from nicholei.cli import main
from nicholei.template import BUNDLED_TEMPLATES, load_all

HERE = Path(__file__).resolve().parent
FIX = materialize()  # fixtures with fake keys filled in
REPORT = FIX / "mobsf_report_android.json"
DECOMPILED = FIX / "decompiled"
FAKE_GAPI = FIX / "fake_gapichecker.py"
KEY1 = GOOGLE_KEY_1
KEY2 = GOOGLE_KEY_2


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nicholei-test-"))
        self.templates = self.tmp / "templates"
        shutil.copytree(BUNDLED_TEMPLATES, self.templates)
        self.home = self.tmp / "home"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def scan(self, *args, templates=True, offline=True):
        out = self.tmp / "findings.json"
        argv = ["-silent", "-nc", "-je", str(out), "--tool", f"gapichecker={FAKE_GAPI}", "--home", str(self.home),
                "--no-install", "--mobsf-mode", "off"]
        if offline:
            argv.append("--offline")
        if templates:
            argv += ["-t", str(self.templates)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = main(argv + list(args))
        self.assertEqual(rc, 0, stderr.getvalue())
        self.stdout = stdout.getvalue()
        return json.loads(out.read_text(encoding="utf-8"))

    @staticmethod
    def by_id(findings, tid, matcher=None):
        return [f for f in findings if f["template-id"] == tid and (matcher is None or f["matcher-name"] == matcher)]

    # ------------------------------------------------------------------ the two headline use cases
    def test_vulnerable_os_version_from_mobsf(self):
        findings = self.scan("-r", str(REPORT))
        [f] = self.by_id(findings, "android-vulnerable-os-version")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["matcher-name"], "unpatched")
        self.assertEqual(f["extracted"]["android_version"], ["5.0-5.0.2"])
        self.assertEqual(f["extracted"]["min_sdk_level"], ["21"])
        self.assertEqual(f["locations"], ["mobsf:manifest_analysis.manifest_findings[0]"])

    def test_outdated_os_version_is_medium(self):
        report = json.loads(REPORT.read_text(encoding="utf-8"))
        item = report["manifest_analysis"]["manifest_findings"][0]
        item.update(rule="vulnerable_os_version2", severity="warning",
                    title="<strong>App can be installed on a vulnerable Android version</strong><br>Android 8.0, minSdk=26]")
        path = self.tmp / "r2.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        [f] = self.by_id(self.scan("-r", str(path)), "android-vulnerable-os-version")
        self.assertEqual((f["severity"], f["matcher-name"]), ("medium", "outdated"))

    def test_legacy_mobsf_manifest_format(self):
        report = json.loads(REPORT.read_text(encoding="utf-8"))
        report["manifest_analysis"] = [{"title": "App can be installed on a vulnerable upatched Android version<br>Android 4.4, [minSdk=19]",
                                        "stat": "high", "desc": "...", "name": "..."}]
        path = self.tmp / "legacy.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        [f] = self.by_id(self.scan("-r", str(path)), "android-vulnerable-os-version")
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["locations"], ["mobsf:manifest_analysis[0]"])

    def test_google_api_key_chained_into_gapichecker(self):
        findings = self.scan("-r", str(REPORT), "-d", str(DECOMPILED))
        [exposed] = self.by_id(findings, "google-api-key-exposed")
        self.assertEqual(exposed["severity"], "info")
        self.assertEqual(exposed["extracted"]["google_api_key"], [KEY1, KEY2])
        self.assertIn("assets/config.json", exposed["locations"])
        self.assertIn("mobsf:secrets[0]", exposed["locations"])

        gapi = self.by_id(findings, "google-api-key-unrestricted")
        by_sev = {f["severity"]: f for f in gapi}
        self.assertEqual(set(by_sev), {"high", "medium", "low"})
        self.assertEqual(by_sev["high"]["matcher-name"], "high-cost-apis")
        self.assertEqual(by_sev["high"]["extracted"]["vulnerable_api"],
                         ["Place Detail $17 Per 1000 Request", "Text Search-Place $32 Per 1000 Request"])
        self.assertEqual(by_sev["medium"]["extracted"]["vulnerable_api"],
                         ["Staticmap $2 Per 1000 Request", "Geocode $10 Per 1000 Request"])
        self.assertEqual(by_sev["low"]["extracted"]["vulnerable_api"], ["Place Embed 5$ Per 1000 Request"])
        for f in gapi:
            self.assertEqual(f["inputs"], {"google_api_key": KEY1})  # KEY2 is "not vulnerable" in the fake
            self.assertTrue(all(KEY1 in p for p in f["extracted"]["poc"]))
        self.assertIn("Vulnerable =>", by_sev["high"]["evidence"][0]["snippet"])

    def test_direct_key_check_pulls_no_dependencies(self):
        findings = self.scan("-id", "google-api-key-unrestricted", "-var", f"google_api_key={KEY1}")
        self.assertEqual({f["template-id"] for f in findings}, {"google-api-key-unrestricted"})
        self.assertEqual(len(findings), 3)

    def test_selecting_consumer_auto_adds_producer(self):
        findings = self.scan("-id", "google-api-key-unrestricted", "-r", str(REPORT))
        ids = {f["template-id"] for f in findings}
        self.assertEqual(ids, {"google-api-key-exposed", "google-api-key-unrestricted"})

    def test_workflow(self):
        wf = self.tmp / "wf.yaml"
        wf.write_text(yaml.safe_dump({
            "id": "wf-test", "info": {"name": "wf"},
            "workflows": [{"template": "exposures/google-api-key-exposed.yaml",
                           "subtemplates": [{"template": "cloud/google-api-key-unrestricted.yaml"}]}],
        }), encoding="utf-8")
        findings = self.scan("-w", str(wf), "-r", str(REPORT), templates=False)
        # workflow references resolve relative to the workflow file first; it is outside the
        # copied template dir, so the bundled (ruby) GapiChecker template would be used.
        self.assertTrue(self.by_id(findings, "google-api-key-exposed"))

    def test_workflow_with_template_root(self):
        wf = self.templates / "wf.yaml"
        wf.write_text(yaml.safe_dump({
            "id": "wf-test", "info": {"name": "wf"},
            "workflows": [{"template": "exposures/google-api-key-exposed.yaml",
                           "subtemplates": [{"template": "cloud/google-api-key-unrestricted.yaml"}]}],
        }), encoding="utf-8")
        findings = self.scan("-w", str(wf), "-r", str(REPORT), templates=False)
        self.assertEqual({f["template-id"] for f in findings},
                         {"google-api-key-exposed", "google-api-key-unrestricted"})

    def test_store_resp_keeps_raw_tool_output(self):
        resp = self.tmp / "resp"
        self.scan("-id", "google-api-key-unrestricted", "-var", f"google_api_key={KEY1}", "-sresp", str(resp))
        [stored] = list((resp / "google-api-key-unrestricted").glob("*-gapichecker.txt"))
        text = stored.read_text(encoding="utf-8")
        self.assertIn(f"# inputs: google_api_key={KEY1}", text)
        self.assertIn("# exit code: 0", text)
        self.assertIn("15. APIKey Place Detail $17 Per 1000 Request\nVulnerable =>", text)

    def test_broken_tool_is_reported_not_silent(self):
        broken = self.tmp / "broken.py"
        broken.write_text("import sys\nsys.stderr.write(\"cannot load such file -- httparty (LoadError)\\n\")\n"
                          "sys.exit(1)\n", encoding="utf-8")
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = main(["-nc", "--offline", "--home", str(self.home), "-t", str(self.templates), "-id", "google-api-key-unrestricted",
                       "-var", f"google_api_key={KEY1}", "--tool", f"gapichecker={broken}"])
        self.assertEqual(rc, 0)
        log = stderr.getvalue()
        self.assertIn("exited with code 1", log)
        self.assertIn("LoadError", log)
        self.assertIn("no output records matched", log)

    def test_no_exec_disables_tools(self):
        findings = self.scan("-r", str(REPORT), "--no-exec")
        self.assertFalse(self.by_id(findings, "google-api-key-unrestricted"))
        self.assertTrue(self.by_id(findings, "google-api-key-exposed"))

    def test_apk_archive_source(self):
        apk = self.tmp / "demo.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            for p in DECOMPILED.rglob("*"):
                if p.is_file():
                    zf.write(p, p.relative_to(DECOMPILED).as_posix())
            zf.writestr("classes.dex", b"dex\n035\x00\x00\x12" + KEY2.encode() + b"\x00\x01")
            zf.writestr("res/drawable/logo.png", b"\x89PNG" + KEY1.encode())  # excluded by default
        findings = self.scan("-a", str(apk))
        [exposed] = self.by_id(findings, "google-api-key-exposed")
        self.assertIn("classes.dex", exposed["locations"])
        self.assertNotIn("res/drawable/logo.png", exposed["locations"])
        [dbg] = self.by_id(findings, "android-app-debuggable")
        self.assertEqual(dbg["severity"], "high")

    def test_http_protocol_firebase_readable(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                open_db = self.path.startswith("/open/")
                body = b'{"users":true,"orders":true}' if open_db else b'{"error" : "Permission denied"}'
                self.send_response(200 if open_db else 401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            [f] = self.scan("-id", "firebase-database-readable", "-var", f"firebase_url={base}/open", offline=False)
            self.assertEqual(f["severity"], "high")
            self.assertEqual(f["extracted"]["firebase_top_level_keys"], ["users", "orders"])
            self.assertEqual(self.scan("-id", "firebase-database-readable", "-var",
                                       f"firebase_url={base}/locked", offline=False), [])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_severity_filter(self):
        findings = self.scan("-r", str(REPORT), "-d", str(DECOMPILED), "-s", "high")
        self.assertTrue(findings)
        self.assertEqual({f["severity"] for f in findings}, {"high"})

    def test_platform_filter(self):
        report = {"file_name": "demo.ipa", "bundle_id": "com.nicholei.ios",
                  "ats_analysis": {"ats_findings": [{"issue": "App Transport Security AllowsArbitraryLoads is allowed",
                                                     "severity": "high", "description": "..."}]},
                  "manifest_analysis": REPORT and json.loads(REPORT.read_text(encoding="utf-8"))["manifest_analysis"]}
        path = self.tmp / "ios.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        findings = self.scan("-r", str(path))
        ids = {f["template-id"] for f in findings}
        self.assertIn("ios-ats-arbitrary-loads", ids)
        self.assertNotIn("android-vulnerable-os-version", ids)  # android-only template skipped for iOS


class TemplateTests(unittest.TestCase):
    def test_bundled_templates_are_valid(self):
        res = load_all([BUNDLED_TEMPLATES])
        self.assertEqual(res.errors, [])
        self.assertGreaterEqual(len(res.templates), 8)

    def test_invalid_template_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "bad.yaml").write_text(
                "id: bad\ninfo: {name: x, severity: urgent}\nmobsf:\n  - matchers: [{type: dsl, dsl: ['1']}]\n",
                encoding="utf-8")
            Path(d, "bad2.yaml").write_text(
                "id: bad2\ninfo: {name: x}\nmobsf:\n  - matchers: [{type: dsl, dsl: ['__import__(\"os\")']}]\n",
                encoding="utf-8")
            res = load_all([Path(d)])
            self.assertEqual(len(res.errors), 2)
            self.assertIn("invalid severity", res.errors[0][1] + res.errors[1][1])


if __name__ == "__main__":
    unittest.main()
