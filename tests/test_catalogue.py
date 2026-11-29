"""Coverage tests for the static-analysis template catalogue.

Synthetic MobSF reports reproduce the exact MobSF 4.4 data shapes (taken from real reports and the
MobSF source); every template is asserted positively (template id, matcher, severity) and the
false-positive guards negatively. Everything runs offline.
"""

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from _fixtures import GOOGLE_KEY_1, GOOGLE_KEY_2, materialize  # fake values built at runtime
from nicholei.cli import main

FAKE_KEY = GOOGLE_KEY_1


def mf(rule, severity, title):
    return {"rule": rule, "title": title, "severity": severity, "description": "...", "name": title, "component": []}


def code(severity, *files):
    return {"files": {f: "1,2" for f in files or ("com/demo/A.java",)},
            "metadata": {"severity": severity, "description": "MobSF rule description", "cwe": "", "masvs": ""}}


ANDROID_REPORT = {
    "file_name": "demo.apk", "app_name": "Demo", "package_name": "com.demo.app", "version_name": "1.0",
    "min_sdk": "21", "target_sdk": "30", "md5": "d" * 32,
    "manifest_analysis": {"manifest_findings": [
        mf("vulnerable_os_version", "high", "<strong>App can be installed on a vulnerable unpatched Android version</strong><br>Android 5.0, [minSdk=21]"),
        mf("app_is_debuggable", "high", "<strong>Debug Enabled For App</strong><br>[android:debuggable=true]"),
        mf("app_in_test_mode", "high", "<strong>Application is in Test Mode</strong> [android:testOnly=true]"),
        mf("app_allowbackup", "warning", "<strong>Application Data can be Backed up</strong><br>[android:allowBackup=true]"),
        mf("clear_text_traffic", "high", "<strong>Clear text traffic is Enabled For App</strong><br>[android:usesCleartextTraffic=true]"),
        mf("explicitly_exported", "warning", "<strong>Activity</strong> (com.demo.ExportedActivity) is not Protected.<br>[android:exported=true]"),
        mf("exported_protected_permission_normal", "warning", "<strong>Service</strong> (com.demo.WeakService) is Protected by a permission, but the protection level of the permission should be checked."),
        mf("exported_protected_permission_signature", "info", "<strong>Service</strong> (com.demo.SafeService) is Protected by a permission."),
        mf("task_hijacking", "high", "<strong>Activity (com.demo.MainActivity) is vulnerable to Android Task Hijacking/StrandHogg.</strong>"),
        mf("task_affinity_set", "warning", "<strong>TaskAffinity is set for activity </strong><br>(com.demo.OtherActivity)"),
        mf("well_known_assetlinks", "high", "<strong>App Link assetlinks.json file not found</strong><br>[android:name=com.demo.LinkActivity]<br>[android:host=https://links.demo.example]"),
        mf("improper_provider_permission", "warning", "<strong>Improper Content Provider Permissions</strong><br>[content://com.demo.provider/]"),
        mf("dialer_code_found", "warning", "<strong>Dailer Code: *#*#4636#*#* Found</strong><br>[android:scheme=\"android_secret_code\"]"),
        mf("sms_receiver_port_found", "warning", "<strong>Data SMS Receiver Set on Port: 8901 Found</strong><br>[android:port]"),
        mf("high_intent_priority_found", "warning", "<strong>High Intent Priority (999)</strong>"),
        mf("some_future_rule", "high", "<strong>Brand new MobSF check</strong>"),
        mf("has_network_security", "info", "<strong>App has a Network Security Configuration</strong>"),
    ], "manifest_summary": {}},
    "network_security": {"network_findings": [
        {"scope": ["*"], "description": "Base config is configured to trust user installed certificates.", "severity": "high"},
        {"scope": ["api.demo.example"], "description": "Domain config is insecurely configured to permit clear text traffic to these domains in scope.", "severity": "high"},
        {"scope": ["*"], "description": "Base config is configured to bypass certificate pinning.", "severity": "high"},
        {"scope": ["pin.demo.example"], "description": "Certificate pinning expires on 2020-01-01. After this date pinning will be disabled. [Pin: abc Digest: SHA-256]", "severity": "info"},
        {"scope": ["*"], "description": "Base config is configured to trust system certificates.", "severity": "warning"},
    ], "network_summary": {}},
    "certificate_analysis": {"certificate_info": "...", "certificate_findings": [
        ["high", "Application signed with a debug certificate. Production application must not be shipped with a debug certificate.", "Application signed with debug certificate"],
        ["warning", "Application is signed with v1 signature scheme, making it vulnerable to Janus vulnerability...", "Application vulnerable to Janus Vulnerability"],
        ["warning", "Application is signed with SHA1withRSA...", "Certificate algorithm might be vulnerable to hash collision"],
        ["info", "Application is signed with a code signing certificate", "Signed Application"],
    ]},
    "code_analysis": {"findings": {
        "android_insecure_ssl": code("high"),
        "android_aes_ecb": code("high"),
        "cbc_padding_oracle": code("high"),
        "android_md5": code("warning"),
        "android_insecure_random": code("warning"),
        "android_webview_debug": code("high"),
        "android_webview": code("warning"),
        "android_world_readable": code("high"),
        "android_read_write_external": code("warning"),
        "android_sql_raw_query": code("warning"),
        "android_logging": code("info", *[f"com/demo/L{i}.java" for i in range(60)]),
        "android_hardcoded": code("warning"),
        "android_clipboard_copy": code("info"),
        "android_jackson_deserialize": code("high"),
        "android_su_detect": code("warning", "com/scottyab/rootbeer/Const.java"),
        "android_future_rule": code("high"),
        "android_ssl_pinning": code("good"),
    }, "summary": {}},
    "binary_analysis": [{
        "name": "lib/arm64-v8a/libdemo.so",
        "nx": {"is_nx": True, "severity": "info"}, "pie": {"is_pie": True, "severity": "info"},
        "stack_canary": {"has_canary": False, "severity": "high"},
        "relocation_readonly": {"relro": "No RELRO", "severity": "high"},
        "rpath": {"rpath": None, "severity": "info"}, "runpath": {"runpath": None, "severity": "info"},
        "fortify": {"is_fortified": False, "severity": "warning"}, "symbol": {"is_stripped": True, "severity": "info"},
    }, {
        "name": "lib/arm64-v8a/libsafe.so",
        "nx": {"severity": "info"}, "pie": {"severity": "info"}, "stack_canary": {"severity": "info"},
        "relocation_readonly": {"severity": "info"}, "rpath": {"severity": "info"}, "runpath": {"severity": "info"},
        "fortify": {"severity": "info"}, "symbol": {"severity": "info"},
    }],
    "file_analysis": [{"finding": "Certificate/Key files hardcoded inside the app.", "files": ["assets/client.p12"]}],
    "firebase_urls": [
        {"title": "Open Firebase database", "severity": "high", "description": "The Firebase database at https://demo-default-rtdb.firebaseio.com/.json is exposed."},
        {"title": "Firebase Remote Config enabled", "severity": "warning", "description": "The Firebase Remote Config at https://firebaseremoteconfig.googleapis.com/v1/projects/1/namespaces/firebase:fetch?key=x is enabled."},
    ],
    "apkid": {"classes.dex": {"anti_vm": ["Build.MODEL check"], "compiler": ["r8"]}, "classes2.dex": {"packer": ["jiagu"], "compiler": ["dx"]}},
    "browsable_activities": {"com.demo.LinkActivity": {"schemes": ["demo://", "https://"], "hosts": ["links.demo.example"], "browsable": True}},
    "permissions": {"android.permission.CAMERA": {"status": "dangerous"}, "android.permission.READ_SMS": {"status": "dangerous"},
                    "android.permission.INTERNET": {"status": "normal"}},
    "urls": [{"urls": ["http://api.demo-backend.com/v1", "http://schemas.android.com/apk/res/android", "http://www.css",
                       "http://after.start", "https://secure.demo.example",
                       # glued strings from a minified React Native bundle (seen in real MobSF output)
                       "http://fb.me/use-check-prop-typescheduleTaskForRootDuringMicrotask"], "path": "com/demo/Api.java"}],
    "domains": {"evil.example.net": {"bad": "yes", "geolocation": {"country_long": "Nowhere"}, "ofac": False},
                "ok.example.org": {"bad": "no", "geolocation": {}, "ofac": False}},
    "trackers": {"trackers": [{"name": "Google Firebase Analytics", "categories": "Analytics"}]},
    "emails": [{"emails": ["dev@demo-corp.com", "3@9.rr", "value.@fcm.googleapis", "your.email@example.org",
                           "h@bnv0zf.gihfc"], "path": "x"}],
    "secrets": ['"db_password" : "' + 'S3cr3t' + 'P@ss!"', f'"google_api_key" : "{FAKE_KEY}"',
                '"android.credentials.TYPE_PASSWORD_CREDENTIAL" : "x"', '"api_token" : ""'],
    "strings": {"strings_apk_res": []},
    "logs": [],
}

IOS_REPORT = {
    "file_name": "demo.ipa", "bundle_id": "com.demo.ios", "app_name": "Demo", "min_os_version": "13.0",
    "ats_analysis": {"ats_findings": [
        {"issue": "App Transport Security AllowsArbitraryLoads is allowed", "severity": "high", "description": "NSAllowsArbitraryLoads"},
        {"issue": "Insecure WebView load is allowed", "severity": "high", "description": "NSAllowsArbitraryLoadsInWebContent"},
        {"issue": "NSExceptionMinimumTLSVersion set to TLSv1.0 on api.demo.example", "severity": "high", "description": "..."},
        {"issue": "NSRequiresCertificateTransparency", "severity": "info", "description": "..."},
        {"issue": "iTunes / Finder File Sharing is enabled ", "severity": "warning", "description": "..."},
        {"issue": "Some future ATS check", "severity": "warning", "description": "..."},
    ], "ats_summary": {}},
    "macho_analysis": {
        "nx": {"has_nx": True, "severity": "info", "description": ""},
        "pie": {"has_pie": False, "severity": "high", "description": ""},
        "stack_canary": {"has_canary": False, "severity": "high", "description": ""},
        "arc": {"has_arc": True, "severity": "info", "description": ""},
        "rpath": {"has_rpath": True, "severity": "warning", "description": ""},
        "code_signature": {"has_code_signature": True, "severity": "info", "description": ""},
        "encrypted": {"is_encrypted": False, "severity": "warning", "description": ""},
        "symbol": {"is_stripped": False, "severity": "warning", "description": ""},
    },
    "dylib_analysis": [{"name": "Frameworks/Foo.framework/Foo", "stack_canary": {"severity": "high"},
                        "arc": {"severity": "info"}, "pie": {"severity": "info"}, "symbol": {"severity": "warning"}}],
    "framework_analysis": [],
    "binary_analysis": {"findings": {
        "Binary makes use of insecure API(s)": {"detailed_desc": "The binary may contain the following insecure API(s) _strcpy , _sprintf", "severity": "warning"},
        "Binary makes use of some weak Hashing API(s)": {"detailed_desc": "The binary may use the following weak hash API(s) _CC_MD5", "severity": "warning"},
        "Binary makes use of Logging function": {"detailed_desc": "The binary may use _NSLog function for logging.", "severity": "info"},
        "Binary makes use of the following Crypto API(s)": {"detailed_desc": "The binary may use _CCCrypt", "severity": "info"},
    }, "summary": {}},
    "bundle_url_types": [{"CFBundleURLName": "com.demo", "CFBundleURLSchemes": ["demoapp", "fb123"]}],
    "permissions": {"NSCameraUsageDescription": {"status": "dangerous", "info": "camera", "reason": "scan documents"}},
    # real MobSF iOS reports list files as objects, unlike Android's plain strings
    "file_analysis": [{"issue": "Certificate/Key Files Hardcoded inside the App.",
                       "files": [{"file_path": "Demo.app/client.p12", "type": "ipa", "hash": "abc"}]},
                      {"issue": "Plist Files", "files": ["Payload/Demo.app/Info.plist"]}],
    "code_analysis": {"findings": {"ios_keychain_weak_accessibility": code("high", "Demo/Keychain.swift"),
                                   "ios_log": code("info")}, "summary": {}},
    "secrets": [], "urls": [], "domains": {}, "trackers": {"trackers": []}, "firebase_urls": [], "emails": [], "logs": [],
}

PRIVATE_KEY = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAfake\n-----END RSA " + "PRIVATE KEY-----\n"
SECRETS_FILE = "\n".join([
    'slack = "xoxb-' + '1234567890-abcdefghijABCDEFGHIJ"',
    'stripe = "sk_live_' + "a1B2c3D4e5F6g7H8i9J0k1L2" + '"',
    'mailgun = "key-' + "0123456789abcdef0123456789abcdef" + '"',
    'notmailgun = "key-removeAllContactsChangeListeners"',
    'aws_access_key_id = "AKIA' + "ABCDEFGHIJKLMNOP" + '"',
    'aws_secret_access_key = "' + "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCYEXAMPLEKEY" + '"',
    'token = "eyJhbGciOiJIUzI1NiJ9.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.' + 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"',
    'db = "https://admin:' + 'hunter22' + '@db.demo.example/x"',
    'Sentry.init({dsn: "https://' + "0123456789abcdef0123456789abcdef" + '@o1234567.ingest.sentry.io/7654321"})',
])


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="nicholei-catalogue-"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def scan(self, *args):
        out = self.tmp / f"findings-{len(list(self.tmp.iterdir()))}.json"
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = main(["-silent", "-nc", "--offline", "--no-exec", "--mobsf-mode", "off",
                       "--home", str(self.tmp / "home"), "-je", str(out), *args])
        self.assertEqual(rc, 0, stderr.getvalue())
        return json.loads(out.read_text(encoding="utf-8"))

    def report(self, data, name):
        p = self.tmp / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def assertFindings(self, findings, expected):
        got = {(f["template-id"], f["matcher-name"], f["severity"]) for f in findings}
        missing = [e for e in expected if e not in got]
        self.assertFalse(missing, f"missing findings: {missing}\ngot: {sorted(got, key=str)}")

    @staticmethod
    def get(findings, tid, matcher=None):
        return [f for f in findings if f["template-id"] == tid and (matcher is None or f["matcher-name"] == matcher)]

    # ------------------------------------------------------------------ Android
    def test_android_catalogue(self):
        findings = self.scan("-r", self.report(ANDROID_REPORT, "android.json"))
        self.assertFindings(findings, [
            ("android-vulnerable-os-version", "unpatched", "high"),
            ("android-app-debuggable", None, "high"),
            ("android-test-only", None, "high"),
            ("android-allow-backup", "enabled", "medium"),
            ("android-cleartext-traffic", "manifest", "high"),
            ("android-cleartext-traffic", "network-security-config", "high"),
            ("android-exported-components", "unprotected", "medium"),
            ("android-exported-components", "weak-permission", "low"),
            ("android-task-hijacking", "strandhogg", "high"),
            ("android-task-hijacking", "risky-task-config", "low"),
            ("android-app-links-unverified", None, "high"),
            ("android-content-provider-permissions", None, "medium"),
            ("android-dialer-secret-code", None, "medium"),
            ("android-sms-port-receiver", None, "medium"),
            ("android-high-intent-priority", None, "medium"),
            ("android-manifest-other", "high", "high"),
            ("android-nsc-user-certificates", None, "high"),
            ("android-nsc-pinning-config", "pinning-bypass", "high"),
            ("android-nsc-pinning-config", "pin-expiry", "info"),
            ("android-signing-certificate", "debug-certificate", "high"),
            ("android-signing-certificate", "janus", "medium"),
            ("android-signing-certificate", "weak-hash", "medium"),
            ("android-insecure-tls-validation", "trust-all-certificates", "high"),
            ("android-weak-cryptography", "ecb-mode", "high"),
            ("android-weak-cryptography", "cbc-padding-oracle", "high"),
            ("android-weak-hash", "md5", "medium"),
            ("android-insecure-random", None, "medium"),
            ("android-webview-misconfiguration", "remote-debugging", "high"),
            ("android-webview-misconfiguration", "javascript-bridge", "medium"),
            ("android-insecure-data-storage", "world-accessible", "high"),
            ("android-insecure-data-storage", "external-storage", "medium"),
            ("android-sql-injection-risk", None, "medium"),
            ("android-logging", None, "info"),
            ("android-hardcoded-sensitive-data", None, "medium"),
            ("android-clipboard-usage", "copies-to-clipboard", "info"),
            ("android-code-issues", "unsafe-deserialization", "high"),
            ("android-code-issues", "requests-root", "info"),
            ("android-code-other", "high", "high"),
            ("android-resilience-gaps", "no-root-detection", "low"),
            ("android-resilience-gaps", "no-tamper-detection", "low"),
            ("android-resilience-gaps", "no-screenshot-protection", "low"),
            ("android-resilience-gaps", "no-tapjacking-protection", "info"),
            ("android-resilience-gaps", "no-debugger-detection", "info"),
            ("android-native-library-hardening", "no-stack-canary", "low"),
            ("android-native-library-hardening", "no-relro", "low"),
            ("android-native-library-hardening", "not-fortified", "info"),
            ("android-apkid-protections", "packer", "info"),
            ("android-apkid-protections", "anti-analysis", "info"),
            ("android-deep-links", None, "info"),
            ("android-permissions", "high-risk", "low"),
            ("android-permissions", "dangerous", "info"),
            ("android-outdated-target-sdk", None, "low"),
            ("bundled-certificates-keys", None, "medium"),
            ("firebase-misconfiguration", "open-database", "high"),
            ("firebase-misconfiguration", "remote-config-enabled", "medium"),
            ("cleartext-http-urls", None, "info"),
            ("suspicious-domains", "malicious", "high"),
            ("privacy-trackers", None, "info"),
            ("exposed-email-addresses", None, "info"),
            ("secrets-named-resources", None, "medium"),
            ("google-api-key-exposed", None, "info"),
        ])
        # extracted values and false-positive guards
        self.assertEqual(self.get(findings, "android-exported-components", "unprotected")[0]["extracted"]["component"],
                         ["com.demo.ExportedActivity"])
        self.assertEqual(self.get(findings, "android-dialer-secret-code")[0]["extracted"]["secret_code"], ["*#*#4636#*#*"])
        self.assertEqual(self.get(findings, "android-sms-port-receiver")[0]["extracted"]["port"], ["8901"])
        self.assertEqual(self.get(findings, "android-manifest-other")[0]["extracted"]["rule"], ["some_future_rule"])
        self.assertEqual(self.get(findings, "android-code-other")[0]["extracted"]["rule"], ["android_future_rule"])
        self.assertEqual(self.get(findings, "android-permissions", "high-risk")[0]["extracted"]["permission"],
                         ["android.permission.READ_SMS"])
        self.assertEqual(self.get(findings, "cleartext-http-urls")[0]["extracted"]["url"], ["http://api.demo-backend.com/v1"])
        self.assertEqual(self.get(findings, "exposed-email-addresses")[0]["extracted"]["email"], ["dev@demo-corp.com"])
        self.assertEqual(self.get(findings, "suspicious-domains")[0]["extracted"]["domain"], ["evil.example.net"])
        self.assertEqual(self.get(findings, "secrets-named-resources")[0]["extracted"]["secret"],
                         ['"db_password" : "' + 'S3cr3t' + 'P@ss!"'])
        self.assertEqual(len(self.get(findings, "android-logging")[0]["extracted"]["affected_file"]), 40)  # capped
        libs = self.get(findings, "android-native-library-hardening", "no-relro")[0]["extracted"]["library"]
        self.assertEqual(libs, ["lib/arm64-v8a/libdemo.so"])
        self.assertFalse(self.get(findings, "android-resilience-gaps", "no-certificate-pinning"))  # pinning present
        self.assertFalse(self.get(findings, "android-dex-indicators"))  # code analysis present
        exported = [c for f in self.get(findings, "android-exported-components") for c in f["extracted"]["component"]]
        self.assertNotIn("com.demo.SafeService", exported)  # signature-protected component is fine
        self.assertFalse([f for f in findings if f["template-id"].startswith("ios-")])

    def test_rasp_sdk_suppresses_resilience_gaps(self):
        report = json.loads(json.dumps(ANDROID_REPORT))
        report["code_analysis"]["findings"]["android_insecure_random"]["files"]["app/talsec/rasp/security/X.java"] = "1"
        findings = self.scan("-r", self.report(report, "rasp.json"))
        for name in ("no-root-detection", "no-tamper-detection", "no-debugger-detection"):
            self.assertFalse(self.get(findings, "android-resilience-gaps", name), name)
        self.assertTrue(self.get(findings, "android-resilience-gaps", "no-screenshot-protection"))
        self.assertEqual(self.get(findings, "android-rasp-sdk")[0]["extracted"]["rasp_vendor"], ["app/talsec"])

    def test_failed_code_analysis_is_not_reported_as_clean(self):
        report = json.loads(json.dumps(ANDROID_REPORT))
        report["code_analysis"] = {"findings": {}, "summary": {}}
        report["logs"] = [{"status": "Decompiling with JADX failed", "exception": "Exception('Executable/Library Tampering Detected')"}]
        stderr = io.StringIO()
        out = self.tmp / "failed.json"
        md = self.tmp / "failed.md"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            main(["-nc", "--offline", "--no-exec", "--mobsf-mode", "off", "--home", str(self.tmp / "home"),
                  "-r", self.report(report, "failed-report.json"), "-je", str(out), "-me", str(md)])
        findings = json.loads(out.read_text(encoding="utf-8"))
        self.assertFalse(self.get(findings, "android-resilience-gaps"))  # no absence claims without data
        self.assertIn("Decompiling with JADX failed", stderr.getvalue())
        self.assertIn("Coverage warning", md.read_text(encoding="utf-8"))

    def test_var_overrides_template_threshold(self):
        findings = self.scan("-r", self.report(ANDROID_REPORT, "android-var.json"), "-var", "min_target_sdk=29")
        self.assertFalse(self.get(findings, "android-outdated-target-sdk"))  # 30 >= 29

    # ------------------------------------------------------------------ iOS
    def test_ios_catalogue(self):
        findings = self.scan("-r", self.report(IOS_REPORT, "ios.json"))
        self.assertFindings(findings, [
            ("ios-ats-arbitrary-loads", None, "high"),
            ("ios-ats-weak-settings", "web-content-arbitrary-loads", "high"),
            ("ios-ats-weak-settings", "weak-tls", "high"),
            ("ios-ats-weak-settings", "other", "medium"),
            ("ios-file-sharing", "file-sharing", "medium"),
            ("ios-binary-hardening", "no-pie", "medium"),
            ("ios-binary-hardening", "no-stack-canary", "medium"),
            ("ios-binary-hardening", "rpath-set", "info"),
            ("ios-binary-hardening", "not-stripped", "low"),
            ("ios-binary-hardening", "not-encrypted", "info"),
            ("ios-library-hardening", "no-stack-canary", "low"),
            ("ios-library-hardening", "not-stripped", "info"),
            ("ios-insecure-binary-apis", "banned-c-functions", "medium"),
            ("ios-insecure-binary-apis", "weak-hash", "medium"),
            ("ios-insecure-binary-apis", "logging", "info"),
            ("ios-url-schemes", None, "info"),
            ("ios-permissions", None, "info"),
            ("ios-outdated-min-os", None, "medium"),
            ("ios-code-analysis", "high", "high"),
            ("bundled-certificates-keys", None, "medium"),
        ])
        self.assertEqual(self.get(findings, "ios-insecure-binary-apis", "banned-c-functions")[0]["extracted"]["symbols"],
                         ["_strcpy", "_sprintf"])
        self.assertEqual(self.get(findings, "ios-url-schemes")[0]["extracted"]["scheme"], ["demoapp", "fb123"])
        self.assertEqual(self.get(findings, "bundled-certificates-keys")[0]["extracted"]["file"], ["Demo.app/client.p12"])
        ats_weak = [i for f in self.get(findings, "ios-ats-weak-settings") for i in f["extracted"].get("issue", [])]
        self.assertNotIn("App Transport Security AllowsArbitraryLoads is allowed", ats_weak)  # not double-reported
        self.assertNotIn("iTunes / Finder File Sharing is enabled", ats_weak)  # reported by ios-file-sharing
        self.assertEqual(self.get(findings, "ios-ats-weak-settings", "other")[0]["extracted"]["issue"],
                         ["Some future ATS check"])
        self.assertFalse([f for f in findings if f["template-id"].startswith("android-")])

    # ------------------------------------------------------------------ files: secrets + DEX fallback
    def test_file_based_secrets_and_dex_fallback(self):
        d = self.tmp / "decompiled"
        (d / "assets").mkdir(parents=True)
        (d / "AndroidManifest.xml").write_text("<manifest package='com.demo.app'/>", encoding="utf-8")
        (d / "assets" / "config.txt").write_text(SECRETS_FILE, encoding="utf-8")
        (d / "assets" / "client.pem").write_text(PRIVATE_KEY, encoding="utf-8")
        (d / "classes.dex").write_bytes(b"dex\n035\x00" + b"\x00AES/ECB/PKCS5Padding\x00addJavascriptInterface\x00"
                                        b"Lapp/talsec/rasp/Foo;\x00")
        findings = self.scan("-d", str(d))
        self.assertFindings(findings, [
            ("secrets-third-party-tokens", "slack-token", "high"),
            ("secrets-third-party-tokens", "stripe-secret-key", "high"),
            ("secrets-third-party-tokens", "mailgun-key", "medium"),
            ("secrets-aws-credentials", "secret-key", "high"),
            ("secrets-hardcoded-jwt", None, "low"),
            ("secrets-credentials-in-url", None, "medium"),
            ("secrets-private-key", None, "high"),
            ("secrets-sentry-dsn", None, "info"),
            ("android-dex-indicators", "ecb-mode", "medium"),
            ("android-dex-indicators", "javascript-interface", "info"),
            ("android-rasp-sdk", None, "info"),
        ])
        mailgun = self.get(findings, "secrets-third-party-tokens", "mailgun-key")[0]["extracted"]["mailgun_key"]
        self.assertEqual(mailgun, ["key-" + "0123456789abcdef0123456789abcdef"])  # identifier-like strings ignored
        ecb = self.get(findings, "android-dex-indicators", "ecb-mode")[0]
        self.assertEqual(ecb["extracted"]["transformation"], ["AES/ECB/PKCS5Padding"])
        js = self.get(findings, "android-dex-indicators", "javascript-interface")[0]
        self.assertNotIn("transformation", js["extracted"])  # matcher-bound extractor stays on its matcher


if __name__ == "__main__":
    unittest.main()
