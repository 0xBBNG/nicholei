"""IPA scanning without MobSF: binary plists, Mach-O checks, provisioning, FairPlay detection."""

import contextlib
import io
import json
import plistlib
import shutil
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from _fixtures import GOOGLE_KEY_1, GOOGLE_KEY_2, materialize  # fake values built at runtime
from nicholei import macho
from nicholei.cli import main

KEY = GOOGLE_KEY_2
ARM64 = 0x0100000C


def build_macho(filetype=2, pie=False, cryptid=0, minos=(12, 0), rpath=True, symbols=(), extra=b""):
    """A small but structurally valid 64-bit little-endian Mach-O."""
    cmds = []
    cmds.append(struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x1000, cryptid, 0))           # LC_ENCRYPTION_INFO_64
    cmds.append(struct.pack("<IIIIII", 0x32, 24, 2, (minos[0] << 16) | (minos[1] << 8), 0x110000, 0))  # LC_BUILD_VERSION
    if rpath:
        path = b"@executable_path/Frameworks\x00"
        size = 12 + len(path)
        size += (-size) % 8
        cmds.append(struct.pack("<III", 0x8000001C, size, 12) + path.ljust(size - 12, b"\x00"))  # LC_RPATH
    cmds.append(struct.pack("<IIII", 0x1D, 16, 0x8000, 0x200))                           # LC_CODE_SIGNATURE
    body = b"".join(cmds)
    flags = 0x200000 if pie else 0
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, 0, filetype, len(cmds), len(body), flags, 0)
    strtab = b"\x00" + b"".join(s.encode() + b"\x00" for s in symbols)
    return header + body + b"\x00" * 64 + strtab + extra


def build_fat(thin: bytes) -> bytes:
    offset = 0x4000
    head = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", ARM64, 0, offset, len(thin), 14)
    return head.ljust(offset, b"\x00") + thin


class MachOParserTests(unittest.TestCase):
    def parse(self, data):
        return macho.parse(lambda: io.BytesIO(data))

    def test_thin_binary(self):
        info = self.parse(build_macho(symbols=["_objc_release", "___stack_chk_fail", "___stack_chk_guard"],
                                      pie=True, extra=b"<key>get-task-allow</key>\n<true/>"))
        self.assertEqual((info["arch"], info["filetype"], info["min_os"]), ("arm64", "execute", "12.0"))
        self.assertTrue(info["pie"] and info["stack_canary"] and info["arc"] and info["rpath"])
        self.assertTrue(info["code_signature"] and info["has_encryption_info"] and info["get_task_allow"])
        self.assertFalse(info["encrypted"])

    def test_missing_protections_and_encryption(self):
        info = self.parse(build_macho(cryptid=1, rpath=False, symbols=["___stack_chk_fail", "_objc_release_x8"]))
        self.assertFalse(info["pie"] or info["stack_canary"] or info["arc"] or info["rpath"])  # guard missing; x8 variant != ARC
        self.assertTrue(info["encrypted"])

    def test_fat_binary_uses_arm64_slice(self):
        info = self.parse(build_fat(build_macho(pie=True, symbols=["_swift_release"])))
        self.assertTrue(info["fat"] and info["pie"] and info["arc"])
        self.assertEqual(info["archs"], ["arm64"])

    def test_not_macho(self):
        self.assertIsNone(self.parse(b"PK\x03\x04 not a binary"))


INFO_PLIST = {
    "CFBundleExecutable": "Demo", "CFBundleIdentifier": "com.demo.ios", "CFBundleDisplayName": "Demo",
    "MinimumOSVersion": "12.0",
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSAllowsArbitraryLoadsInWebContent": True,
        "NSExceptionDomains": {"api.demo.example": {"NSExceptionAllowsInsecureHTTPLoads": True,
                                                    "NSExceptionMinimumTLSVersion": "TLSv1.0"}},
    },
    "UIFileSharingEnabled": True,
    "CFBundleURLTypes": [{"CFBundleURLName": "com.demo", "CFBundleURLSchemes": ["demoapp", "fb123"]}],
    "NSCameraUsageDescription": "Scan documents",
}
PROFILE = (b"0\x82\x10\x00\x06\x09*\x86H\x86\xf7\r\x01\x07\x02" + plistlib.dumps(
    {"Entitlements": {"get-task-allow": True, "application-identifier": "TEAM.com.demo.ios"}}) + b"\x00\xa0\x82")


def ipa_files(cryptid=0):
    app = "Payload/Demo.app/"
    return {
        app + "Info.plist": plistlib.dumps(INFO_PLIST, fmt=plistlib.FMT_BINARY),
        app + "Demo": build_macho(cryptid=cryptid, symbols=["_objc_release", "___stack_chk_fail"],
                                  extra=b"https://demo-ios-default-rtdb.firebaseio.com\x00"),
        app + "Frameworks/Foo.framework/Foo": build_macho(filetype=6, rpath=False, symbols=["_swift_release"]),
        # frameworks' ATS keys are ignored by iOS, so this must not produce a finding
        app + "Frameworks/Foo.framework/Info.plist": plistlib.dumps(
            {"CFBundleExecutable": "Foo", "NSAppTransportSecurity": {"NSAllowsLocalNetworking": True}},
            fmt=plistlib.FMT_BINARY),
        app + "GoogleService-Info.plist": plistlib.dumps({"API_KEY": KEY, "PROJECT_ID": "demo"},
                                                         fmt=plistlib.FMT_BINARY),
        app + "embedded.mobileprovision": PROFILE,
        app + "Assets.car": b"\x00" * 64,
    }


class IpaScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="nicholei-ipa-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_ipa(self, name="Demo.ipa", **kw):
        path = self.tmp / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
            for rel, data in ipa_files(**kw).items():
                zf.writestr(rel, data)
        return path

    def scan(self, *args):
        out = self.tmp / "findings.json"
        stderr = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
            rc = main(["-nc", "--offline", "--no-exec", "--mobsf-mode", "off", "--home", str(self.tmp / "home"),
                       "-je", str(out), *args])
        self.assertEqual(rc, 0, stderr.getvalue())
        return json.loads(out.read_text(encoding="utf-8")), stderr.getvalue()

    @staticmethod
    def keyed(findings):
        return {(f["template-id"], f["matcher-name"], f["severity"]): f for f in findings}

    def assert_ios_findings(self, findings):
        got = self.keyed(findings)
        expected = [
            ("ios-ats-arbitrary-loads", None, "high"),
            ("ios-ats-weak-settings", "web-content-arbitrary-loads", "high"),
            ("ios-ats-weak-settings", "insecure-http-exception", "high"),
            ("ios-ats-weak-settings", "weak-tls", "high"),
            ("ios-file-sharing", "file-sharing", "medium"),
            ("ios-url-schemes", None, "info"),
            ("ios-permissions", None, "info"),
            ("ios-outdated-min-os", None, "medium"),
            ("ios-binary-hardening", "no-pie", "medium"),
            ("ios-binary-hardening", "no-stack-canary", "medium"),
            ("ios-binary-hardening", "rpath-set", "info"),
            ("ios-binary-hardening", "not-encrypted", "info"),
            ("ios-library-hardening", "no-stack-canary", "low"),
            ("ios-debuggable-build", "get-task-allow", "medium"),
            ("google-api-key-exposed", None, "info"),
            ("firebase-database-url", None, "info"),
        ]
        missing = [e for e in expected if e not in got]
        self.assertFalse(missing, f"missing: {missing}\ngot: {sorted(got, key=str)}")
        self.assertNotIn(("ios-binary-hardening", "no-arc", "medium"), got)        # _objc_release imported
        self.assertNotIn(("ios-library-hardening", "no-arc", "low"), got)          # _swift_release imported
        self.assertNotIn(("ios-ats-weak-settings", "local-networking", "medium"), got)  # only in a framework plist
        self.assertFalse([f for f in findings if f["template-id"].startswith("android-")])
        self.assertEqual(got[("ios-url-schemes", None, "info")]["extracted"]["scheme"], ["demoapp", "fb123"])
        self.assertEqual(got[("ios-permissions", None, "info")]["extracted"]["permission"], ["NSCameraUsageDescription"])
        self.assertEqual(got[("ios-outdated-min-os", None, "medium")]["extracted"]["min_os_version"], ["12.0"])
        self.assertEqual(got[("google-api-key-exposed", None, "info")]["extracted"]["google_api_key"], [KEY])
        self.assertEqual(got[("ios-ats-weak-settings", "weak-tls", "high")]["extracted"]["exception_domain"],
                         ["api.demo.example"])
        lib = got[("ios-library-hardening", "no-stack-canary", "low")]["extracted"]["library"]
        self.assertTrue(lib[0].endswith("Frameworks/Foo.framework/Foo"))
        debug_locs = got[("ios-debuggable-build", "get-task-allow", "medium")]["locations"]
        self.assertTrue(any(l.endswith("embedded.mobileprovision") for l in debug_locs))
        return got

    def test_ipa_file_based_checks(self):
        findings, log = self.scan("--ipa", str(self.make_ipa()))
        self.assert_ios_findings(findings)
        self.assertIn("target: com.demo.ios [ios]", log)   # identity read from the binary Info.plist
        self.assertNotIn("FairPlay", log)

    def test_encrypted_ipa_warns(self):
        findings, log = self.scan("-a", str(self.make_ipa("Store.ipa", cryptid=1)))
        self.assertIn("FairPlay-encrypted", log)
        self.assertNotIn(("ios-binary-hardening", "not-encrypted", "info"), self.keyed(findings))

    def test_extracted_app_folder(self):
        root = self.tmp / "extracted"
        for rel, data in ipa_files().items():
            p = root / rel.replace("Payload/", "")   # e.g. Demo.app/... as produced by unzip without Payload
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        findings, _ = self.scan("-d", str(root))
        self.assert_ios_findings(findings)


if __name__ == "__main__":
    unittest.main()
