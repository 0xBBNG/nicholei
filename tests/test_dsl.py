import unittest

from nicholei import dsl, jpath


class DSLTests(unittest.TestCase):
    scope = {
        "item": {"rule": "vulnerable_os_version", "title": "App can be installed on a vulnerable unpatched Android version",
                 "owasp-mobile": "M8"},
        "report": {"min_sdk": "21", "permissions": {"android.permission.CAMERA": {}}},
        "status_code": 200,
        "body": '{"users": true}',
    }

    def ev(self, expr):
        return dsl.evaluate(expr, self.scope)

    def test_python_and_nuclei_operators(self):
        self.assertTrue(self.ev('item.rule == "vulnerable_os_version" && status_code == 200'))
        self.assertTrue(self.ev('item.rule == "x" || contains(body, "users")'))
        self.assertTrue(self.ev('!contains(body, "Permission denied")'))
        self.assertTrue(self.ev('status_code != 404 and not contains(body, "error")'))
        self.assertEqual(self.ev('"a && b"'), "a && b")  # operators inside strings untouched

    def test_numeric_coercion(self):
        self.assertTrue(self.ev("report.min_sdk < 29"))
        self.assertTrue(self.ev("int(report.min_sdk) == 21"))
        self.assertFalse(self.ev("report.missing < 29"))  # None compares false, never raises

    def test_member_access(self):
        self.assertEqual(self.ev('item["owasp-mobile"]'), "M8")
        self.assertTrue(self.ev('"android.permission.CAMERA" in report.permissions'))
        self.assertIsNone(self.ev("item.nope.deeper"))

    def test_regex_functions(self):
        self.assertTrue(self.ev(r'regex("(?i)un?patched\\s+android", item.title)'))
        self.assertEqual(self.ev(r'regex_find("Android (\\w+)", item.title, 1)'), "version")

    def test_rejects_unsafe_code(self):
        for expr in ("__import__('os')", "item.__class__", "(lambda: 1)()", "[x for x in item]",
                     "open('/etc/passwd')", "item.get('rule')"):
            with self.assertRaises(dsl.DSLError, msg=expr):
                dsl.evaluate(expr, self.scope)

    def test_regex_escapes_that_change_meaning_are_rejected(self):
        with self.assertRaises(dsl.DSLError) as cm:
            dsl.compile_expr(r'regex("example\.(com)\b", x)')   # \b would become a backspace
        self.assertIn(r"\\b", str(cm.exception))
        with self.assertRaises(dsl.DSLError):
            dsl.compile_expr(r'regex("(a)\1", x)')               # octal char, not a backreference
        self.assertTrue(dsl.evaluate(r'regex("\\bword\\b", s)', {"s": "a word here"}))
        self.assertTrue(dsl.evaluate(r'regex("^\s*\d+\.", s)', {"s": " 42."}))  # harmless escapes still allowed

    def test_interpolation(self):
        self.assertEqual(dsl.interpolate("{{ item.rule }}/x", self.scope), "vulnerable_os_version/x")
        self.assertEqual(dsl.interpolate(["{{url_encode('a b')}}"], {}), ["a%20b"])
        with self.assertRaises(dsl.Unresolved):
            dsl.interpolate("{{missing_var}}", {})
        self.assertEqual(dsl.interpolate("{{missing_var}}", {}, strict=False), "{{missing_var}}")


class JPathTests(unittest.TestCase):
    data = {"manifest_analysis": {"manifest_findings": [{"rule": "a"}, {"rule": "b"}]},
            "code_analysis": {"findings": {"android_logging": {"x": 1}}},
            "strings": {"res": ["s1"], "so": ["s2", "s3"]},
            "perm": {"android.permission.CAMERA": "dangerous"}}

    def test_select(self):
        found = jpath.select(self.data, "manifest_analysis.manifest_findings[*]")
        self.assertEqual([loc for loc, _, _ in found],
                         ["manifest_analysis.manifest_findings[0]", "manifest_analysis.manifest_findings[1]"])
        self.assertEqual(jpath.select(self.data, "code_analysis.findings.*")[0][1], "android_logging")
        self.assertEqual([v for _, _, v in jpath.select(self.data, "strings.*[*]")], ["s1", "s2", "s3"])
        self.assertEqual(jpath.get(self.data, "perm['android.permission.CAMERA']"), "dangerous")
        self.assertEqual(jpath.get(self.data, "manifest_analysis.manifest_findings[-1].rule"), "b")
        self.assertEqual(jpath.select(self.data, "$")[0][2], self.data)
        self.assertEqual(jpath.select(self.data, "nope[*]"), [])

    def test_invalid(self):
        with self.assertRaises(ValueError):
            jpath.parse("a[b")


if __name__ == "__main__":
    unittest.main()
