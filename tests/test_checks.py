"""Tests for the ai-pr-reviewer-action rule engine and diff parser.

Run with:  python3 -m unittest discover -s tests -v
Only the standard library is used.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.checks import review_files  # noqa: E402
from src.diffparse import parse_unified_diff  # noqa: E402
from src.report import render_report, verdict  # noqa: E402


SAMPLE_DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,3 +1,8 @@
 import os
+api_key = "sk-live-123456"
+eval(user_input)
+try:
+    do_thing()
+except:
+    pass
 context = True
"""

MISSING_TESTS_DIFF = """diff --git a/service.py b/service.py
--- a/service.py
+++ b/service.py
@@ -1,1 +1,2 @@
 def helper():
+    return 42
"""


class TestDiffParse(unittest.TestCase):
    def test_added_lines_get_real_line_numbers(self):
        files = parse_unified_diff(SAMPLE_DIFF)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].path, "app.py")
        texts = [line.text for line in files[0].added]
        self.assertIn('api_key = "sk-live-123456"', texts)
        # api_key is the first added line: new file starts at line 2.
        self.assertEqual(files[0].added[0].lineno, 2)
        self.assertEqual(files[0].added[1].lineno, 3)

    def test_context_lines_advance_line_numbers(self):
        files = parse_unified_diff(SAMPLE_DIFF)
        added = {line.text: line.lineno for line in files[0].added}
        self.assertEqual(added["    pass"], 7)


class TestChecks(unittest.TestCase):
    def test_hardcoded_secret_is_error(self):
        findings = review_files(parse_unified_diff(SAMPLE_DIFF))
        secret = [f for f in findings if f.rule == "SEC001"]
        self.assertEqual(len(secret), 1)
        self.assertEqual(secret[0].severity, "error")
        self.assertEqual(secret[0].line, 2)

    def test_eval_and_bare_except_flagged(self):
        findings = review_files(parse_unified_diff(SAMPLE_DIFF))
        rules = {f.rule for f in findings}
        self.assertIn("SEC002", rules)  # eval()
        self.assertIn("BUG001", rules)  # bare except:

    def test_missing_tests_flagged_when_no_test_file(self):
        findings = review_files(parse_unified_diff(MISSING_TESTS_DIFF))
        self.assertTrue(any(f.rule == "TST001" for f in findings))

    def test_no_findings_on_clean_diff(self):
        clean = """diff --git a/util.py b/util.py
--- a/util.py
+++ b/util.py
@@ -1,1 +1,2 @@
 def add(a, b):
+    return a + b
"""
        # util.py changed with no test file -> TST001 is expected; the
        # code itself must not produce any other finding.
        findings = review_files(parse_unified_diff(clean))
        self.assertEqual({f.rule for f in findings}, {"TST001"})

    def test_mutable_default_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def collect(items=[]):
+    items.append(1)
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertTrue(any(f.rule == "BUG005" for f in findings))

    def test_long_function_flagged(self):
        body = "\n".join(f"+    step_{i}()" for i in range(55))
        diff = f"""diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,57 @@
+def big():
{body}
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertTrue(any(f.rule == "CPL001" for f in findings))

    def test_markdown_files_are_skipped(self):
        diff = """diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1,1 +1,2 @@
 # Title
+eval(user_input)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertEqual(findings, [])


    def test_too_many_returns_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,14 @@
+def pick(n):
+    if n == 1:
+        return "a"
+    if n == 2:
+        return "b"
+    if n == 3:
+        return "c"
+    if n == 4:
+        return "d"
+    if n == 5:
+        return "e"
+    if n == 6:
+        return "f"
+    return "z"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CPL004"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_returns_inside_nested_function_not_counted(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,10 @@
+def outer(n):
+    def inner(x):
+        if x:
+            return 1
+        return 2
+    if n:
+        return inner(n)
+    return 0
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CPL004" for f in findings))

    def test_boolean_flag_param_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def connect(host, verbose=True, retries=3):
+    return host
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CPL005"]
        self.assertEqual(len(flagged), 1)  # verbose only; retries=3 is not a bool
        self.assertEqual(flagged[0].severity, "info")

    def test_nested_and_long_comprehensions_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def grid(rows):
+    return [[x * y for y in row] for row in rows]
+def flat(matrix):
+    return [v for row in matrix for cell in row for v in cell]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CPL006"]
        self.assertEqual(len(flagged), 2)  # nested once (outer only) + 3 generators
        self.assertTrue(all(f.severity == "warning" for f in flagged))

    def test_lambda_assignment_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,1 @@
+double = lambda n: n * 2
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CPL007"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_clean_function_has_no_new_complexity_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def total(values):
+    return sum(v for v in values)
+square = None
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"CPL004", "CPL005", "CPL006", "CPL007"})


class TestImportRules(unittest.TestCase):
    def test_wildcard_import_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+from helpers import *
+result = run()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IMP001"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_unused_import_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import os
+value = 42
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IMP002"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_used_import_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import os
+path = os.path.join("a", "b")
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IMP002" for f in findings))

    def test_aliased_unused_import_flagged_on_alias(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+import numpy as np
+import json
+data = json.dumps({})
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IMP002"]
        self.assertEqual(len(flagged), 1)
        self.assertIn("np", flagged[0].message)

    def test_import_inside_function_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def load(path):
+    import json
+    return json.load(open(path))
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IMP003"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        # The import is used, so IMP002 must not fire for it.
        self.assertFalse(any(f.rule == "IMP002" for f in findings))

    def test_reexported_name_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+from helpers import run
+__all__ = ["run"]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IMP002" for f in findings))


class TestNamingRules(unittest.TestCase):
    def test_function_name_not_snake_case_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def GetUserData(user_id):
+    return user_id
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NAM001"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertIn("get_user_data", flagged[0].suggestion)

    def test_snake_case_and_dunder_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def get_user_data(user_id):
+    return user_id
+class Cache:
+    def __init__(self):
+        pass
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NAM001" for f in findings))

    def test_class_name_not_pascal_case_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+class user_record:
+    pass
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NAM002"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertIn("UserRecord", flagged[0].suggestion)

    def test_pascal_case_class_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+class UserRecord:
+    pass
+class HTTPServer:
+    pass
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NAM002" for f in findings))

    def test_module_constant_wrong_case_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+MaxRetries = 3
+TIMEOUT = 30
+max_retries = 3
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NAM003"]
        self.assertEqual(len(flagged), 1)  # MaxRetries only
        self.assertEqual(flagged[0].severity, "info")
        self.assertIn("MAX_RETRIES", flagged[0].suggestion)

    def test_builtin_shadow_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def process(list, type):
+    return len(list)
+list = [1, 2]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NAM004"]
        # Two shadowed parameters + one shadowed assignment.
        self.assertEqual(len(flagged), 3)
        self.assertTrue(all(f.severity == "warning" for f in flagged))

    def test_method_shadowing_builtin_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+class Cache:
+    def id(self):
+        return 1
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NAM004" for f in findings))

    def test_clean_names_no_naming_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+MAX_RETRIES = 3
+timeout = 30
+def fetch_user(user_id):
+    return users.get(user_id)
+class UserRecord:
+    pass
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"NAM001", "NAM002", "NAM003", "NAM004"})


class TestStyleRules(unittest.TestCase):
    def test_trailing_whitespace_flagged(self):
        diff = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -1,0 +1,2 @@\n"
            "+value = 1   \n"
            "+clean = 2\n"
        )
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STY003"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_clean_lines_have_no_trailing_whitespace_finding(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+value = 1
+clean = 2
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STY003" for f in findings))

    def test_semicolon_statements_flagged_once(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+name = "a"; count = 2
+total = 3
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STY004"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_comparison_to_singleton_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def check(flag):
+    if flag == None:
+        return True
+    if flag == False:
+        return False
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STY005"]
        self.assertEqual(len(flagged), 2)
        self.assertTrue(all(f.severity == "warning" for f in flagged))
        self.assertIn("None", flagged[0].message)

    def test_identity_comparison_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def check(flag):
+    if flag is None:
+        return True
+    return flag is not False
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STY005" for f in findings))

    def test_tab_indentation_flagged(self):
        diff = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n"
            "+++ b/x.py\n"
            "@@ -1,0 +1,2 @@\n"
            "+def tabbed():\n"
            "+\treturn 1\n"
        )
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STY006"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_clean_style_has_no_new_style_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def check(flag):
+    if flag is None:
+        return True
+    return False
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"STY003", "STY004", "STY005", "STY006"})


class TestErrorRules(unittest.TestCase):
    def test_silent_except_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError:
+    pass
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ERR001"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_except_with_logging_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError as e:
+    logger.warning("config failed: %s", e)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ERR001" for f in findings))

    def test_raise_without_from_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError as e:
+    raise RuntimeError("bad config")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ERR002"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_raise_with_from_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError as e:
+    raise RuntimeError("bad config") from e
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ERR002" for f in findings))

    def test_bare_reraise_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError:
+    raise
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ERR002" for f in findings))

    def test_raise_from_none_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    load_config()
+except ValueError as e:
+    raise RuntimeError("bad config") from None
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ERR002" for f in findings))

    def test_base_exception_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    stop_server()
+except BaseException:
+    cleanup()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ERR003"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_base_exception_in_tuple_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    stop_server()
+except (ValueError, BaseException):
+    cleanup()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ERR003"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_useless_try_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+try:
+    pass
+except ValueError:
+    handle_error()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ERR004"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_clean_error_handling_no_err_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+try:
+    load_config()
+except ValueError as e:
+    logger.warning("config failed: %s", e)
+    raise RuntimeError("bad config") from e
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"ERR001", "ERR002", "ERR003", "ERR004"})


class TestSecurityRules(unittest.TestCase):
    def test_subprocess_string_command_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import subprocess
+subprocess.run("ls -la")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_subprocess_fstring_command_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import subprocess
+subprocess.run(f"ls {directory}")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 2)

    def test_subprocess_list_command_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import subprocess
+subprocess.run(["ls", "-la"])
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SEC101" for f in findings))

    def test_os_popen_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+import os
+def read_file(name):
+    return os.popen("cat " + name).read()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_random_token_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+import random
+import string
+token = random.choice(string.ascii_letters)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertIn("token", flagged[0].message)

    def test_random_ordinary_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import random
+roll = random.randint(1, 6)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SEC102" for f in findings))

    def test_assert_outside_tests_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def check_user(user):
+    assert user is not None, "user required"
+    return user
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_assert_in_test_file_not_flagged(self):
        diff = """diff --git a/tests/test_example.py b/tests/test_example.py
--- a/tests/test_example.py
+++ b/tests/test_example.py
@@ -1,0 +1,2 @@
+def test_something():
+    assert 1 + 1 == 2
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SEC103" for f in findings))

    def test_mktemp_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+import tempfile
+path = tempfile.mktemp()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_chmod_world_writable_flagged_only(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+import os
+os.chmod(path, 0o777)
+os.chmod(other, 0o600)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SEC105"]
        self.assertEqual(len(flagged), 1)  # 0o777 only; 0o600 is fine
        self.assertEqual(flagged[0].severity, "warning")
        self.assertIn("0o777", flagged[0].message)
        self.assertEqual(flagged[0].line, 2)

    def test_clean_security_no_new_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+import os
+import secrets
+import subprocess
+import tempfile
+token = secrets.token_hex(16)
+subprocess.run(["ls", "-la"])
+handle = tempfile.NamedTemporaryFile()
+os.chmod(path, 0o600)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"SEC101", "SEC102", "SEC103", "SEC104", "SEC105"}
        )


class TestBugRules(unittest.TestCase):
    def test_unreachable_after_return_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def check(user):
+    if not user:
+        return None
+    return user
+    log_audit(user)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 5)

    def test_unreachable_after_raise_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def load_or_fail(path):
+    if not path:
+        raise ValueError("path required")
+        fallback_load(path)
+    return open(path)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 4)

    def test_code_after_conditional_return_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def check(user):
+    if not user:
+        return None
+    return user
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BUG101" for f in findings))

    def test_duplicate_dict_key_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,1 @@
+settings = {"theme": "dark", "retries": 3, "theme": "light"}
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertIn("'theme'", flagged[0].message)
        self.assertEqual(flagged[0].line, 1)

    def test_distinct_dict_keys_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,1 @@
+settings = {"theme": "dark", "retries": 3}
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BUG102" for f in findings))

    def test_identity_with_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+if code is 200:
+    return "ok"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_identity_with_none_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+if user is None:
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BUG103" for f in findings))

    def test_constant_if_condition_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+if True:
+    enable_feature()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_while_true_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+while True:
+    wait_for_event()
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BUG104" for f in findings))

    def test_while_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+while False:
+    process_next()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 1)

    def test_self_comparison_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def same(a, b):
+    if a == a:
+        return True
+    return False
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BUG105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_clean_code_no_bug_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def greet(name):
+    if name is None:
+        return "stranger"
+    if name == "admin":
+        return "boss"
+    settings = {"theme": "dark", "retries": 3}
+    return f"hello {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"BUG101", "BUG102", "BUG103", "BUG104", "BUG105"}
        )


class TestPerformanceRules(unittest.TestCase):
    def test_string_concat_in_for_loop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def build_message(parts):
+    message = ""
+    for part in parts:
+        message += part
+    return message
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_string_concat_in_while_loop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def build_message(parts):
+    message = ""
+    index = 0
+    while index < len(parts):
+        message += parts[index]
+        index += 1
+    return message
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 5)

    def test_int_augassign_in_loop_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def total(numbers):
+    count = 0
+    for n in numbers:
+        count += n
+    return count
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF101" for f in findings))

    def test_string_concat_outside_loop_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def build_message(parts):
+    message = ""
+    message += parts[0]
+    return message
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF101" for f in findings))

    def test_range_len_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def show_indexes(items):
+    total = 0
+    for i in range(len(items)):
+        total += items[i]
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_plain_range_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def show_items(items):
+    for i in range(5):
+        use(items[i])
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF102" for f in findings))

    def test_membership_in_list_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def is_allowed(name):
+    return name in ["alice", "bob", "carol"]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_not_in_list_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def is_blocked(name):
+    return name not in ["spam", "eggs"]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 2)

    def test_membership_in_tuple_or_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+ALLOWED = ("alice", "bob")
+
+def is_allowed(name):
+    if name in ALLOWED:
+        return True
+    return name in ("carol", "dave")
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF103" for f in findings))

    def test_append_only_loop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def squares(numbers):
+    result = []
+    for n in numbers:
+        result.append(n * n)
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_append_to_parameter_list_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def collect(out, numbers):
+    for n in numbers:
+        out.append(n * n)
+    return out
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF104" for f in findings))

    def test_append_plus_other_work_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def squares_logged(numbers):
+    result = []
+    for n in numbers:
+        result.append(n * n)
+        log(n)
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF104" for f in findings))

    def test_keys_iteration_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def show_keys(config):
+    count = 0
+    for key in config.keys():
+        count += 1
+    return count
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "PERF105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_direct_dict_iteration_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def show_keys(config):
+    count = 0
+    for key in config:
+        count += 1
+    return count
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "PERF105" for f in findings))

    def test_clean_code_no_perf_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def greet(name):
+    if name not in {"alice", "bob"}:
+        return "stranger"
+    parts = [f"hello {name}"]
+    return "".join(parts)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"PERF101", "PERF102", "PERF103", "PERF104", "PERF105"}
        )


class TestDocRules(unittest.TestCase):
    def test_public_function_without_docstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def fetch_user(user_id):
+    return {"id": user_id}
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_private_function_without_docstring_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def _helper(value):
+    return value * 2
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DOC101" for f in findings))

    def test_dunder_method_without_docstring_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Worker:
+    \"\"\"Does work.\"\"\"
+
+    def __init__(self):
+        self.x = 1
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DOC101" for f in findings))

    def test_test_function_without_docstring_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def test_something():
+    assert True
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DOC101" for f in findings))

    def test_public_class_without_docstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+class UserRecord:
+    def __init__(self, name):
+        self.name = name
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_documented_function_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name):
+    \"\"\"Say hello.\"\"\"
+    return f"Hello {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DOC101" for f in findings))

    def test_empty_docstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def empty_doc():
+    \"\"\"\"\"\"
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_whitespace_docstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def blank_doc():
+    \"\"\"   \"\"\"
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 2)

    def test_docstring_without_full_stop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name):
+    \"\"\"Say hello\"\"\"
+    return f"Hello {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_docstring_with_full_stop_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name):
+    \"\"\"Say hello.\"\"\"
+    return f"Hello {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DOC104" for f in findings))

    def test_todo_in_docstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def stale_note():
+    \"\"\"Fetch the record. TODO: handle the missing case.\"\"\"
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DOC105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_clean_code_no_doc_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,11 @@
+\"\"\"Helpers.\"\"\"
+
+def greet(name):
+    \"\"\"Say hello.\"\"\"
+    return f"Hello {name}"
+
+
+class Greeter:
+    \"\"\"Greets people politely.\"\"\"
+
+    def __init__(self, name):
+        self.name = name
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"DOC101", "DOC102", "DOC103", "DOC104", "DOC105"}
        )


class TestTypingRules(unittest.TestCase):
    def test_public_function_without_return_annotation_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def fetch_user(user_id: int):
+    return {"id": user_id}
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_annotated_function_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    return {"id": user_id}
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP101" for f in findings))

    def test_private_function_without_return_annotation_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def _helper(value: int) -> int:
+    return value * 2
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP101" for f in findings))

    def test_test_function_without_return_annotation_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,2 @@
+def test_something() -> None:
+    assert True
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP101" for f in findings))

    def test_unannotated_parameter_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name, greeting: str = "Hello") -> str:
+    \"\"\"Greet someone by name.\"\"\"
+    return f"{greeting} {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)
        self.assertIn("name", flagged[0].message)

    def test_self_and_annotated_params_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+class Worker:
+    \"\"\"Does work.\"\"\"
+
+    def run(self, job: str) -> None:
+        \"\"\"Run a job.\"\"\"
+        self.job = job
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP102" for f in findings))

    def test_any_return_annotation_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def load_config(path: str) -> Any:
+    \"\"\"Load the config file.\"\"\"
+    return {}
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_any_parameter_annotation_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def process(data: Any) -> None:
+    \"\"\"Process data.\"\"\"
+    return None
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 1)

    def test_concrete_annotation_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def process(data: dict) -> str:
+    \"\"\"Process data.\"\"\"
+    return str(data)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP103" for f in findings))

    def test_typing_list_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+import typing
+
+
+def collect(items: typing.List[str]) -> list:
+    \"\"\"Collect items.\"\"\"
+    return list(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 4)

    def test_bare_list_imported_from_typing_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+from typing import List
+
+
+def collect(items: List[str]) -> list:
+    \"\"\"Collect items.\"\"\"
+    return list(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 4)

    def test_builtin_generic_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def collect(items: list[str]) -> list[str]:
+    \"\"\"Collect items.\"\"\"
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP104" for f in findings))

    def test_none_function_returning_value_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def save_record(record: dict) -> None:
+    \"\"\"Save a record.\"\"\"
+    return record
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TYP105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_none_function_with_bare_return_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def close() -> None:
+    \"\"\"Close the store.\"\"\"
+    return
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TYP105" for f in findings))

    def test_clean_code_no_typing_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,11 @@
+\"\"\"Helpers.\"\"\"
+
+def greet(name: str) -> str:
+    \"\"\"Say hello.\"\"\"
+    return f"Hello {name}"
+
+
+def collect(items: list[str]) -> dict[str, int]:
+    \"\"\"Count items.\"\"\"
+    counts: dict[str, int] = {}
+    for item in items:
+        counts[item] = counts.get(item, 0) + 1
+    return counts
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"TYP101", "TYP102", "TYP103", "TYP104", "TYP105"}
        )


class TestAsyncRules(unittest.TestCase):
    def test_time_sleep_in_async_def_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+import asyncio
+import time
+
+
+async def slow() -> None:
+    \"\"\"Slow.\"\"\"
+    await asyncio.sleep(0)
+    time.sleep(5)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 8)

    def test_bare_sleep_imported_from_time_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+import asyncio
+from time import sleep
+
+
+async def slow() -> None:
+    \"\"\"Slow.\"\"\"
+    await asyncio.sleep(0)
+    sleep(5)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 8)

    def test_time_sleep_in_sync_function_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+import time
+
+
+def slow() -> None:
+    \"\"\"Slow.\"\"\"
+    time.sleep(5)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ASC101" for f in findings))

    def test_async_call_without_await_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,12 @@
+import asyncio
+
+
+async def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    await asyncio.sleep(0)
+    return {"id": user_id}
+
+
+async def caller() -> None:
+    \"\"\"Call fetch_user.\"\"\"
+    fetch_user(1)
+    await fetch_user(2)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 12)

    def test_awaited_and_scheduled_calls_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,13 @@
+import asyncio
+
+
+async def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    await asyncio.sleep(0)
+    return {"id": user_id}
+
+
+async def caller() -> None:
+    \"\"\"Schedule fetch_user.\"\"\"
+    task = asyncio.create_task(fetch_user(1))
+    await fetch_user(2)
+    await task
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"ASC102", "ASC105"})

    def test_async_def_without_await_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+async def not_really_async() -> int:
+    \"\"\"Return a constant.\"\"\"
+    return 42
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_awaited_generator_and_stub_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,15 @@
+import asyncio
+
+
+async def worker() -> None:
+    \"\"\"Work.\"\"\"
+    await asyncio.sleep(0)
+
+
+async def stream():
+    \"\"\"Yield values.\"\"\"
+    yield 1
+
+
+async def placeholder() -> None:
+    \"\"\"Do nothing yet.\"\"\"
+    ...
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "ASC103" for f in findings))

    def test_run_until_complete_in_async_def_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,14 @@
+import asyncio
+
+
+async def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    await asyncio.sleep(0)
+    return {"id": user_id}
+
+
+async def nested_loop() -> None:
+    \"\"\"Run through a loop.\"\"\"
+    await asyncio.sleep(0)
+    loop = asyncio.get_event_loop()
+    loop.run_until_complete(fetch_user(1))
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 14)
        # The inner fetch_user call is scheduled, not forgotten.
        self.assertFalse(any(f.rule == "ASC102" for f in findings))

    def test_bare_create_task_flagged_but_assigned_not(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,20 @@
+import asyncio
+
+
+async def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    await asyncio.sleep(0)
+    return {"id": user_id}
+
+
+async def fire_and_forget() -> None:
+    \"\"\"Start a task.\"\"\"
+    await asyncio.sleep(0)
+    asyncio.create_task(fetch_user(1))
+
+
+async def careful() -> None:
+    \"\"\"Keep the task.\"\"\"
+    await asyncio.sleep(0)
+    task = asyncio.create_task(fetch_user(2))
+    await task
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "ASC105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 13)

    def test_clean_async_code_no_async_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,13 @@
+import asyncio
+
+
+async def fetch_user(user_id: int) -> dict:
+    \"\"\"Fetch a user by id.\"\"\"
+    await asyncio.sleep(0)
+    return {"id": user_id}
+
+
+async def caller() -> None:
+    \"\"\"Call fetch_user properly.\"\"\"
+    user = await fetch_user(1)
+    task = asyncio.create_task(fetch_user(2))
+    await task
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"ASC101", "ASC102", "ASC103", "ASC104", "ASC105"}
        )


class TestIdiomRules(unittest.TestCase):
    def test_open_outside_with_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    handle = open(path)
+    return handle.readline()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IDM101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_open_inside_with_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    with open(path) as handle:
+        return handle.readline()
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IDM101" for f in findings))

    def test_type_comparison_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def is_text(value: object) -> bool:
+    \"\"\"Check the type.\"\"\"
+    return type(value) == str
+
+
+def is_number(value: object) -> bool:
+    \"\"\"Check the type.\"\"\"
+    return type(value) is int
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IDM102"]
        self.assertEqual(len(flagged), 2)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual([f.line for f in flagged], [3, 8])

    def test_isinstance_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def is_text(value: object) -> bool:
+    \"\"\"Check the type.\"\"\"
+    return isinstance(value, str)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IDM102" for f in findings))

    def test_len_compared_with_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,18 @@
+def is_empty(items: list[str]) -> bool:
+    \"\"\"Check emptiness.\"\"\"
+    return len(items) == 0
+
+
+def has_items(items: list[str]) -> bool:
+    \"\"\"Check fullness.\"\"\"
+    return len(items) != 0
+
+
+def any_left(items: list[str]) -> bool:
+    \"\"\"Check anything left.\"\"\"
+    return len(items) > 0
+
+
+def empty_reversed(items: list[str]) -> bool:
+    \"\"\"Check emptiness, reversed.\"\"\"
+    return 0 == len(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IDM103"]
        self.assertEqual(len(flagged), 4)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual([f.line for f in flagged], [3, 8, 13, 18])

    def test_truthiness_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def is_empty(items: list[str]) -> bool:
+    \"\"\"Check emptiness.\"\"\"
+    return not items
+
+
+def has_items(items: list[str]) -> bool:
+    \"\"\"Check fullness.\"\"\"
+    return bool(items)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IDM103" for f in findings))

    def test_percent_formatting_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str) -> str:
+    \"\"\"Greet someone.\"\"\"
+    return "Hello, %s!" % name
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IDM104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_fstring_and_format_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def greet(name: str) -> str:
+    \"\"\"Greet someone.\"\"\"
+    return f"Hello, {name}!"
+
+
+def greet2(name: str) -> str:
+    \"\"\"Greet someone.\"\"\"
+    return "Hello, {}!".format(name)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IDM104" for f in findings))

    def test_in_keys_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def has_key(mapping: dict[str, int], key: str) -> bool:
+    \"\"\"Check a key.\"\"\"
+    return key in mapping.keys()
+
+
+def lacks_key(mapping: dict[str, int], key: str) -> bool:
+    \"\"\"Check a key is missing.\"\"\"
+    return key not in mapping.keys()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "IDM105"]
        self.assertEqual(len(flagged), 2)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual([f.line for f in flagged], [3, 8])

    def test_in_dict_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def has_key(mapping: dict[str, int], key: str) -> bool:
+    \"\"\"Check a key.\"\"\"
+    return key in mapping
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "IDM105" for f in findings))

    def test_clean_idiomatic_code_no_idiom_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,23 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    with open(path) as handle:
+        return handle.readline()
+
+
+def is_text(value: object) -> bool:
+    \"\"\"Check the type.\"\"\"
+    return isinstance(value, str)
+
+
+def is_empty(items: list[str]) -> bool:
+    \"\"\"Check emptiness.\"\"\"
+    return not items
+
+
+def has_key(mapping: dict[str, int], key: str) -> bool:
+    \"\"\"Check a key.\"\"\"
+    return key in mapping
+
+
+def greet(name: str) -> str:
+    \"\"\"Greet someone.\"\"\"
+    return f"Hello, {name}!"
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"IDM101", "IDM102", "IDM103", "IDM104", "IDM105"}
        )


class TestLoggingRules(unittest.TestCase):
    def test_percent_format_in_logging_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def report_user(name: str) -> None:
+    \"\"\"Report a login, formatting eagerly.\"\"\"
+    logging.info("User %s logged in" % name)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_logging_with_args_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def report_user(name: str) -> None:
+    \"\"\"Report a login the lazy way.\"\"\"
+    logging.info("User %s logged in", name)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOG101" for f in findings))

    def test_fstring_in_logging_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def report_count(count: int) -> None:
+    \"\"\"Report a count, formatting eagerly.\"\"\"
+    logger.info(f"Processed {count} items")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_plain_string_in_logging_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def report_done() -> None:
+    \"\"\"Report completion.\"\"\"
+    logging.info("All done")
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(
            any(f.rule in ("LOG101", "LOG102", "LOG104") for f in findings)
        )

    def test_exception_outside_handler_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,1 @@
+logging.exception("Something failed")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_exception_inside_handler_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def handle_error() -> None:
+    \"\"\"Log an error inside a handler.\"\"\"
+    try:
+        risky()
+    except ValueError:
+        logging.exception("Something failed")
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOG103" for f in findings))

    def test_exception_in_nested_def_inside_handler_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def handle_error() -> None:
+    \"\"\"Define a logger inside a handler.\"\"\"
+    try:
+        risky()
+    except ValueError:
+        def log_later() -> None:
+            \"\"\"Log later, outside the handler.\"\"\"
+            logging.exception("Something failed")
+        log_later()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 8)

    def test_format_call_in_logging_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def report_status(status: str) -> None:
+    \"\"\"Report a status, formatting eagerly.\"\"\"
+    logging.info("Status: {}".format(status))
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_warn_deprecated_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def warn_user() -> None:
+    \"\"\"Warn the user, the deprecated way.\"\"\"
+    logging.warn("Heads up")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOG105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_warning_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def warn_user() -> None:
+    \"\"\"Warn the user, the current way.\"\"\"
+    logging.warning("Heads up")
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOG105" for f in findings))

    def test_clean_logging_code_no_logging_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,11 @@
+def report_user(name: str) -> None:
+    \"\"\"Report a login the lazy way.\"\"\"
+    logger.info("User %s logged in", name)
+
+
+def handle_error() -> None:
+    \"\"\"Log an error inside a handler.\"\"\"
+    try:
+        risky()
+    except ValueError:
+        logger.exception("Something failed")
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"LOG101", "LOG102", "LOG103", "LOG104", "LOG105"}
        )


class TestClassRules(unittest.TestCase):
    def test_data_only_class_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Config:
+    \"\"\"Settings, held as plain attributes.\"\"\"
+
+    host: str = "localhost"
+    port: int = 8080
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CLS101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_class_with_method_not_flagged_cls101(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+class Config:
+    \"\"\"Settings with a method.\"\"\"
+
+    host: str = "localhost"
+
+    def describe(self) -> str:
+        \"\"\"Describe the settings.\"\"\"
+        return self.host
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS101" for f in findings))

    def test_redundant_init_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Child(Base):
+    \"\"\"Child that adds nothing.\"\"\"
+
+    def __init__(self, name: str) -> None:
+        \"\"\"Pass everything through.\"\"\"
+        super().__init__(name)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CLS102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 4)

    def test_init_doing_real_work_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+class Child(Base):
+    \"\"\"Child that adds its own state.\"\"\"
+
+    def __init__(self, name: str) -> None:
+        \"\"\"Store the name, then pass it on.\"\"\"
+        self.name = name
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS102" for f in findings))

    def test_init_passing_subset_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Child(Base):
+    \"\"\"Child that keeps one argument back.\"\"\"
+
+    def __init__(self, name: str, extra: str) -> None:
+        \"\"\"Pass only the name through.\"\"\"
+        super().__init__(name)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS102" for f in findings))

    def test_method_not_using_self_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Helper:
+    \"\"\"Helper whose method ignores the instance.\"\"\"
+
+    def greet(self) -> str:
+        \"\"\"Return a greeting.\"\"\"
+        return "hello"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CLS103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 4)

    def test_method_using_self_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Helper:
+    \"\"\"Helper whose method uses the instance.\"\"\"
+
+    def greet(self) -> str:
+        \"\"\"Return a greeting for this helper.\"\"\"
+        return f"hello {self.name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS103" for f in findings))

    def test_method_with_zero_arg_super_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+class Child(Base):
+    \"\"\"Child that overrides describe.\"\"\"
+
+    def describe(self) -> str:
+        \"\"\"Describe via the parent.\"\"\"
+        return super().describe()
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS103" for f in findings))

    def test_staticmethod_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+class Helper:
+    \"\"\"Helper with a static method.\"\"\"
+
+    @staticmethod
+    def greet() -> str:
+        \"\"\"Return a greeting.\"\"\"
+        return "hello"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS103" for f in findings))

    def test_eq_without_hash_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+class Point:
+    \"\"\"A point with equality but no hash.\"\"\"
+
+    def __init__(self, x: int) -> None:
+        \"\"\"Store the coordinate.\"\"\"
+        self.x = x
+
+    def __eq__(self, other: object) -> bool:
+        \"\"\"Compare coordinates.\"\"\"
+        return isinstance(other, Point) and self.x == other.x
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CLS104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_eq_and_hash_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,13 @@
+class Point:
+    \"\"\"A point with equality and hash.\"\"\"
+
+    def __init__(self, x: int) -> None:
+        \"\"\"Store the coordinate.\"\"\"
+        self.x = x
+
+    def __eq__(self, other: object) -> bool:
+        \"\"\"Compare coordinates.\"\"\"
+        return isinstance(other, Point) and self.x == other.x
+
+    def __hash__(self) -> int:
+        \"\"\"Hash the coordinate.\"\"\"
+        return hash(self.x)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CLS104" for f in findings))

    def test_empty_class_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+class Placeholder:
+    \"\"\"A class left empty.\"\"\"
+
+    pass
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CLS105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_clean_class_no_class_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,17 @@
+class Widget:
+    \"\"\"A well-behaved class.\"\"\"
+
+    def __init__(self, label: str) -> None:
+        \"\"\"Store the label.\"\"\"
+        self.label = label
+
+    def describe(self) -> str:
+        \"\"\"Describe the widget.\"\"\"
+        return f"Widget: {self.label}"
+
+    def __eq__(self, other: object) -> bool:
+        \"\"\"Compare labels.\"\"\"
+        return isinstance(other, Widget) and self.label == other.label
+
+    def __hash__(self) -> int:
+        \"\"\"Hash the label.\"\"\"
+        return hash(self.label)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"CLS101", "CLS102", "CLS103", "CLS104", "CLS105"}
        )


class TestFunctionRules(unittest.TestCase):
    def test_inconsistent_return_fall_off_end_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def find_user(users: list[str], name: str) -> str | None:
+    \"\"\"Find a user by name, or return nothing.\"\"\"
+    for user in users:
+        if user == name:
+            return user
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_inconsistent_return_bare_return_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def check(value: int) -> str | None:
+    \"\"\"Return a label, or nothing at all.\"\"\"
+    if value > 0:
+        return "positive"
+    return
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_if_else_both_returning_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def pick(flag: bool) -> int:
+    \"\"\"Pick a number.\"\"\"
+    if flag:
+        return 1
+    else:
+        return 2
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN101" for f in findings))

    def test_single_return_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def add(a: int, b: int) -> int:
+    \"\"\"Add two numbers.\"\"\"
+    return a + b
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN101" for f in findings))

    def test_unused_parameter_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str, title: str) -> str:
+    \"\"\"Greet a user by name.\"\"\"
+    return f"Hello, {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 1)

    def test_all_parameters_used_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str, title: str) -> str:
+    \"\"\"Greet a user by name and title.\"\"\"
+    return f"Hello, {title} {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN102" for f in findings))

    def test_self_parameter_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(self) -> str:
+    \"\"\"Return a greeting.\"\"\"
+    return "hello"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN102" for f in findings))

    def test_parameter_used_in_nested_function_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def outer(label: str) -> str:
+    \"\"\"Return the label via a nested helper.\"\"\"
+    def inner() -> str:
+        \"\"\"Return the outer label.\"\"\"
+        return label
+    return inner()
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN102" for f in findings))
        self.assertFalse(any(f.rule == "FN104" for f in findings))

    def test_return_value_in_generator_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def stream_items(items: list[int]) -> Iterator[int]:
+    \"\"\"Yield each item, then report how many there were.\"\"\"
+    for item in items:
+        yield item
+    return len(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 5)

    def test_generator_bare_return_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def stream_items(items: list[int]) -> Iterator[int]:
+    \"\"\"Yield each item, then stop.\"\"\"
+    for item in items:
+        yield item
+    return
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN103" for f in findings))

    def test_dead_nested_function_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def process_order(total: float, discount: float) -> float:
+    \"\"\"Apply a discount to an order total.\"\"\"
+    def apply_tax(amount: float) -> float:
+        \"\"\"Add tax to an amount.\"\"\"
+        return amount * 1.2
+
+    return total - discount
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_called_nested_function_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def process_order(total: float, discount: float) -> float:
+    \"\"\"Apply a discount and tax to an order total.\"\"\"
+    def apply_tax(amount: float) -> float:
+        \"\"\"Add tax to an amount.\"\"\"
+        return amount * 1.2
+
+    return apply_tax(total - discount)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN104" for f in findings))

    def test_call_default_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def create_user(name: str, created_at: datetime = datetime.now()) -> str:
+    \"\"\"Create a user stamped with the creation time.\"\"\"
+    return f"{name} joined at {created_at}"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FN105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 1)

    def test_literal_default_not_flagged_fn105(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str, title: str = "Ms") -> str:
+    \"\"\"Greet a user by name and title.\"\"\"
+    return f"Hello, {title} {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FN105" for f in findings))

    def test_clean_function_no_function_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def total(items: list[int], tax: float) -> float:
+    \"\"\"Total a list of prices with tax.\"\"\"
+    subtotal = sum(items)
+    if tax <= 0:
+        return float(subtotal)
+    return float(subtotal) * (1 + tax)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"FN101", "FN102", "FN103", "FN104", "FN105"}
        )


class TestStringRules(unittest.TestCase):
    def test_fstring_without_placeholder_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def status_label() -> str:
+    \"\"\"Return the current status label.\"\"\"
+    return f"ready"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_fstring_with_placeholder_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str) -> str:
+    \"\"\"Greet a user by name.\"\"\"
+    return f"Hello, {name}"
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STR101" for f in findings))

    def test_empty_fstring_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def blank() -> str:
+    \"\"\"Return an empty string.\"\"\"
+    return f""
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_discarded_strip_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def clean_name(name: str) -> str:
+    \"\"\"Clean a display name.\"\"\"
+    name.strip()
+    return name
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_discarded_replace_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def fix_text(text: str) -> str:
+    \"\"\"Fix a piece of text.\"\"\"
+    text.replace("old", "new")
+    return text
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_assigned_strip_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def clean_name(name: str) -> str:
+    \"\"\"Clean a display name.\"\"\"
+    return name.strip()
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STR102" for f in findings))

    def test_str_of_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greeting_text() -> str:
+    \"\"\"Return a greeting.\"\"\"
+    return str("hello")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_str_of_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def as_text(value: int) -> str:
+    \"\"\"Return a value as text.\"\"\"
+    return str(value)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STR103" for f in findings))

    def test_literal_concatenation_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def welcome_message() -> str:
+    \"\"\"Return a welcome message.\"\"\"
+    return "Welcome, " + "friend"
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_literal_plus_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def greet(name: str) -> str:
+    \"\"\"Greet a user by name.\"\"\"
+    return "Hello, " + name
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STR104" for f in findings))

    def test_join_on_string_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def joined_letters() -> str:
+    \"\"\"Join letters with commas.\"\"\"
+    return ",".join("abc")
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "STR105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_join_on_list_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def joined_parts(parts: list[str]) -> str:
+    \"\"\"Join parts with commas.\"\"\"
+    return ",".join(parts)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "STR105" for f in findings))

    def test_clean_string_code_no_string_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def greet(name: str) -> str:
+    \"\"\"Greet a user by name.\"\"\"
+    cleaned = name.strip()
+    return f"Hello, {cleaned}"
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"STR101", "STR102", "STR103", "STR104", "STR105"}
        )


class TestReturnRules(unittest.TestCase):
    def test_sort_result_assigned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def sorted_items(items: list[int]) -> list[int]:
+    \"\"\"Return the items in sorted order.\"\"\"
+    result = items.sort()
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_reverse_result_returned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def reversed_items(items: list[int]) -> list[int]:
+    \"\"\"Return the items in reverse order.\"\"\"
+    return items.reverse()
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_sort_bare_statement_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def tidy(items: list[int]) -> list[int]:
+    \"\"\"Sort the items and return them.\"\"\"
+    items.sort()
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "RET101" for f in findings))

    def test_append_result_assigned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def with_extra(items: list[int], extra: int) -> list[int]:
+    \"\"\"Return the items with one extra value added.\"\"\"
+    result = items.append(extra)
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_extend_result_returned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def combined(items: list[int], more: list[int]) -> list[int]:
+    \"\"\"Return the items combined with more values.\"\"\"
+    return items.extend(more)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_append_bare_statement_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def with_extra(items: list[int], extra: int) -> list[int]:
+    \"\"\"Return the items with one extra value added.\"\"\"
+    items.append(extra)
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "RET102" for f in findings))

    def test_update_result_assigned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def merged(settings: dict[str, int], extra: dict[str, int]) -> dict[str, int]:
+    \"\"\"Return the settings merged with the extras.\"\"\"
+    result = settings.update(extra)
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_update_bare_statement_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def merged(settings: dict[str, int], extra: dict[str, int]) -> dict[str, int]:
+    \"\"\"Return the settings merged with the extras.\"\"\"
+    settings.update(extra)
+    return settings
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "RET103" for f in findings))

    def test_shuffle_result_assigned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+import random
+
+
+def shuffled(items: list[int]) -> list[int]:
+    \"\"\"Return the items in a random order.\"\"\"
+    result = random.shuffle(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 6)

    def test_shuffle_bare_statement_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+import random
+
+
+def shuffled(items: list[int]) -> list[int]:
+    \"\"\"Return the items in a random order.\"\"\"
+    random.shuffle(items)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "RET104" for f in findings))

    def test_add_result_assigned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def with_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Return the tags with one more tag added.\"\"\"
+    result = tags.add(tag)
+    return result
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_discard_result_returned_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def without_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Return the tags without one tag.\"\"\"
+    return tags.discard(tag)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "RET105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_clean_return_code_no_return_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def sorted_with_extra(items: list[int], extra: int) -> list[int]:
+    \"\"\"Return the sorted items with one extra value added.\"\"\"
+    items.append(extra)
+    items.sort()
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"RET101", "RET102", "RET103", "RET104", "RET105"}
        )


class TestDictRules(unittest.TestCase):
    def test_conditional_lookup_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    return settings[key] if key in settings else 0
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_conditional_lookup_mirrored_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    return 0 if key not in settings else settings[key]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_conditional_other_value_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return one when the key exists, or zero.\"\"\"
+    return 1 if key in settings else 0
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DCT101" for f in findings))

    def test_if_else_lookup_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    if key in settings:
+        value = settings[key]
+    else:
+        value = 0
+    return value
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_if_else_lookup_mirrored_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    if key not in settings:
+        value = 0
+    else:
+        value = settings[key]
+    return value
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_if_else_different_targets_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    value = 0
+    if key in settings:
+        value = settings[key]
+    else:
+        other = 0
+    return value
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DCT102" for f in findings))

    def test_insert_default_by_hand_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def ensure(counts: dict[str, int], key: str) -> int:
+    \"\"\"Return the count for the key, starting at zero.\"\"\"
+    if key not in counts:
+        counts[key] = 0
+    return counts[key]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_assign_other_key_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def ensure(counts: dict[str, int], key: str) -> int:
+    \"\"\"Return the count for the key, starting at zero.\"\"\"
+    if key not in counts:
+        counts["total"] = 0
+    return counts[key]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DCT103" for f in findings))

    def test_empty_dict_call_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty() -> dict[str, int]:
+    \"\"\"Return an empty settings dict.\"\"\"
+    settings = dict()
+    return settings
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_dict_call_with_arguments_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def copied(settings: dict[str, int]) -> dict[str, int]:
+    \"\"\"Return a copy of the settings.\"\"\"
+    first = dict(settings)
+    second = dict(timeout=30)
+    return first
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DCT104" for f in findings))

    def test_self_update_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def bump(counts: dict[str, int], key: str) -> int:
+    \"\"\"Add one to the count for the key and return it.\"\"\"
+    counts[key] = counts[key] + 1
+    return counts[key]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_self_update_multiply_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def double(counts: dict[str, int], key: str) -> int:
+    \"\"\"Double the count for the key and return it.\"\"\"
+    counts[key] = counts[key] * 2
+    return counts[key]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "DCT105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_augmented_update_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def bump(counts: dict[str, int], key: str) -> int:
+    \"\"\"Add one to the count for the key and return it.\"\"\"
+    counts[key] += 1
+    return counts[key]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "DCT105" for f in findings))

    def test_clean_dict_code_no_dict_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def setting(settings: dict[str, int], key: str) -> int:
+    \"\"\"Return the setting for the key, or zero.\"\"\"
+    return settings.get(key, 0)
+
+
+def ensure(counts: dict[str, int], key: str) -> int:
+    \"\"\"Return the count for the key, starting at zero.\"\"\"
+    return counts.setdefault(key, 0)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"DCT101", "DCT102", "DCT103", "DCT104", "DCT105"}
        )


class TestListRules(unittest.TestCase):
    def test_empty_list_call_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty_items() -> list[int]:
+    \"\"\"Return an empty list of items.\"\"\"
+    items = list()
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_list_call_with_argument_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def copied(items: list[int]) -> list[int]:
+    \"\"\"Return a copy of the items.\"\"\"
+    return list(items)
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST101" for f in findings))

    def test_identity_comprehension_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def copied(items: list[int]) -> list[int]:
+    \"\"\"Return a copy of the items.\"\"\"
+    return [item for item in items]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_transforming_comprehension_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def doubled(items: list[int]) -> list[int]:
+    \"\"\"Return every item doubled.\"\"\"
+    return [item * 2 for item in items]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST102" for f in findings))

    def test_filtered_comprehension_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def positives(items: list[int]) -> list[int]:
+    \"\"\"Return only the positive items.\"\"\"
+    return [item for item in items if item > 0]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST102" for f in findings))

    def test_rebuild_with_plus_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def with_extra(items: list[int], extra: int) -> list[int]:
+    \"\"\"Return the items with the extra value added.\"\"\"
+    items = items + [extra]
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_append_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def with_extra(items: list[int], extra: int) -> list[int]:
+    \"\"\"Return the items with the extra value added.\"\"\"
+    items.append(extra)
+    return items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST103" for f in findings))

    def test_sorted_first_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def smallest(items: list[int]) -> int:
+    \"\"\"Return the smallest item.\"\"\"
+    return sorted(items)[0]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_sorted_last_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def largest(items: list[int]) -> int:
+    \"\"\"Return the largest item.\"\"\"
+    return sorted(items)[-1]
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_sorted_middle_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def second(items: list[int]) -> int:
+    \"\"\"Return the second-smallest item.\"\"\"
+    return sorted(items)[1]
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST104" for f in findings))

    def test_count_greater_than_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def has_item(items: list[int], value: int) -> bool:
+    \"\"\"Return True when the value is in the items.\"\"\"
+    return items.count(value) > 0
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_count_equal_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def missing_item(items: list[int], value: int) -> bool:
+    \"\"\"Return True when the value is not in the items.\"\"\"
+    return items.count(value) == 0
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LST105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_membership_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def has_item(items: list[int], value: int) -> bool:
+    \"\"\"Return True when the value is in the items.\"\"\"
+    return value in items
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LST105" for f in findings))

    def test_clean_list_code_no_list_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def smallest(items: list[int]) -> int:
+    \"\"\"Return the smallest item.\"\"\"
+    return min(items)
+
+
+def copied(items: list[int]) -> list[int]:
+    \"\"\"Return a copy of the items.\"\"\"
+    return list(items)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"LST101", "LST102", "LST103", "LST104", "LST105"}
        )


class TestLoopRules(unittest.TestCase):
    def test_unused_loop_variable_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def count_items(items: list[int]) -> int:
+    \"\"\"Count the items.\"\"\"
+    total = 0
+    for item in items:
+        total += 1
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 4)

    def test_used_loop_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def total_items(items: list[int]) -> int:
+    \"\"\"Total the items.\"\"\"
+    total = 0
+    for item in items:
+        total += item
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP101" for f in findings))

    def test_underscore_loop_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def count_items(items: list[int]) -> int:
+    \"\"\"Count the items.\"\"\"
+    total = 0
+    for _ in items:
+        total += 1
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP101" for f in findings))

    def test_while_true_without_exit_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def spin(total: int) -> int:
+    \"\"\"Spin forever.\"\"\"
+    while True:
+        total += 1
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_while_true_with_break_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def drain(items: list[int]) -> int:
+    \"\"\"Drain the items.\"\"\"
+    total = 0
+    while True:
+        if not items:
+            break
+        total += items.pop()
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP102" for f in findings))

    def test_while_true_nested_break_still_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def spin(items: list[int]) -> int:
+    \"\"\"Spin with a nested break only.\"\"\"
+    total = 0
+    while True:
+        for item in items:
+            total += item
+            break
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_loop_else_without_break_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def total_with_bonus(items: list[int]) -> int:
+    \"\"\"Total the items with a bonus.\"\"\"
+    total = 0
+    for item in items:
+        total += item
+    else:
+        total += 100
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_loop_else_with_break_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def find_item(items: list[int], wanted: int) -> bool:
+    \"\"\"Return True when the wanted item is present.\"\"\"
+    for item in items:
+        if item == wanted:
+            break
+    else:
+        return False
+    return True
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP103" for f in findings))

    def test_range_indexing_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def first_three_total(items: list[int]) -> int:
+    \"\"\"Total the first three items.\"\"\"
+    total = 0
+    for i in range(3):
+        total += items[i]
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_range_with_step_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def every_second_total(items: list[int]) -> int:
+    \"\"\"Total every second item.\"\"\"
+    total = 0
+    for i in range(0, len(items), 2):
+        total += items[i]
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP104" for f in findings))

    def test_enumerate_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def weighted_total(items: list[int]) -> int:
+    \"\"\"Total the items weighted by position.\"\"\"
+    total = 0
+    for index, item in enumerate(items):
+        total += index * item
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP104" for f in findings))

    def test_pass_only_loop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def touch_items(items: list[int]) -> int:
+    \"\"\"Touch the items.\"\"\"
+    for _ in items:
+        pass
+    return len(items)
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "LOP105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_loop_with_real_body_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def total_items(items: list[int]) -> int:
+    \"\"\"Total the items.\"\"\"
+    total = 0
+    for item in items:
+        total += item
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "LOP105" for f in findings))

    def test_clean_loop_code_no_loop_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,13 @@
+def weighted_total(items: list[int]) -> int:
+    \"\"\"Total the items weighted by position.\"\"\"
+    total = 0
+    for index, item in enumerate(items):
+        total += index * item
+    return total
+
+
+def drain(items: list[int]) -> int:
+    \"\"\"Drain the items.\"\"\"
+    total = 0
+    while items:
+        total += items.pop()
+    return total
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"LOP101", "LOP102", "LOP103", "LOP104", "LOP105"}
        )


class TestSetRules(unittest.TestCase):
    def test_empty_list_set_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty_tags() -> set[str]:
+    \"\"\"Return an empty tag set.\"\"\"
+    tags = set([])
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_empty_tuple_set_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty_tags() -> set[str]:
+    \"\"\"Return an empty tag set.\"\"\"
+    tags = set(())
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_bare_set_call_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty_tags() -> set[str]:
+    \"\"\"Return an empty tag set.\"\"\"
+    tags = set()
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SET101" for f in findings))
        self.assertFalse(any(f.rule == "SET102" for f in findings))

    def test_set_from_list_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def default_tags() -> set[str]:
+    \"\"\"Return the default tags.\"\"\"
+    tags = set(["new", "hot"])
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_set_from_tuple_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def default_tags() -> set[str]:
+    \"\"\"Return the default tags.\"\"\"
+    tags = set(("new", "hot"))
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_set_from_variable_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def unique_tags(items: list[str]) -> set[str]:
+    \"\"\"Return the unique tags.\"\"\"
+    tags = set(items)
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SET102" for f in findings))

    def test_identity_set_comprehension_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def copy_tags(tags: set[str]) -> set[str]:
+    \"\"\"Copy the tags.\"\"\"
+    copied = {tag for tag in tags}
+    return copied
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_transformed_set_comprehension_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def upper_tags(tags: set[str]) -> set[str]:
+    \"\"\"Return the tags in upper case.\"\"\"
+    upper = {tag.upper() for tag in tags}
+    return upper
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SET103" for f in findings))

    def test_set_rebuild_with_bitor_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def add_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Add one tag.\"\"\"
+    tags = tags | {tag}
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_set_rebuild_with_union_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def merge_tags(tags: set[str], extra: set[str]) -> set[str]:
+    \"\"\"Merge the extra tags in.\"\"\"
+    tags = tags.union(extra)
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_set_in_place_update_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def add_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Add one tag.\"\"\"
+    tags.add(tag)
+    tags |= {"hot"}
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SET104" for f in findings))

    def test_guarded_remove_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def drop_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Drop one tag.\"\"\"
+    if tag in tags:
+        tags.remove(tag)
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "SET105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_discard_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def drop_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Drop one tag.\"\"\"
+    tags.discard(tag)
+    return tags
"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "SET105" for f in findings))

    def test_clean_set_code_no_set_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,13 @@
+def default_tags() -> set[str]:
+    \"\"\"Return the default tags.\"\"\"
+    tags = {"new", "hot"}
+    return tags
+
+
+def drop_tag(tags: set[str], tag: str) -> set[str]:
+    \"\"\"Drop one tag.\"\"\"
+    tags.discard(tag)
+    return tags
+
+
+def unique_tags(items: list[str]) -> set[str]:
+    \"\"\"Return the unique tags.\"\"\"
+    return set(items)
"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"SET101", "SET102", "SET103", "SET104", "SET105"}
        )


class TestComparisonRules(unittest.TestCase):
    def test_negated_equality_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_pending(status: str) -> bool:
+    \"\"\"Return True when the status is not done.\"\"\"
+    return not (status == "done")
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_negated_inequality_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_done(status: str) -> bool:
+    \"\"\"Return True when the status is done.\"\"\"
+    return not (status != "done")
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_negated_singleton_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_missing(value: int | None) -> bool:
+    \"\"\"Return True when the value is missing.\"\"\"
+    return not (value == None)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP101" for f in findings))

    def test_plain_equality_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_done(status: str) -> bool:
+    \"\"\"Return True when the status is done.\"\"\"
+    return status == "done"
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP101" for f in findings))

    def test_equality_or_chain_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_success(code: int) -> bool:
+    \"\"\"Return True for a success code.\"\"\"
+    return code == 200 or code == 201
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_equality_or_three_flagged_once(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_success(code: int) -> bool:
+    \"\"\"Return True for a success code.\"\"\"
+    return code == 200 or code == 201 or code == 204
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_equality_or_different_operand_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def either_success(first: int, second: int) -> bool:
+    \"\"\"Return True when either code is a success code.\"\"\"
+    return first == 200 or second == 201
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP102" for f in findings))

    def test_inequality_and_chain_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_not_success(code: int) -> bool:
+    \"\"\"Return True when the code is not a success code.\"\"\"
+    return code != 200 and code != 201
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_inequality_or_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_not_success(code: int) -> bool:
+    \"\"\"Return True when the code is not a success code.\"\"\"
+    return code != 200 or code != 201
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP103" for f in findings))
        self.assertFalse(any(f.rule == "CMP102" for f in findings))

    def test_chained_less_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def in_range(value: int, low: int, high: int) -> bool:
+    \"\"\"Return True when the value sits inside the range.\"\"\"
+    return low < value and value < high
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_chained_greater_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def in_range(value: int, low: int, high: int) -> bool:
+    \"\"\"Return True when the value sits inside the range.\"\"\"
+    return high > value and value > low
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_unrelated_and_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def both_ordered(first: int, second: int, third: int, fourth: int) -> bool:
+    \"\"\"Return True when both pairs are ordered.\"\"\"
+    return first < second and third < fourth
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP104" for f in findings))

    def test_impossible_double_equality_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_both(code: int) -> bool:
+    \"\"\"Return True when the code is two codes at once.\"\"\"
+    return code == 200 and code == 404
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CMP105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_same_constant_twice_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_success(code: int) -> bool:
+    \"\"\"Return True for a success code.\"\"\"
+    return code == 200 and code == 200
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CMP105" for f in findings))

    def test_clean_comparison_code_no_comparison_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,16 @@
+def is_success(code: int) -> bool:
+    \"\"\"Return True for a success code.\"\"\"
+    return code in (200, 201)
+
+
+def in_range(value: int, low: int, high: int) -> bool:
+    \"\"\"Return True when the value sits inside the range.\"\"\"
+    return low < value < high
+
+
+def is_done(status: str) -> bool:
+    \"\"\"Return True when the status is done.\"\"\"
+    return status == "done"
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"CMP101", "CMP102", "CMP103", "CMP104", "CMP105"}
        )


class TestConditionalRules(unittest.TestCase):
    def test_same_value_ternary_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pick(value: int, ready: bool) -> int:
+    \"\"\"Return the value either way.\"\"\"
+    return value if ready else value
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_different_value_ternary_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pick(value: int, fallback: int, ready: bool) -> int:
+    \"\"\"Return the value when ready, else the fallback.\"\"\"
+    return value if ready else fallback
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CND101" for f in findings))

    def test_return_true_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def is_ready(ready: bool) -> bool:
+    \"\"\"Return True when ready.\"\"\"
+    if ready:
+        return True
+    else:
+        return False
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_return_false_true_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def is_waiting(ready: bool) -> bool:
+    \"\"\"Return True while waiting.\"\"\"
+    if ready:
+        return False
+    else:
+        return True
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_return_values_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,7 @@
+def label(ready: bool) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    if ready:
+        return "yes"
+    else:
+        return "no"
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CND102" for f in findings))

    def test_assign_true_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def is_ready(ready: bool) -> bool:
+    \"\"\"Return True when ready.\"\"\"
+    if ready:
+        flag = True
+    else:
+        flag = False
+    return flag
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_assign_different_names_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def pair(ready: bool) -> tuple[bool, bool]:
+    \"\"\"Return the pair of flags for the state.\"\"\"
+    if ready:
+        first = True
+    else:
+        second = False
+    return first, second
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "CND103" for f in findings))

    def test_empty_else_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def label(ready: bool) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    result = "no"
+    if ready:
+        result = "yes"
+    else:
+        pass
+    return result
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_empty_if_branch_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def label(ready: bool) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    result = "no"
+    if ready:
+        pass
+    else:
+        result = "yes"
+    return result
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "CND105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_elif_chain_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,11 @@
+def label(state: str) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    result = "unknown"
+    if state == "ready":
+        result = "yes"
+    elif state == "waiting":
+        result = "later"
+    else:
+        pass
+    return result
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"CND102", "CND103", "CND104", "CND105"})

    def test_plain_if_else_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,8 @@
+def label(ready: bool) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    if ready:
+        result = "yes"
+    else:
+        result = "no"
+    return result
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(rules & {"CND102", "CND103", "CND104", "CND105"})

    def test_clean_conditional_code_no_conditional_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,16 @@
+def pick(value: int, fallback: int, ready: bool) -> int:
+    \"\"\"Return the value when ready, else the fallback.\"\"\"
+    return value if ready else fallback
+
+
+def label(ready: bool) -> str:
+    \"\"\"Return the label for the state.\"\"\"
+    if ready:
+        return "yes"
+    return "no"
+
+
+def is_ready(ready: bool) -> bool:
+    \"\"\"Return True when ready.\"\"\"
+    return ready
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"CND101", "CND102", "CND103", "CND104", "CND105"}
        )


class TestNumberRules(unittest.TestCase):
    def test_add_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def add_zero(value: int) -> int:
+    \"\"\"Return the value plus nothing.\"\"\"
+    return value + 0
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_zero_plus_value_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def add_zero(value: int) -> int:
+    \"\"\"Return nothing plus the value.\"\"\"
+    return 0 + value
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_multiply_one_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def scale(value: int) -> int:
+    \"\"\"Return the value scaled by one.\"\"\"
+    return value * 1
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_divide_one_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def halve(value: float) -> float:
+    \"\"\"Return the value divided by one.\"\"\"
+    return value / 1
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_real_arithmetic_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def bump(value: int) -> int:
+    \"\"\"Return the value bumped and scaled.\"\"\"
+    return (value + 2) * 3
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NUM101" for f in findings))

    def test_constant_folding_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def one() -> int:
+    \"\"\"Return one.\"\"\"
+    return 1 + 0
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NUM101" for f in findings))

    def test_multiply_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def scale_to_zero(value: int) -> int:
+    \"\"\"Return the value scaled away.\"\"\"
+    return value * 0
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_unary_plus_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def plus_value(value: int) -> int:
+    \"\"\"Return the value with a unary plus.\"\"\"
+    return +value
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_unary_minus_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def negate(value: int) -> int:
+    \"\"\"Return the negated value.\"\"\"
+    return -value
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NUM103" for f in findings))

    def test_abs_gte_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def never_negative(value: int) -> bool:
+    \"\"\"Return True when the absolute value is not negative.\"\"\"
+    return abs(value) >= 0
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_abs_lt_zero_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_negative_abs(value: int) -> bool:
+    \"\"\"Return True when the absolute value is negative.\"\"\"
+    return abs(value) < 0
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_abs_gt_zero_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_nonzero(value: int) -> bool:
+    \"\"\"Return True when the value is not zero.\"\"\"
+    return abs(value) > 0
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NUM104" for f in findings))

    def test_float_equality_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_tenth(value: float) -> bool:
+    \"\"\"Return True when the value is exactly one tenth.\"\"\"
+    return value == 0.1
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "NUM105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_int_equality_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_one(value: int) -> bool:
+    \"\"\"Return True when the value is one.\"\"\"
+    return value == 1
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "NUM105" for f in findings))

    def test_clean_code_no_number_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def add(a: int, b: int) -> int:
+    \"\"\"Add two numbers.\"\"\"
+    return a + b
+
+
+def is_positive(value: int) -> bool:
+    \"\"\"Return True when the value is positive.\"\"\"
+    return value > 0
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"NUM101", "NUM102", "NUM103", "NUM104", "NUM105"}
        )


class TestBooleanRules(unittest.TestCase):
    def test_is_true_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_ready(value: bool) -> bool:
+    \"\"\"Return True when the value is exactly True.\"\"\"
+    return value is True
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_is_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_off(value: bool) -> bool:
+    \"\"\"Return True when the value is exactly False.\"\"\"
+    return value is False
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_is_not_true_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_not_ready(value: bool) -> bool:
+    \"\"\"Return True when the value is not exactly True.\"\"\"
+    return value is not True
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_is_none_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def is_missing(value: object) -> bool:
+    \"\"\"Return True when the value is None.\"\"\"
+    return value is None
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BOL101" for f in findings))

    def test_bool_call_in_if_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def label(value: bool) -> str:
+    \"\"\"Return a label for the value.\"\"\"
+    if bool(value):
+        return "yes"
+    return "no"
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_bool_call_in_return_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def as_bool(value: object) -> bool:
+    \"\"\"Return the value as a real boolean.\"\"\"
+    return bool(value)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BOL102" for f in findings))

    def test_double_negation_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def truthy(value: object) -> bool:
+    \"\"\"Return the value double-negated.\"\"\"
+    return not not value
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_single_negation_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def falsy(value: object) -> bool:
+    \"\"\"Return the negated value.\"\"\"
+    return not value
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "BOL103" for f in findings))

    def test_and_true_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def both(value: bool) -> bool:
+    \"\"\"Return the value anded with True.\"\"\"
+    return value and True
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_or_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def either(value: bool) -> bool:
+    \"\"\"Return the value ored with False.\"\"\"
+    return value or False
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_or_true_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def always(value: bool) -> bool:
+    \"\"\"Return the value ored with True.\"\"\"
+    return value or True
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_and_false_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def never(value: bool) -> bool:
+    \"\"\"Return the value anded with False.\"\"\"
+    return value and False
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "BOL105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_real_and_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def both(first: bool, second: bool) -> bool:
+    \"\"\"Return True when both values are true.\"\"\"
+    return first and second
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(
            any(f.rule in {"BOL104", "BOL105"} for f in findings)
        )

    def test_clean_code_no_boolean_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def both(first: bool, second: bool) -> bool:
+    \"\"\"Return True when both values are true.\"\"\"
+    return first and second
+
+
+def negated(value: bool) -> bool:
+    \"\"\"Return the negated value.\"\"\"
+    return not value
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"BOL101", "BOL102", "BOL103", "BOL104", "BOL105"}
        )


class TestTupleRules(unittest.TestCase):
    def test_empty_tuple_call_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def empty() -> tuple:
+    \"\"\"Return an empty tuple.\"\"\"
+    return tuple()
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_tuple_of_iterable_not_flagged_as_empty(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def frozen(items: list) -> tuple:
+    \"\"\"Return the items as a tuple.\"\"\"
+    return tuple(items)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP101" for f in findings))

    def test_tuple_of_list_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pair() -> tuple:
+    \"\"\"Return a pair.\"\"\"
+    return tuple([1, 2])
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_tuple_of_tuple_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pair() -> tuple:
+    \"\"\"Return a pair.\"\"\"
+    return tuple((1, 2))
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_tuple_of_name_not_flagged_as_literal(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def frozen(items: list) -> tuple:
+    \"\"\"Return the items as a tuple.\"\"\"
+    return tuple(items)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP102" for f in findings))

    def test_identity_generator_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def frozen(items: list) -> tuple:
+    \"\"\"Return a tuple copy of the items.\"\"\"
+    return tuple(item for item in items)
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_transforming_generator_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def doubled(items: list) -> tuple:
+    \"\"\"Return each item doubled, as a tuple.\"\"\"
+    return tuple(item * 2 for item in items)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP103" for f in findings))

    def test_filtered_generator_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def present(items: list) -> tuple:
+    \"\"\"Return the truthy items as a tuple.\"\"\"
+    return tuple(item for item in items if item)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP103" for f in findings))

    def test_rebuild_with_tuple_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def extend(items: tuple, extra: object) -> tuple:
+    \"\"\"Return the items with one extra element.\"\"\"
+    items = items + (extra,)
+    return items
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_augmented_add_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,5 @@
+def extend(items: tuple, extra: object) -> tuple:
+    \"\"\"Return the items with one extra element.\"\"\"
+    items += (extra,)
+    return items
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP104" for f in findings))

    def test_concat_of_other_name_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def joined(first: tuple, second: tuple) -> tuple:
+    \"\"\"Return the two tuples joined.\"\"\"
+    return first + second
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP104" for f in findings))

    def test_constant_index_into_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def middle(first: int, second: int, third: int) -> int:
+    \"\"\"Return the middle value.\"\"\"
+    return (first, second, third)[1]
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_negative_index_into_literal_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def last(first: int, second: int) -> int:
+    \"\"\"Return the last value.\"\"\"
+    return (first, second)[-1]
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "TUP105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_out_of_range_index_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pick(first: int, second: int) -> int:
+    \"\"\"Return a value past the end.\"\"\"
+    return (first, second)[5]
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP105" for f in findings))

    def test_variable_index_into_name_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def pick(items: tuple, index: int) -> object:
+    \"\"\"Return the item at the index.\"\"\"
+    return items[index]
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "TUP105" for f in findings))

    def test_clean_code_no_tuple_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,9 @@
+def frozen(items: list) -> tuple:
+    \"\"\"Return the items as a tuple.\"\"\"
+    return tuple(items)
+
+
+def pair(first: int, second: int) -> tuple:
+    \"\"\"Return the two values as a pair.\"\"\"
+    return (first, second)
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"TUP101", "TUP102", "TUP103", "TUP104", "TUP105"}
        )


class TestFileRules(unittest.TestCase):
    def test_open_without_encoding_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    with open(path) as handle:
+        return handle.read()
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO101"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_open_with_encoding_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    with open(path, encoding="utf-8") as handle:
+        return handle.read()
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO101" for f in findings))

    def test_open_binary_mode_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str) -> bytes:
+    \"\"\"Read a binary file.\"\"\"
+    with open(path, "rb") as handle:
+        return handle.read()
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO101" for f in findings))

    def test_open_mode_keyword_binary_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def write(path: str, data: bytes) -> None:
+    \"\"\"Write a binary file.\"\"\"
+    with open(path, mode="wb") as handle:
+        handle.write(data)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO101" for f in findings))

    def test_open_variable_mode_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,4 @@
+def read(path: str, mode: str) -> str:
+    \"\"\"Read a file in the given mode.\"\"\"
+    with open(path, mode) as handle:
+        return handle.read()
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO101" for f in findings))

    def test_explicit_close_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def close_file(handle) -> None:
+    \"\"\"Close a file handle.\"\"\"
+    handle.close()
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO102"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_close_with_arguments_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def close_connection(connection) -> None:
+    \"\"\"Close a connection gracefully.\"\"\"
+    connection.close(True)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO102" for f in findings))

    def test_read_splitlines_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def lines(handle) -> list:
+    \"\"\"Split file text into lines.\"\"\"
+    return handle.read().splitlines()
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_read_split_newline_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def lines(handle) -> list:
+    \"\"\"Split file text into lines.\"\"\"
+    return handle.read().split("\\n")
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO103"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_read_split_other_separator_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def fields(handle) -> list:
+    \"\"\"Split file text into fields.\"\"\"
+    return handle.read().split(",")
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO103" for f in findings))

    def test_splitlines_without_read_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def lines(text: str) -> list:
+    \"\"\"Split text into lines.\"\"\"
+    return text.splitlines()
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO103" for f in findings))

    def test_readlines_loop_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,6 @@
+def count_lines(handle) -> int:
+    \"\"\"Count the lines in a file.\"\"\"
+    total = 0
+    for line in handle.readlines():
+        total += len(line)
+    return total
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO104"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_readlines_assigned_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def lines(handle) -> list:
+    \"\"\"Read all lines into a list.\"\"\"
+    return handle.readlines()
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO104" for f in findings))

    def test_json_loads_read_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def load_data(handle) -> dict:
+    \"\"\"Parse JSON from a file.\"\"\"
+    return json.loads(handle.read())
+"""
        findings = review_files(parse_unified_diff(diff))
        flagged = [f for f in findings if f.rule == "FIO105"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_json_loads_text_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def load_data(text: str) -> dict:
+    \"\"\"Parse JSON from text.\"\"\"
+    return json.loads(text)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO105" for f in findings))

    def test_json_load_not_flagged(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+def load_data(handle) -> dict:
+    \"\"\"Parse JSON from a file.\"\"\"
+    return json.load(handle)
+"""
        findings = review_files(parse_unified_diff(diff))
        self.assertFalse(any(f.rule == "FIO105" for f in findings))

    def test_clean_code_no_file_findings(self):
        diff = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,12 @@
+def read(path: str) -> str:
+    \"\"\"Read a file.\"\"\"
+    with open(path, encoding="utf-8") as handle:
+        return handle.read()
+
+
+def count_lines(path: str) -> int:
+    \"\"\"Count the lines in a file.\"\"\"
+    total = 0
+    with open(path, encoding="utf-8") as handle:
+        for line in handle:
+            total += len(line)
+    return total
+"""
        findings = review_files(parse_unified_diff(diff))
        rules = {f.rule for f in findings}
        self.assertFalse(
            rules & {"FIO101", "FIO102", "FIO103", "FIO104", "FIO105"}
        )


class TestExceptionRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_generic_exception_call_flagged(self):
        body = """
def require(name: str) -> str:
    \"\"\"Require a name.\"\"\"
    if not name:
        raise Exception("name is required")
    return name
"""
        flagged = self._flagged(body, "EXC101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 4)

    def test_generic_exception_bare_flagged(self):
        flagged = self._flagged("raise Exception\n", "EXC101")
        self.assertEqual(len(flagged), 1)

    def test_specific_exception_not_flagged(self):
        body = """
def require(name: str) -> str:
    \"\"\"Require a name.\"\"\"
    if not name:
        raise ValueError("name is required")
    return name
"""
        self.assertEqual(self._flagged(body, "EXC101"), [])

    def test_redundant_reraise_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        raise
"""
        flagged = self._flagged(body, "EXC102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_reraise_with_finally_not_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        raise
    finally:
        cleanup()
"""
        self.assertEqual(self._flagged(body, "EXC102"), [])

    def test_handler_that_handles_not_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        return 0
"""
        self.assertEqual(self._flagged(body, "EXC102"), [])

    def test_return_in_finally_flagged(self):
        body = """
def run() -> str:
    \"\"\"Run the job.\"\"\"
    try:
        return "work"
    finally:
        return "cleanup"
"""
        flagged = self._flagged(body, "EXC103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 6)

    def test_break_in_finally_flagged(self):
        body = """
def run(items: list) -> None:
    \"\"\"Run over items.\"\"\"
    for item in items:
        try:
            process(item)
        finally:
            break
"""
        self.assertEqual(len(self._flagged(body, "EXC103")), 1)

    def test_cleanup_in_finally_not_flagged(self):
        body = """
def run() -> str:
    \"\"\"Run the job.\"\"\"
    try:
        return "work"
    finally:
        cleanup()
"""
        self.assertEqual(self._flagged(body, "EXC103"), [])

    def test_break_in_loop_inside_finally_not_flagged(self):
        body = """
def run() -> None:
    \"\"\"Run the job.\"\"\"
    try:
        work()
    finally:
        for item in items:
            break
"""
        self.assertEqual(self._flagged(body, "EXC103"), [])

    def test_raise_not_implemented_flagged(self):
        body = """
def render() -> str:
    \"\"\"Render the page.\"\"\"
    raise NotImplemented
"""
        flagged = self._flagged(body, "EXC104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "error")

    def test_raise_not_implemented_call_flagged(self):
        flagged = self._flagged("raise NotImplemented()\n", "EXC104")
        self.assertEqual(len(flagged), 1)

    def test_raise_not_implemented_error_not_flagged(self):
        body = """
def render() -> str:
    \"\"\"Render the page.\"\"\"
    raise NotImplementedError
"""
        self.assertEqual(self._flagged(body, "EXC104"), [])

    def test_duplicate_handler_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        return 0
    except ValueError:
        return -1
"""
        flagged = self._flagged(body, "EXC105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 7)

    def test_duplicate_inside_tuple_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except (ValueError, TypeError):
        return 0
    except TypeError:
        return -1
"""
        self.assertEqual(len(self._flagged(body, "EXC105")), 1)

    def test_distinct_handlers_not_flagged(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        return 0
    except TypeError:
        return -1
"""
        self.assertEqual(self._flagged(body, "EXC105"), [])

    def test_clean_code_no_exception_findings(self):
        body = """
def parse(text: str) -> int:
    \"\"\"Parse an integer.\"\"\"
    try:
        return int(text)
    except ValueError:
        return 0
"""
        for rule in ("EXC101", "EXC102", "EXC103", "EXC104", "EXC105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestContextManagerRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_empty_with_flagged(self):
        body = """
def hold(lock: object) -> None:
    \"\"\"Hold a lock.\"\"\"
    with lock:
        pass
"""
        flagged = self._flagged(body, "CM101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 3)

    def test_with_with_work_not_flagged(self):
        body = """
def hold(lock: object) -> None:
    \"\"\"Hold and work.\"\"\"
    with lock:
        work()
"""
        self.assertEqual(self._flagged(body, "CM101"), [])

    def test_unused_open_handle_flagged(self):
        body = """
def read(path: str) -> str:
    \"\"\"Open and ignore.\"\"\"
    with open(path, encoding="utf-8") as handle:
        return "opened"
"""
        flagged = self._flagged(body, "CM102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_used_open_handle_not_flagged(self):
        body = """
def read(path: str) -> str:
    \"\"\"Read a file.\"\"\"
    with open(path, encoding="utf-8") as handle:
        return handle.read()
"""
        self.assertEqual(self._flagged(body, "CM102"), [])

    def test_open_without_binding_not_flagged(self):
        body = """
def touch(path: str) -> None:
    \"\"\"Open and close.\"\"\"
    with open(path, encoding="utf-8"):
        work()
"""
        self.assertEqual(self._flagged(body, "CM102"), [])

    def test_nested_with_flagged(self):
        body = """
def read_both(first: str, second: str) -> str:
    \"\"\"Read both.\"\"\"
    with open(first, encoding="utf-8") as one:
        with open(second, encoding="utf-8") as two:
            return one.read() + two.read()
"""
        flagged = self._flagged(body, "CM103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_single_with_two_items_not_flagged(self):
        body = """
def read_merged(first: str, second: str) -> str:
    \"\"\"Read merged.\"\"\"
    with open(first, encoding="utf-8") as one, open(second, encoding="utf-8") as two:
        return one.read() + two.read()
"""
        self.assertEqual(self._flagged(body, "CM103"), [])

    def test_enter_called_directly_flagged(self):
        body = """
def enter(lock: object) -> None:
    \"\"\"Enter by hand.\"\"\"
    lock.__enter__()
"""
        flagged = self._flagged(body, "CM104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_exit_called_directly_flagged(self):
        body = """
def leave(lock: object) -> None:
    \"\"\"Leave by hand.\"\"\"
    lock.__exit__(None, None, None)
"""
        flagged = self._flagged(body, "CM104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 3)

    def test_with_statement_not_flagged(self):
        body = """
def hold(lock: object) -> None:
    \"\"\"Hold and work.\"\"\"
    with lock:
        work()
"""
        self.assertEqual(self._flagged(body, "CM104"), [])

    def test_open_inside_loop_flagged(self):
        body = """
def read_many(paths: list) -> list:
    \"\"\"Read many.\"\"\"
    rows = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            rows.append(handle.read())
    return rows
"""
        flagged = self._flagged(body, "CM105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 5)

    def test_open_outside_loop_not_flagged(self):
        body = """
def read(path: str) -> str:
    \"\"\"Read a file.\"\"\"
    with open(path, encoding="utf-8") as handle:
        return handle.read()
"""
        self.assertEqual(self._flagged(body, "CM105"), [])

    def test_open_inside_loop_in_if_flagged(self):
        body = """
def read_many(paths: list) -> list:
    \"\"\"Read when asked.\"\"\"
    rows = []
    for path in paths:
        if path:
            with open(path, encoding="utf-8") as handle:
                rows.append(handle.read())
    return rows
"""
        flagged = self._flagged(body, "CM105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 6)

    def test_open_in_nested_function_in_loop_not_flagged(self):
        body = """
def read_many(paths: list) -> list:
    \"\"\"Define a helper in a loop.\"\"\"
    rows = []
    for path in paths:
        def helper() -> str:
            with open(path, encoding="utf-8") as handle:
                return handle.read()
        rows.append(helper())
    return rows
"""
        self.assertEqual(self._flagged(body, "CM105"), [])

    def test_nested_loops_flagged_once(self):
        body = """
def read_all(groups: list) -> list:
    \"\"\"Read all.\"\"\"
    rows = []
    for group in groups:
        for path in group:
            with open(path, encoding="utf-8") as handle:
                rows.append(handle.read())
    return rows
"""
        flagged = self._flagged(body, "CM105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 6)

    def test_non_open_manager_in_loop_not_flagged(self):
        body = """
def hold_all(locks: list) -> None:
    \"\"\"Hold each lock.\"\"\"
    for lock in locks:
        with lock:
            work()
"""
        self.assertEqual(self._flagged(body, "CM105"), [])

    def test_clean_code_no_context_findings(self):
        body = """
def read_merged(first: str, second: str) -> str:
    \"\"\"Read merged.\"\"\"
    with open(first, encoding="utf-8") as one, open(second, encoding="utf-8") as two:
        return one.read() + two.read()
"""
        for rule in ("CM101", "CM102", "CM103", "CM104", "CM105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestDecoratorRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_duplicate_decorator_flagged(self):
        body = """
@trace
@trace
def run_job(name: str) -> str:
    \"\"\"Run a job.\"\"\"
    return name
"""
        flagged = self._flagged(body, "DEC101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")
        self.assertEqual(flagged[0].line, 2)

    def test_distinct_decorators_not_flagged(self):
        body = """
@trace
@retry
def run_job(name: str) -> str:
    \"\"\"Run a job.\"\"\"
    return name
"""
        self.assertEqual(self._flagged(body, "DEC101"), [])

    def test_decorator_call_and_bare_form_not_duplicate(self):
        body = """
@trace
@trace()
def run_job(name: str) -> str:
    \"\"\"Run a job.\"\"\"
    return name
"""
        self.assertEqual(self._flagged(body, "DEC101"), [])

    def test_duplicate_decorator_on_class_flagged(self):
        body = """
@register
@register
class Widget:
    \"\"\"A widget.\"\"\"
"""
        flagged = self._flagged(body, "DEC101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 2)

    def test_property_with_extra_parameter_flagged(self):
        body = """
class Invoice:
    \"\"\"An invoice.\"\"\"

    @property
    def total(self, tax: float) -> float:
        \"\"\"Total with tax.\"\"\"
        return self.base + tax
"""
        flagged = self._flagged(body, "DEC102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 5)

    def test_plain_property_not_flagged(self):
        body = """
class Invoice:
    \"\"\"An invoice.\"\"\"

    @property
    def total(self) -> float:
        \"\"\"Total.\"\"\"
        return self.base
"""
        self.assertEqual(self._flagged(body, "DEC102"), [])

    def test_property_setter_not_flagged(self):
        body = """
class Invoice:
    \"\"\"An invoice.\"\"\"

    @total.setter
    def total(self, value: float) -> None:
        \"\"\"Set the total.\"\"\"
        self.base = value
"""
        self.assertEqual(self._flagged(body, "DEC102"), [])

    def test_property_with_varargs_flagged(self):
        body = """
class Invoice:
    \"\"\"An invoice.\"\"\"

    @property
    def total(self, *extras: float) -> float:
        \"\"\"Total.\"\"\"
        return self.base + sum(extras)
"""
        self.assertEqual(len(self._flagged(body, "DEC102")), 1)

    def test_static_and_class_method_flagged(self):
        body = """
class Factory:
    \"\"\"A factory.\"\"\"

    @staticmethod
    @classmethod
    def make(cls: type) -> type:
        \"\"\"Make one.\"\"\"
        return cls
"""
        flagged = self._flagged(body, "DEC103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 6)

    def test_class_method_alone_not_flagged(self):
        body = """
class Factory:
    \"\"\"A factory.\"\"\"

    @classmethod
    def make(cls: type) -> type:
        \"\"\"Make one.\"\"\"
        return cls
"""
        self.assertEqual(self._flagged(body, "DEC103"), [])

    def test_property_with_staticmethod_flagged(self):
        body = """
class Settings:
    \"\"\"Settings.\"\"\"

    @property
    @staticmethod
    def label() -> str:
        \"\"\"The label.\"\"\"
        return "settings"
"""
        flagged = self._flagged(body, "DEC104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 6)

    def test_property_with_classmethod_flagged(self):
        body = """
class Settings:
    \"\"\"Settings.\"\"\"

    @classmethod
    @property
    def label(cls: type) -> str:
        \"\"\"The label.\"\"\"
        return cls.__name__
"""
        self.assertEqual(len(self._flagged(body, "DEC104")), 1)

    def test_dataclass_on_function_flagged(self):
        body = """
@dataclass
def build(name: str) -> str:
    \"\"\"Build a name.\"\"\"
    return name
"""
        flagged = self._flagged(body, "DEC105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].line, 2)

    def test_dataclass_call_on_function_flagged(self):
        body = """
@dataclasses.dataclass(frozen=True)
def build(name: str) -> str:
    \"\"\"Build a name.\"\"\"
    return name
"""
        self.assertEqual(len(self._flagged(body, "DEC105")), 1)

    def test_dataclass_on_class_not_flagged(self):
        body = """
@dataclass
class Point:
    \"\"\"A point.\"\"\"

    x: int = 0
"""
        self.assertEqual(self._flagged(body, "DEC105"), [])

    def test_clean_code_no_decorator_findings(self):
        body = """
@trace
def run_job(name: str) -> str:
    \"\"\"Run a job.\"\"\"
    return name
"""
        for rule in ("DEC101", "DEC102", "DEC103", "DEC104", "DEC105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestGeneratorRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_for_yield_loop_flagged(self):
        body = """
def stream(items):
    for item in items:
        yield item
"""
        flagged = self._flagged(body, "GEN101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_yield_from_not_flagged(self):
        body = """
def stream(items):
    yield from items
"""
        self.assertEqual(self._flagged(body, "GEN101"), [])

    def test_yield_transformed_value_not_flagged(self):
        body = """
def stream(items):
    for item in items:
        yield item.upper()
"""
        self.assertEqual(self._flagged(body, "GEN101"), [])

    def test_for_yield_with_extra_statement_not_flagged(self):
        body = """
def stream(items):
    for item in items:
        print(item)
        yield item
"""
        self.assertEqual(self._flagged(body, "GEN101"), [])

    def test_for_yield_in_async_def_not_flagged(self):
        body = """
async def stream(items):
    for item in items:
        yield item
"""
        self.assertEqual(self._flagged(body, "GEN101"), [])

    def test_yield_from_identity_generator_flagged(self):
        body = """
def stream(items):
    yield from (item for item in items)
"""
        flagged = self._flagged(body, "GEN102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_yield_from_transformed_generator_not_flagged(self):
        body = """
def stream(items):
    yield from (item.upper() for item in items)
"""
        self.assertEqual(self._flagged(body, "GEN102"), [])

    def test_yield_from_filtered_generator_not_flagged(self):
        body = """
def stream(items):
    yield from (item for item in items if item)
"""
        self.assertEqual(self._flagged(body, "GEN102"), [])

    def test_next_without_default_flagged(self):
        body = """
def first(iterator):
    return next(iterator)
"""
        flagged = self._flagged(body, "GEN103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_next_with_default_not_flagged(self):
        body = """
def first(iterator):
    return next(iterator, None)
"""
        self.assertEqual(self._flagged(body, "GEN103"), [])

    def test_sum_over_list_comprehension_flagged(self):
        body = """
def total(prices):
    return sum([price * 2 for price in prices])
"""
        flagged = self._flagged(body, "GEN104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_any_over_list_comprehension_flagged(self):
        body = """
def ready(flags):
    return any([flag for flag in flags])
"""
        self.assertEqual(len(self._flagged(body, "GEN104")), 1)

    def test_sum_over_generator_expression_not_flagged(self):
        body = """
def total(prices):
    return sum(price * 2 for price in prices)
"""
        self.assertEqual(self._flagged(body, "GEN104"), [])

    def test_min_comparing_two_lists_not_flagged(self):
        body = """
def smaller(first, second):
    return min([value for value in first], [value for value in second])
"""
        self.assertEqual(self._flagged(body, "GEN104"), [])

    def test_for_over_iter_flagged(self):
        body = """
def show(items):
    for item in iter(items):
        print(item)
"""
        flagged = self._flagged(body, "GEN105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_for_over_value_directly_not_flagged(self):
        body = """
def show(items):
    for item in items:
        print(item)
"""
        self.assertEqual(self._flagged(body, "GEN105"), [])

    def test_iter_with_sentinel_not_flagged(self):
        body = """
def show(read_chunk):
    for chunk in iter(read_chunk, b""):
        print(chunk)
"""
        self.assertEqual(self._flagged(body, "GEN105"), [])


class TestSortingRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_sort_then_reverse_flagged(self):
        body = """
def ranked(names):
    names.sort()
    names.reverse()
    return names
"""
        flagged = self._flagged(body, "SRT101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_sort_reverse_true_not_flagged(self):
        body = """
def ranked(names):
    names.sort(reverse=True)
    return names
"""
        self.assertEqual(self._flagged(body, "SRT101"), [])

    def test_sort_then_reverse_other_receiver_not_flagged(self):
        body = """
def ranked(names, scores):
    names.sort()
    scores.reverse()
    return names
"""
        self.assertEqual(self._flagged(body, "SRT101"), [])

    def test_sort_reverse_true_then_reverse_not_flagged(self):
        body = """
def ranked(names):
    names.sort(reverse=True)
    names.reverse()
    return names
"""
        self.assertEqual(self._flagged(body, "SRT101"), [])

    def test_double_sorted_flagged(self):
        body = """
def ranked(names):
    return sorted(sorted(names))
"""
        flagged = self._flagged(body, "SRT102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_single_sorted_not_flagged(self):
        body = """
def ranked(names):
    return sorted(names)
"""
        self.assertEqual(self._flagged(body, "SRT102"), [])

    def test_list_reversed_sorted_flagged(self):
        body = """
def ranked(names):
    return list(reversed(sorted(names)))
"""
        flagged = self._flagged(body, "SRT103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_bare_reversed_sorted_not_flagged(self):
        body = """
def ranked(names):
    return reversed(sorted(names))
"""
        self.assertEqual(self._flagged(body, "SRT103"), [])

    def test_sorted_reverse_true_not_flagged_srt103(self):
        body = """
def ranked(names):
    return sorted(names, reverse=True)
"""
        self.assertEqual(self._flagged(body, "SRT103"), [])

    def test_identity_key_flagged(self):
        body = """
def ranked(names):
    return sorted(names, key=lambda name: name)
"""
        flagged = self._flagged(body, "SRT104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_identity_key_on_sort_method_flagged(self):
        body = """
def ranked(names):
    names.sort(key=lambda name: name)
    return names
"""
        self.assertEqual(len(self._flagged(body, "SRT104")), 1)

    def test_real_key_not_flagged(self):
        body = """
def ranked(names):
    return sorted(names, key=lambda name: name.lower())
"""
        self.assertEqual(self._flagged(body, "SRT104"), [])

    def test_sorted_reversed_slice_flagged(self):
        body = """
def ranked(names):
    return sorted(names)[::-1]
"""
        flagged = self._flagged(body, "SRT105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_sorted_plain_slice_not_flagged(self):
        body = """
def ranked(names):
    return sorted(names)[:3]
"""
        self.assertEqual(self._flagged(body, "SRT105"), [])

    def test_plain_reversed_slice_not_flagged(self):
        body = """
def ranked(names):
    return names[::-1]
"""
        self.assertEqual(self._flagged(body, "SRT105"), [])

    def test_clean_descending_sort_flags_nothing(self):
        body = """
def ranked(names):
    return sorted(names, reverse=True)
"""
        for rule in ("SRT101", "SRT102", "SRT103", "SRT104", "SRT105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestIgnoreRules(unittest.TestCase):
    IGNORE_DIFF = """diff --git a/x.py b/x.py
--- a/x.py
+++ b/x.py
@@ -1,0 +1,3 @@
+print("hello")
+eval(user_input)
+# TODO: handle this properly
"""

    def test_ignored_rule_is_dropped_but_others_kept(self):
        findings = review_files(
            parse_unified_diff(self.IGNORE_DIFF), {"STY002"}
        )
        rules = {f.rule for f in findings}
        self.assertNotIn("STY002", rules)
        self.assertIn("SEC002", rules)  # eval() still flagged
        self.assertIn("BUG003", rules)  # TODO still flagged

    def test_ignore_is_case_insensitive(self):
        findings = review_files(
            parse_unified_diff(self.IGNORE_DIFF), {"sec002", " sty002 "}
        )
        rules = {f.rule for f in findings}
        self.assertNotIn("SEC002", rules)
        self.assertNotIn("STY002", rules)
        self.assertIn("BUG003", rules)

    def test_pr_level_rule_can_be_ignored(self):
        findings = review_files(
            parse_unified_diff(MISSING_TESTS_DIFF), {"TST001"}
        )
        self.assertEqual(findings, [])

    def test_unknown_rule_id_is_ignored_harmlessly(self):
        findings = review_files(
            parse_unified_diff(self.IGNORE_DIFF), {"NOPE999"}
        )
        rules = {f.rule for f in findings}
        self.assertIn("SEC002", rules)
        self.assertIn("STY002", rules)

    def test_no_ignore_argument_behaves_as_before(self):
        findings = review_files(parse_unified_diff(SAMPLE_DIFF))
        self.assertTrue(any(f.rule == "SEC001" for f in findings))


class TestReport(unittest.TestCase):
    def test_verdict_clean(self):
        self.assertIn("No issues", verdict([]))

    def test_report_contains_marker_and_rules(self):
        findings = review_files(parse_unified_diff(SAMPLE_DIFF))
        body = render_report(findings, "taha080/ai-pr-reviewer-action", 7)
        self.assertIn("<!-- ai-pr-reviewer -->", body)
        self.assertIn("SEC001", body)
        self.assertIn("#7", body)



class TestSlicingRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_len_stop_flagged(self):
        body = "def copied(items):\n    return items[:len(items)]\n"
        flagged = self._flagged(body, "SLC101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_zero_len_stop_flagged(self):
        body = "def copied(items):\n    return items[0:len(items)]\n"
        self.assertEqual(len(self._flagged(body, "SLC101")), 1)

    def test_len_other_sequence_not_flagged(self):
        body = "def copied(items, other):\n    return items[:len(other)]\n"
        self.assertEqual(self._flagged(body, "SLC101"), [])

    def test_plain_full_copy_not_flagged(self):
        body = "def copied(items):\n    return items[:]\n"
        self.assertEqual(self._flagged(body, "SLC101"), [])

    def test_double_reverse_flagged(self):
        body = "def copied(items):\n    return items[::-1][::-1]\n"
        flagged = self._flagged(body, "SLC102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_single_reverse_not_flagged(self):
        body = "def copied(items):\n    return items[::-1]\n"
        self.assertEqual(self._flagged(body, "SLC102"), [])

    def test_double_copy_flagged(self):
        body = "def copied(items):\n    return items[:][:]\n"
        flagged = self._flagged(body, "SLC103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_single_copy_not_flagged_slc103(self):
        body = "def copied(items):\n    return items[:]\n"
        self.assertEqual(self._flagged(body, "SLC103"), [])

    def test_negative_zero_start_flagged(self):
        body = "def copied(items):\n    return items[-0:]\n"
        flagged = self._flagged(body, "SLC104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_negative_zero_stop_flagged(self):
        body = "def copied(items):\n    return items[:-0]\n"
        self.assertEqual(len(self._flagged(body, "SLC104")), 1)

    def test_negative_one_not_flagged(self):
        body = "def copied(items):\n    return items[-1:]\n"
        self.assertEqual(self._flagged(body, "SLC104"), [])

    def test_step_one_flagged(self):
        body = "def copied(items):\n    return items[::1]\n"
        flagged = self._flagged(body, "SLC105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_bounded_step_one_flagged(self):
        body = "def copied(items):\n    return items[1:5:1]\n"
        self.assertEqual(len(self._flagged(body, "SLC105")), 1)

    def test_step_two_not_flagged(self):
        body = "def copied(items):\n    return items[::2]\n"
        self.assertEqual(self._flagged(body, "SLC105"), [])

    def test_no_step_not_flagged(self):
        body = "def copied(items):\n    return items[1:5]\n"
        self.assertEqual(self._flagged(body, "SLC105"), [])

    def test_index_not_flagged(self):
        body = "def first(items):\n    return items[0]\n"
        for rule in ("SLC101", "SLC102", "SLC103", "SLC104", "SLC105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestIndexingRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_len_minus_one_flagged(self):
        body = "def last(items):\n    return items[len(items) - 1]\n"
        flagged = self._flagged(body, "IDX101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_len_other_sequence_not_flagged(self):
        body = "def pick(items, other):\n    return items[len(other) - 1]\n"
        self.assertEqual(self._flagged(body, "IDX101"), [])

    def test_len_minus_two_not_flagged(self):
        body = "def pick(items):\n    return items[len(items) - 2]\n"
        self.assertEqual(self._flagged(body, "IDX101"), [])

    def test_negative_one_not_flagged_idx101(self):
        body = "def last(items):\n    return items[-1]\n"
        self.assertEqual(self._flagged(body, "IDX101"), [])

    def test_negative_zero_index_flagged(self):
        body = "def first(items):\n    return items[-0]\n"
        flagged = self._flagged(body, "IDX102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_zero_index_not_flagged(self):
        body = "def first(items):\n    return items[0]\n"
        self.assertEqual(self._flagged(body, "IDX102"), [])

    def test_negative_one_not_flagged_idx102(self):
        body = "def last(items):\n    return items[-1]\n"
        self.assertEqual(self._flagged(body, "IDX102"), [])

    def test_list_literal_index_flagged(self):
        body = "def pick(first, second):\n    return [first, second][0]\n"
        flagged = self._flagged(body, "IDX103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_list_literal_negative_index_flagged(self):
        body = "def pick(first, second):\n    return [first, second][-1]\n"
        self.assertEqual(len(self._flagged(body, "IDX103")), 1)

    def test_list_literal_out_of_range_not_flagged(self):
        body = "def pick(first, second):\n    return [first, second][5]\n"
        self.assertEqual(self._flagged(body, "IDX103"), [])

    def test_variable_index_into_literal_not_flagged(self):
        body = "def pick(first, second, pos):\n    return [first, second][pos]\n"
        self.assertEqual(self._flagged(body, "IDX103"), [])

    def test_slice_then_index_flagged(self):
        body = "def first(items):\n    return items[:1][0]\n"
        flagged = self._flagged(body, "IDX104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_zero_one_slice_then_index_flagged(self):
        body = "def first(items):\n    return items[0:1][0]\n"
        self.assertEqual(len(self._flagged(body, "IDX104")), 1)

    def test_wider_slice_then_index_not_flagged(self):
        body = "def first(items):\n    return items[:3][0]\n"
        self.assertEqual(self._flagged(body, "IDX104"), [])

    def test_index_as_test_flagged(self):
        body = "def found(items, value):\n    if items.index(value):\n        return True\n    return False\n"
        flagged = self._flagged(body, "IDX105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_not_index_as_test_flagged(self):
        body = "def missing(items, value):\n    if not items.index(value):\n        return True\n    return False\n"
        self.assertEqual(len(self._flagged(body, "IDX105")), 1)

    def test_membership_test_not_flagged(self):
        body = "def found(items, value):\n    return value in items\n"
        self.assertEqual(self._flagged(body, "IDX105"), [])

    def test_index_value_used_not_flagged(self):
        body = "def position(items, value):\n    return items.index(value)\n"
        self.assertEqual(self._flagged(body, "IDX105"), [])

    def test_clean_indexing_flags_nothing(self):
        body = "def ends(items):\n    return items[0], items[-1]\n"
        for rule in ("IDX101", "IDX102", "IDX103", "IDX104", "IDX105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestRangeRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_explicit_zero_start_flagged(self):
        body = "def positions(stop):\n    return range(0, stop)\n"
        flagged = self._flagged(body, "RNG101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_plain_range_not_flagged_rng101(self):
        body = "def positions(stop):\n    return range(stop)\n"
        self.assertEqual(self._flagged(body, "RNG101"), [])

    def test_nonzero_start_not_flagged_rng101(self):
        body = "def positions(stop):\n    return range(1, stop)\n"
        self.assertEqual(self._flagged(body, "RNG101"), [])

    def test_explicit_step_one_flagged(self):
        body = "def positions(start, stop):\n    return range(start, stop, 1)\n"
        flagged = self._flagged(body, "RNG102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_step_two_not_flagged_rng102(self):
        body = "def positions(start, stop):\n    return range(start, stop, 2)\n"
        self.assertEqual(self._flagged(body, "RNG102"), [])

    def test_countdown_step_not_flagged_rng102(self):
        body = "def positions(start, stop):\n    return range(start, stop, -1)\n"
        self.assertEqual(self._flagged(body, "RNG102"), [])

    def test_equal_bounds_flagged(self):
        body = "def positions():\n    return range(5, 5)\n"
        flagged = self._flagged(body, "RNG103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_range_zero_flagged(self):
        body = "def positions():\n    return range(0)\n"
        self.assertEqual(len(self._flagged(body, "RNG103")), 1)

    def test_variable_bounds_not_flagged_rng103(self):
        body = "def positions(start, stop):\n    return range(start, stop)\n"
        self.assertEqual(self._flagged(body, "RNG103"), [])

    def test_wrong_direction_flagged(self):
        body = "def positions():\n    return range(10, 0)\n"
        flagged = self._flagged(body, "RNG104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_negative_step_away_flagged(self):
        body = "def positions():\n    return range(0, 10, -1)\n"
        self.assertEqual(len(self._flagged(body, "RNG104")), 1)

    def test_countdown_not_flagged_rng104(self):
        body = "def positions():\n    return range(10, 0, -1)\n"
        self.assertEqual(self._flagged(body, "RNG104"), [])

    def test_variable_direction_not_flagged_rng104(self):
        body = "def positions(start, stop):\n    return range(start, stop, -1)\n"
        self.assertEqual(self._flagged(body, "RNG104"), [])

    def test_zero_step_flagged(self):
        body = "def positions(start, stop):\n    return range(start, stop, 0)\n"
        flagged = self._flagged(body, "RNG105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_nonzero_step_not_flagged_rng105(self):
        body = "def positions(start, stop):\n    return range(start, stop, 2)\n"
        self.assertEqual(self._flagged(body, "RNG105"), [])

    def test_keyword_range_not_flagged(self):
        body = "def positions(stop):\n    return range(stop=stop)\n"
        for rule in ("RNG101", "RNG102", "RNG103", "RNG104", "RNG105"):
            self.assertEqual(self._flagged(body, rule), [])

    def test_clean_range_flags_nothing(self):
        body = "def positions(stop):\n    return range(stop)\n"
        for rule in ("RNG101", "RNG102", "RNG103", "RNG104", "RNG105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestEnumerateZipRules(unittest.TestCase):
    def _flagged(self, body, rule):
        lines = body.strip("\n").split("\n")
        diff = "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
        diff += f"@@ -1,0 +1,{len(lines)} @@\n"
        diff += "\n".join("+" + line for line in lines) + "\n"
        findings = review_files(parse_unified_diff(diff))
        return [f for f in findings if f.rule == rule]

    def test_explicit_start_zero_keyword_flagged(self):
        body = "def pairs(items):\n    return list(enumerate(items, start=0))\n"
        flagged = self._flagged(body, "ENM101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 2)

    def test_explicit_start_zero_positional_flagged(self):
        body = "def pairs(items):\n    return list(enumerate(items, 0))\n"
        self.assertEqual(len(self._flagged(body, "ENM101")), 1)

    def test_start_one_not_flagged_enm101(self):
        body = "def pairs(items):\n    return list(enumerate(items, start=1))\n"
        self.assertEqual(self._flagged(body, "ENM101"), [])

    def test_plain_enumerate_not_flagged_enm101(self):
        body = "def pairs(items):\n    return list(enumerate(items))\n"
        self.assertEqual(self._flagged(body, "ENM101"), [])

    def test_enumerate_range_flagged(self):
        body = "def pairs(stop):\n    return list(enumerate(range(stop)))\n"
        flagged = self._flagged(body, "ENM102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_enumerate_items_not_flagged_enm102(self):
        body = "def pairs(items):\n    return list(enumerate(items))\n"
        self.assertEqual(self._flagged(body, "ENM102"), [])

    def test_empty_zip_flagged(self):
        body = "def pairs():\n    return list(zip())\n"
        flagged = self._flagged(body, "ENM103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_zip_with_iterables_not_flagged_enm103(self):
        body = "def pairs(a, b):\n    return list(zip(a, b))\n"
        self.assertEqual(self._flagged(body, "ENM103"), [])

    def test_zip_same_name_flagged(self):
        body = "def pairs(items):\n    return list(zip(items, items))\n"
        flagged = self._flagged(body, "ENM104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_zip_same_attribute_flagged(self):
        body = "def pairs(box):\n    return list(zip(box.items, box.items))\n"
        self.assertEqual(len(self._flagged(body, "ENM104")), 1)

    def test_zip_different_names_not_flagged_enm104(self):
        body = "def pairs(a, b):\n    return list(zip(a, b))\n"
        self.assertEqual(self._flagged(body, "ENM104"), [])

    def test_zip_two_calls_not_flagged_enm104(self):
        body = "def pairs(load):\n    return list(zip(load(), load()))\n"
        self.assertEqual(self._flagged(body, "ENM104"), [])

    def test_unused_index_in_loop_flagged(self):
        body = "def names(items):\n    out = []\n    for index, item in enumerate(items):\n        out.append(item.upper())\n    return out\n"
        flagged = self._flagged(body, "ENM105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertEqual(flagged[0].line, 3)

    def test_underscore_index_flagged_enm105(self):
        body = "def names(items):\n    return [item.upper() for _, item in enumerate(items)]\n"
        self.assertEqual(len(self._flagged(body, "ENM105")), 1)

    def test_used_index_not_flagged_enm105(self):
        body = "def names(items):\n    return [f'{index}: {item}' for index, item in enumerate(items)]\n"
        self.assertEqual(self._flagged(body, "ENM105"), [])

    def test_index_used_in_condition_not_flagged_enm105(self):
        body = "def first(items):\n    return [item for index, item in enumerate(items) if index == 0]\n"
        self.assertEqual(self._flagged(body, "ENM105"), [])

    def test_clean_enumerate_zip_flags_nothing(self):
        body = "def pairs(a, b):\n    return [(i, x, y) for i, (x, y) in enumerate(zip(a, b), start=1)]\n"
        for rule in ("ENM101", "ENM102", "ENM103", "ENM104", "ENM105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestMinMaxRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_empty_min_flagged(self):
        flagged = self._flagged("def pick():\n    return min()\n", "MMX101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_empty_max_flagged(self):
        self.assertEqual(len(self._flagged("def pick():\n    return max()\n", "MMX101")), 1)

    def test_min_with_items_not_flagged_mmx101(self):
        self.assertEqual(self._flagged("def pick(items):\n    return min(items)\n", "MMX101"), [])

    def test_min_same_name_flagged(self):
        flagged = self._flagged("def pick(value):\n    return min(value, value)\n", "MMX102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_max_same_attribute_flagged(self):
        self.assertEqual(len(self._flagged("def pick(box):\n    return max(box.score, box.score)\n", "MMX102")), 1)

    def test_min_different_names_not_flagged_mmx102(self):
        self.assertEqual(self._flagged("def pick(a, b):\n    return min(a, b)\n", "MMX102"), [])

    def test_min_two_calls_not_flagged_mmx102(self):
        self.assertEqual(self._flagged("def pick(load):\n    return min(load(), load())\n", "MMX102"), [])

    def test_min_of_sorted_flagged(self):
        flagged = self._flagged("def pick(items):\n    return min(sorted(items))\n", "MMX103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_max_of_sorted_flagged(self):
        self.assertEqual(len(self._flagged("def pick(items):\n    return max(sorted(items))\n", "MMX103")), 1)

    def test_min_of_items_not_flagged_mmx103(self):
        self.assertEqual(self._flagged("def pick(items):\n    return min(items)\n", "MMX103"), [])

    def test_identity_key_flagged(self):
        flagged = self._flagged("def pick(items):\n    return min(items, key=lambda item: item)\n", "MMX104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_real_key_not_flagged_mmx104(self):
        self.assertEqual(self._flagged("def pick(items):\n    return max(items, key=lambda item: item.score)\n", "MMX104"), [])

    def test_default_with_two_args_flagged(self):
        flagged = self._flagged("def pick(a, b):\n    return min(a, b, default=0)\n", "MMX105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_default_with_one_iterable_not_flagged_mmx105(self):
        self.assertEqual(self._flagged("def pick(items):\n    return max(items, default=0)\n", "MMX105"), [])

    def test_clean_min_max_flags_nothing(self):
        body = "def pick(items):\n    return min(items, default=0), max(items, key=len)\n"
        for rule in ("MMX101", "MMX102", "MMX103", "MMX104", "MMX105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestAggregationRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_empty_sum_flagged(self):
        flagged = self._flagged("def total():\n    return sum()\n", "AGG101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_empty_any_and_all_flagged(self):
        self.assertEqual(len(self._flagged("def check():\n    return any()\n", "AGG101")), 1)
        self.assertEqual(len(self._flagged("def check():\n    return all()\n", "AGG101")), 1)

    def test_sum_with_items_not_flagged_agg101(self):
        self.assertEqual(self._flagged("def total(items):\n    return sum(items)\n", "AGG101"), [])

    def test_explicit_zero_start_flagged(self):
        flagged = self._flagged("def total(items):\n    return sum(items, 0)\n", "AGG102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_explicit_zero_start_keyword_flagged(self):
        self.assertEqual(len(self._flagged("def total(items):\n    return sum(items, start=0)\n", "AGG102")), 1)

    def test_real_start_not_flagged_agg102(self):
        self.assertEqual(self._flagged("def total(items):\n    return sum(items, 100)\n", "AGG102"), [])

    def test_any_empty_list_flagged(self):
        flagged = self._flagged("def check():\n    return any([])\n", "AGG103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_all_empty_tuple_and_sum_empty_set_flagged(self):
        self.assertEqual(len(self._flagged("def check():\n    return all(())\n", "AGG103")), 1)
        self.assertEqual(len(self._flagged("def total():\n    return sum(set())\n", "AGG103")), 0)

    def test_any_items_not_flagged_agg103(self):
        self.assertEqual(self._flagged("def check(items):\n    return any(items)\n", "AGG103"), [])

    def test_len_of_listcomp_flagged(self):
        flagged = self._flagged("def count(items):\n    return len([x for x in items if x > 0])\n", "AGG104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_len_of_items_not_flagged_agg104(self):
        self.assertEqual(self._flagged("def count(items):\n    return len(items)\n", "AGG104"), [])

    def test_any_equality_membership_flagged(self):
        flagged = self._flagged("def has(items, value):\n    return any(item == value for item in items)\n", "AGG105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_any_equality_reversed_flagged(self):
        self.assertEqual(len(self._flagged("def has(items, value):\n    return any(value == item for item in items)\n", "AGG105")), 1)

    def test_any_real_condition_not_flagged_agg105(self):
        self.assertEqual(self._flagged("def has(items):\n    return any(item > 0 for item in items)\n", "AGG105"), [])

    def test_clean_aggregation_flags_nothing(self):
        body = "def stats(items, value):\n    return sum(items), any(items), value in items\n"
        for rule in ("AGG101", "AGG102", "AGG103", "AGG104", "AGG105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestLengthRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_len_no_args_flagged(self):
        flagged = self._flagged("def size():\n    return len()\n", "LEN101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_len_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def size(a, b):\n    return len(a, b)\n", "LEN101")), 1)

    def test_len_one_arg_not_flagged_len101(self):
        self.assertEqual(self._flagged("def size(items):\n    return len(items)\n", "LEN101"), [])

    def test_len_starred_not_flagged_len101(self):
        self.assertEqual(self._flagged("def size(groups):\n    return len(*groups)\n", "LEN101"), [])

    def test_len_at_least_zero_flagged(self):
        flagged = self._flagged("def check(items):\n    return len(items) >= 0\n", "LEN102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_len_below_zero_and_mirrored_flagged(self):
        self.assertEqual(len(self._flagged("def check(items):\n    return len(items) < 0\n", "LEN102")), 1)
        self.assertEqual(len(self._flagged("def check(items):\n    return 0 <= len(items)\n", "LEN102")), 1)
        self.assertEqual(len(self._flagged("def check(items):\n    return 0 > len(items)\n", "LEN102")), 1)

    def test_len_real_comparison_not_flagged_len102(self):
        self.assertEqual(self._flagged("def check(items):\n    return len(items) >= 3\n", "LEN102"), [])

    def test_len_of_list_literal_flagged(self):
        flagged = self._flagged("def size():\n    return len([1, 2, 3])\n", "LEN103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertIn("always 3", flagged[0].message)

    def test_len_of_string_and_dict_literal_flagged(self):
        self.assertEqual(len(self._flagged("def size():\n    return len('hello')\n", "LEN103")), 1)
        self.assertEqual(len(self._flagged("def size():\n    return len({'a': 1})\n", "LEN103")), 1)

    def test_len_of_items_not_flagged_len103(self):
        self.assertEqual(self._flagged("def size(items):\n    return len(items)\n", "LEN103"), [])

    def test_bool_of_len_flagged(self):
        flagged = self._flagged("def check(items):\n    return bool(len(items))\n", "LEN104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_bool_of_items_not_flagged_len104(self):
        self.assertEqual(self._flagged("def check(items):\n    return bool(items)\n", "LEN104"), [])

    def test_len_of_sorted_flagged(self):
        flagged = self._flagged("def size(items):\n    return len(sorted(items))\n", "LEN105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_len_of_items_not_flagged_len105(self):
        self.assertEqual(self._flagged("def size(items):\n    return len(items)\n", "LEN105"), [])

    def test_clean_length_flags_nothing(self):
        body = "def size(items):\n    return len(items), bool(items), len(items) >= 3\n"
        for rule in ("LEN101", "LEN102", "LEN103", "LEN104", "LEN105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestRoundingRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_round_no_args_flagged(self):
        flagged = self._flagged("def value():\n    return round()\n", "RND101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_abs_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def value(a, b):\n    return abs(a, b)\n", "RND101")), 1)

    def test_round_two_args_not_flagged_rnd101(self):
        self.assertEqual(self._flagged("def value(price):\n    return round(price, 2)\n", "RND101"), [])

    def test_round_starred_not_flagged_rnd101(self):
        self.assertEqual(self._flagged("def value(args):\n    return round(*args)\n", "RND101"), [])

    def test_round_zero_places_flagged(self):
        flagged = self._flagged("def value(price):\n    return round(price, 0)\n", "RND102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_round_two_places_not_flagged_rnd102(self):
        self.assertEqual(self._flagged("def value(price):\n    return round(price, 2)\n", "RND102"), [])

    def test_double_abs_flagged(self):
        flagged = self._flagged("def value(change):\n    return abs(abs(change))\n", "RND103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_single_abs_not_flagged_rnd103(self):
        self.assertEqual(self._flagged("def value(change):\n    return abs(change)\n", "RND103"), [])

    def test_abs_negative_literal_flagged(self):
        flagged = self._flagged("def value():\n    return abs(-5)\n", "RND104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")
        self.assertIn("always 5", flagged[0].message)

    def test_abs_positive_literal_flagged(self):
        self.assertEqual(len(self._flagged("def value():\n    return abs(2.5)\n", "RND104")), 1)

    def test_abs_variable_not_flagged_rnd104(self):
        self.assertEqual(self._flagged("def value(change):\n    return abs(change)\n", "RND104"), [])

    def test_double_round_flagged(self):
        flagged = self._flagged("def value(price):\n    return round(round(price))\n", "RND105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_round_with_places_not_flagged_rnd105(self):
        self.assertEqual(self._flagged("def value(price):\n    return round(round(price, 2))\n", "RND105"), [])

    def test_single_round_not_flagged_rnd105(self):
        self.assertEqual(self._flagged("def value(price):\n    return round(price)\n", "RND105"), [])

    def test_clean_rounding_flags_nothing(self):
        body = "def value(price, change):\n    return round(price, 2), abs(change)\n"
        for rule in ("RND101", "RND102", "RND103", "RND104", "RND105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestDivisionRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_divide_by_zero_flagged(self):
        flagged = self._flagged("def value(total):\n    return total / 0\n", "DIV101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_modulo_by_zero_flagged(self):
        self.assertEqual(len(self._flagged("def value(total):\n    return total % 0\n", "DIV101")), 1)

    def test_divmod_by_zero_flagged(self):
        self.assertEqual(len(self._flagged("def value(total):\n    return divmod(total, 0)\n", "DIV101")), 1)

    def test_divide_by_variable_not_flagged_div101(self):
        self.assertEqual(self._flagged("def value(total, count):\n    return total / count\n", "DIV101"), [])

    def test_divmod_one_arg_flagged(self):
        flagged = self._flagged("def value(total):\n    return divmod(total)\n", "DIV102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_divmod_two_args_not_flagged_div102(self):
        self.assertEqual(self._flagged("def value(total, count):\n    return divmod(total, count)\n", "DIV102"), [])

    def test_divmod_starred_not_flagged_div102(self):
        self.assertEqual(self._flagged("def value(args):\n    return divmod(*args)\n", "DIV102"), [])

    def test_int_of_division_flagged(self):
        flagged = self._flagged("def value(total, count):\n    return int(total / count)\n", "DIV103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_floor_division_not_flagged_div103(self):
        self.assertEqual(self._flagged("def value(total, count):\n    return total // count\n", "DIV103"), [])

    def test_quotient_remainder_pair_flagged(self):
        flagged = self._flagged("def value(total, count):\n    return total // count, total % count\n", "DIV104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_mismatched_pair_not_flagged_div104(self):
        body = "def value(total, count, other):\n    return total // count, total % other\n"
        self.assertEqual(self._flagged(body, "DIV104"), [])

    def test_self_modulo_flagged(self):
        flagged = self._flagged("def value(total):\n    return total % total\n", "DIV105")
        self.assertEqual(len(flagged), 1)
        self.assertIn("always 0", flagged[0].message)

    def test_self_division_flagged(self):
        self.assertEqual(len(self._flagged("def value(total):\n    return total / total\n", "DIV105")), 1)

    def test_call_self_division_not_flagged_div105(self):
        self.assertEqual(self._flagged("def value(load):\n    return load() / load()\n", "DIV105"), [])

    def test_clean_division_flags_nothing(self):
        body = "def value(total, count):\n    return divmod(total, count)\n"
        for rule in ("DIV101", "DIV102", "DIV103", "DIV104", "DIV105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestPowerRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_pow_one_arg_flagged(self):
        flagged = self._flagged("def value(base):\n    return pow(base)\n", "POW101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_pow_two_and_three_args_not_flagged_pow101(self):
        self.assertEqual(self._flagged("def value(base, exp, mod):\n    return pow(base, exp), pow(base, exp, mod)\n", "POW101"), [])

    def test_pow_starred_not_flagged_pow101(self):
        self.assertEqual(self._flagged("def value(args):\n    return pow(*args)\n", "POW101"), [])

    def test_zero_negative_power_flagged(self):
        flagged = self._flagged("def value():\n    return 0 ** -1\n", "POW102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_pow_zero_negative_flagged(self):
        self.assertEqual(len(self._flagged("def value():\n    return pow(0, -2)\n", "POW102")), 1)

    def test_zero_positive_power_not_flagged_pow102(self):
        self.assertEqual(self._flagged("def value():\n    return 0 ** 2\n", "POW102"), [])

    def test_half_power_flagged(self):
        flagged = self._flagged("def value(area):\n    return area ** 0.5\n", "POW103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_pow_half_flagged(self):
        self.assertEqual(len(self._flagged("def value(area):\n    return pow(area, 0.5)\n", "POW103")), 1)

    def test_square_power_not_flagged_pow103(self):
        self.assertEqual(self._flagged("def value(side):\n    return side ** 2\n", "POW103"), [])

    def test_nested_power_flagged(self):
        flagged = self._flagged("def value(base, a, b):\n    return (base ** a) ** b\n", "POW104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_single_power_not_flagged_pow104(self):
        self.assertEqual(self._flagged("def value(base, exp):\n    return base ** exp\n", "POW104"), [])

    def test_one_to_power_flagged(self):
        flagged = self._flagged("def value(exp):\n    return 1 ** exp\n", "POW105")
        self.assertEqual(len(flagged), 1)
        self.assertIn("always 1", flagged[0].message)

    def test_pow_one_flagged(self):
        self.assertEqual(len(self._flagged("def value(exp):\n    return pow(1, exp)\n", "POW105")), 1)

    def test_real_base_not_flagged_pow105(self):
        self.assertEqual(self._flagged("def value(base, exp):\n    return base ** exp\n", "POW105"), [])

    def test_clean_power_flags_nothing(self):
        body = "def value(base, exp, mod):\n    return pow(base, exp, mod)\n"
        for rule in ("POW101", "POW102", "POW103", "POW104", "POW105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestConversionRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_int_three_args_flagged(self):
        flagged = self._flagged("def value(text, extra):\n    return int(text, 10, extra)\n", "CNV101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_float_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def value(text, extra):\n    return float(text, extra)\n", "CNV101")), 1)

    def test_valid_arg_counts_not_flagged_cnv101(self):
        body = "def value(text):\n    return int(text, 16), float(text), bool(text), str(text)\n"
        self.assertEqual(self._flagged(body, "CNV101"), [])

    def test_int_bad_text_flagged(self):
        flagged = self._flagged("def value():\n    return int('not-a-number')\n", "CNV102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_float_bad_text_flagged(self):
        self.assertEqual(len(self._flagged("def value():\n    return float('1.2.3')\n", "CNV102")), 1)

    def test_good_numeric_text_not_flagged_cnv102(self):
        self.assertEqual(self._flagged("def value():\n    return int('42'), float('1.5')\n", "CNV102"), [])

    def test_double_int_flagged(self):
        flagged = self._flagged("def value(raw):\n    return int(int(raw))\n", "CNV103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_double_str_flagged(self):
        self.assertEqual(len(self._flagged("def value(raw):\n    return str(str(raw))\n", "CNV103")), 1)

    def test_mixed_conversion_not_flagged_cnv103(self):
        self.assertEqual(self._flagged("def value(raw):\n    return str(int(raw))\n", "CNV103"), [])

    def test_bool_empty_list_flagged(self):
        flagged = self._flagged("def value():\n    return bool([])\n", "CNV104")
        self.assertEqual(len(flagged), 1)
        self.assertIn("always False", flagged[0].message)

    def test_bool_zero_flagged(self):
        self.assertEqual(len(self._flagged("def value():\n    return bool(0)\n", "CNV104")), 1)

    def test_bool_variable_not_flagged_cnv104(self):
        self.assertEqual(self._flagged("def value(items):\n    return bool(items)\n", "CNV104"), [])

    def test_int_float_literal_flagged(self):
        flagged = self._flagged("def value():\n    return int(3.9)\n", "CNV105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_str_numeric_literal_flagged(self):
        self.assertEqual(len(self._flagged("def value():\n    return str(42)\n", "CNV105")), 1)

    def test_clean_conversion_flags_nothing(self):
        body = "def value(text):\n    return int(text, 16)\n"
        for rule in ("CNV101", "CNV102", "CNV103", "CNV104", "CNV105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestAttributeRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_getattr_one_arg_flagged(self):
        flagged = self._flagged("def value(record):\n    return getattr(record)\n", "ATR101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_setattr_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def value(record):\n    return setattr(record, 'name')\n", "ATR101")), 1)

    def test_valid_arg_counts_not_flagged_atr101(self):
        body = "def value(record, field):\n    return getattr(record, field, None), hasattr(record, field)\n"
        self.assertEqual(self._flagged(body, "ATR101"), [])

    def test_numeric_name_flagged(self):
        flagged = self._flagged("def value(record):\n    return getattr(record, 123, None)\n", "ATR102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_none_name_flagged(self):
        self.assertEqual(len(self._flagged("def value(record):\n    return hasattr(record, None)\n", "ATR102")), 1)

    def test_string_name_not_flagged_atr102(self):
        self.assertEqual(self._flagged("def value(record, field):\n    return getattr(record, field, None)\n", "ATR102"), [])

    def test_literal_getattr_flagged(self):
        flagged = self._flagged("def value(record):\n    return getattr(record, 'name')\n", "ATR103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_getattr_with_default_not_flagged_atr103(self):
        self.assertEqual(self._flagged("def value(record):\n    return getattr(record, 'name', None)\n", "ATR103"), [])

    def test_dynamic_getattr_not_flagged_atr103(self):
        self.assertEqual(self._flagged("def value(record, field):\n    return getattr(record, field)\n", "ATR103"), [])

    def test_literal_setattr_flagged(self):
        flagged = self._flagged("def value(record, name):\n    setattr(record, 'name', name)\n    return record\n", "ATR104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_literal_delattr_flagged(self):
        self.assertEqual(len(self._flagged("def value(record):\n    delattr(record, 'name')\n    return record\n", "ATR104")), 1)

    def test_dynamic_setattr_not_flagged_atr104(self):
        body = "def value(record, field, name):\n    setattr(record, field, name)\n    return record\n"
        self.assertEqual(self._flagged(body, "ATR104"), [])

    def test_empty_getattr_name_flagged(self):
        flagged = self._flagged("def value(record):\n    return getattr(record, '', None)\n", "ATR105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_empty_hasattr_name_flagged(self):
        self.assertEqual(len(self._flagged("def value(record):\n    return hasattr(record, '')\n", "ATR105")), 1)

    def test_clean_attribute_flags_nothing(self):
        body = "def value(record, field):\n    return getattr(record, field, None)\n"
        for rule in ("ATR101", "ATR102", "ATR103", "ATR104", "ATR105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestTypeCheckRules(unittest.TestCase):
    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_isinstance_one_arg_flagged(self):
        flagged = self._flagged("def value(item):\n    return isinstance(item)\n", "TYC101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_callable_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def value(item):\n    return callable(item, item)\n", "TYC101")), 1)

    def test_type_two_args_flagged(self):
        self.assertEqual(len(self._flagged("def value(item):\n    return type(item, item)\n", "TYC101")), 1)

    def test_valid_arg_counts_not_flagged_tyc101(self):
        body = "def value(item):\n    return isinstance(item, str), callable(item), type(item)\n"
        self.assertEqual(self._flagged(body, "TYC101"), [])

    def test_numeric_class_flagged(self):
        flagged = self._flagged("def value(item):\n    return isinstance(item, 123)\n", "TYC102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_list_of_classes_flagged(self):
        self.assertEqual(len(self._flagged("def value(item):\n    return isinstance(item, [int, str])\n", "TYC102")), 1)

    def test_constant_inside_tuple_flagged(self):
        self.assertEqual(len(self._flagged("def value(item):\n    return isinstance(item, (int, 'str'))\n", "TYC102")), 1)

    def test_empty_tuple_flagged(self):
        flagged = self._flagged("def value(item):\n    return isinstance(item, ())\n", "TYC103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_nonempty_tuple_not_flagged_tyc103(self):
        self.assertEqual(self._flagged("def value(item):\n    return isinstance(item, (int, str))\n", "TYC103"), [])

    def test_duplicate_class_flagged(self):
        flagged = self._flagged("def value(item):\n    return isinstance(item, (int, str, int))\n", "TYC104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_duplicate_issubclass_flagged(self):
        self.assertEqual(len(self._flagged("def value(cls):\n    return issubclass(cls, (int, int))\n", "TYC104")), 1)

    def test_distinct_classes_not_flagged_tyc104(self):
        self.assertEqual(self._flagged("def value(item):\n    return isinstance(item, (int, str))\n", "TYC104"), [])

    def test_isinstance_object_flagged(self):
        flagged = self._flagged("def value(item):\n    return isinstance(item, object)\n", "TYC105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_issubclass_object_flagged(self):
        self.assertEqual(len(self._flagged("def value(cls):\n    return issubclass(cls, object)\n", "TYC105")), 1)

    def test_clean_type_check_flags_nothing(self):
        body = "def value(item):\n    return isinstance(item, (int, str))\n"
        for rule in ("TYC101", "TYC102", "TYC103", "TYC104", "TYC105"):
            self.assertEqual(self._flagged(body, rule), [])


class TestObjectRules(unittest.TestCase):
    """OBJ101–OBJ105: object identity/representation shapes."""

    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_id_no_args_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return id()\n", "OBJ101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_repr_two_args_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return repr(item, item)\n",
            "OBJ101")), 1)

    def test_dir_two_args_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return dir(item, item)\n",
            "OBJ101")), 1)

    def test_valid_arg_counts_not_flagged_obj101(self):
        body = ("def value(item):\n"
                "    return id(item), hash(item), dir(), vars(item)\n")
        self.assertEqual(self._flagged(body, "OBJ101"), [])

    def test_hash_list_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return hash([1, 2])\n", "OBJ102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_hash_dict_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return hash({'a': 1})\n",
            "OBJ102")), 1)

    def test_hash_tuple_not_flagged_obj102(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return hash((1, 2))\n",
            "OBJ102"), [])

    def test_double_repr_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return repr(repr(item))\n",
            "OBJ103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_single_repr_not_flagged_obj103(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return repr(item)\n",
            "OBJ103"), [])

    def test_id_equality_flagged(self):
        flagged = self._flagged(
            "def value(left, right):\n"
            "    return id(left) == id(right)\n", "OBJ104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_id_inequality_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(left, right):\n"
            "    return id(left) != id(right)\n", "OBJ104")), 1)

    def test_is_not_flagged_obj104(self):
        self.assertEqual(self._flagged(
            "def value(left, right):\n    return left is right\n",
            "OBJ104"), [])

    def test_hex_string_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return hex('255')\n", "OBJ105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_bin_float_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return bin(1.5)\n", "OBJ105")), 1)

    def test_clean_object_flags_nothing(self):
        body = "def value(item):\n    return hex(item), repr(item)\n"
        for rule in ("OBJ101", "OBJ102", "OBJ103", "OBJ104", "OBJ105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestBytesRules(unittest.TestCase):
    """BYT101–BYT105: bytes/bytearray shapes."""

    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_bytes_four_args_flagged(self):
        flagged = self._flagged(
            "def value(item):\n"
            "    return bytes(item, 'utf-8', 'strict', item)\n",
            "BYT101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_memoryview_no_args_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return memoryview()\n",
            "BYT101")), 1)

    def test_valid_arg_counts_not_flagged_byt101(self):
        body = ("def value(item):\n"
                "    return bytes(item), bytearray(), "
                "memoryview(item)\n")
        self.assertEqual(self._flagged(body, "BYT101"), [])

    def test_bytes_string_no_encoding_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return bytes('hello')\n",
            "BYT102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_bytearray_string_no_encoding_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return bytearray('hello')\n",
            "BYT102")), 1)

    def test_bytes_string_with_encoding_not_flagged_byt102(self):
        self.assertEqual(self._flagged(
            "def value(item):\n"
            "    return bytes('hello', 'utf-8')\n", "BYT102"), [])

    def test_double_bytes_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return bytes(bytes(item))\n",
            "BYT103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_single_bytes_not_flagged_byt103(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return bytes(item)\n",
            "BYT103"), [])

    def test_bytes_value_too_big_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return bytes([65, 256])\n",
            "BYT104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_bytes_negative_value_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return bytearray([-1])\n",
            "BYT104")), 1)

    def test_bytes_in_range_not_flagged_byt104(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return bytes([0, 65, 255])\n",
            "BYT104"), [])

    def test_bytes_float_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return bytes(1.5)\n", "BYT105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_bytearray_none_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return bytearray(None)\n",
            "BYT105")), 1)

    def test_bytes_int_not_flagged_byt105(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return bytes(16)\n",
            "BYT105"), [])

    def test_clean_bytes_flags_nothing(self):
        body = "def value(item):\n    return bytes(item, 'utf-8')\n"
        for rule in ("BYT101", "BYT102", "BYT103", "BYT104", "BYT105"):
            self.assertEqual(self._flagged(body, rule), [])



class TestChrOrdRules(unittest.TestCase):
    """CHR101–CHR105: chr/ord shapes."""

    def _flagged(self, body, rule):
        diff = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
                "@@ -0,0 +1,%d @@\n" % len(body.splitlines())
                + "\n".join("+" + line for line in body.splitlines()) + "\n")
        return [f for f in review_files(parse_unified_diff(diff)) if f.rule == rule]

    def test_chr_two_args_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return chr(65, 66)\n", "CHR101")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_ord_no_args_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return ord()\n", "CHR101")), 1)

    def test_valid_arg_counts_not_flagged_chr101(self):
        body = "def value(item):\n    return chr(item), ord(item)\n"
        self.assertEqual(self._flagged(body, "CHR101"), [])

    def test_chr_too_big_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return chr(1114112)\n", "CHR102")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_chr_negative_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return chr(-1)\n", "CHR102")), 1)

    def test_chr_in_range_not_flagged_chr102(self):
        body = "def value(item):\n    return chr(0), chr(1114111)\n"
        self.assertEqual(self._flagged(body, "CHR102"), [])

    def test_ord_two_chars_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return ord('ab')\n", "CHR103")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_ord_empty_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return ord('')\n", "CHR103")), 1)

    def test_ord_one_char_not_flagged_chr103(self):
        body = "def value(item):\n    return ord('a'), ord(b'b')\n"
        self.assertEqual(self._flagged(body, "CHR103"), [])

    def test_chr_ord_round_trip_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return chr(ord(item))\n", "CHR104")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "info")

    def test_ord_chr_round_trip_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return ord(chr(item))\n",
            "CHR104")), 1)

    def test_single_chr_not_flagged_chr104(self):
        self.assertEqual(self._flagged(
            "def value(item):\n    return chr(item)\n", "CHR104"), [])

    def test_chr_string_flagged(self):
        flagged = self._flagged(
            "def value(item):\n    return chr('A')\n", "CHR105")
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0].severity, "warning")

    def test_ord_int_flagged(self):
        self.assertEqual(len(self._flagged(
            "def value(item):\n    return ord(65)\n", "CHR105")), 1)

    def test_clean_chr_ord_flags_nothing(self):
        body = "def value(item):\n    return chr(65), ord('A')\n"
        for rule in ("CHR101", "CHR102", "CHR103", "CHR104", "CHR105"):
            self.assertEqual(self._flagged(body, rule), [])



if __name__ == "__main__":
    unittest.main()
