#!/usr/bin/env python3
"""Tests for secure_review.py. Standard library only."""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import secure_review as sr  # noqa: E402

VULNERABLE = os.path.join(ROOT, "demo", "vulnerable_app.py")
SECURE = os.path.join(ROOT, "demo", "secure_app.py")


def rules(source):
    return [f.rule for f in sr.review_source(source)]


class DemoFileTests(unittest.TestCase):
    def test_vulnerable_demo_raises_every_rule(self):
        found = [f.rule for f in sr.review_file(VULNERABLE)]
        self.assertEqual(sorted(found), sorted([
            "SC01", "SC01", "SC02", "SC03", "SC04", "SC05", "SC06", "SC07", "SC08",
        ]))

    def test_secure_demo_is_clean(self):
        self.assertEqual(sr.review_file(SECURE), [])

    def test_cli_exit_codes(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(sr.main([VULNERABLE]), 1)
            self.assertEqual(sr.main([SECURE]), 0)

    def test_json_output_shape(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            sr.main([VULNERABLE, "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["files"][0]["path"], VULNERABLE)
        self.assertTrue(payload["files"][0]["findings"][0]["fix"])


class RuleTests(unittest.TestCase):
    def test_parameterised_query_is_not_flagged(self):
        source = (
            "def get(conn, name):\n"
            "    return conn.execute('SELECT * FROM users WHERE name = ?', (name,))\n"
        )
        self.assertNotIn("SC02", rules(source))

    def test_formatted_query_is_flagged(self):
        source = (
            "def get(conn, name):\n"
            "    return conn.execute(f'SELECT * FROM users WHERE name = {name}')\n"
        )
        self.assertIn("SC02", rules(source))

    def test_placeholder_secret_is_not_flagged(self):
        source = 'password = "changeme-please"\n'
        self.assertEqual(rules(source), [])

    def test_real_looking_secret_is_flagged(self):
        source = 'db_password = "S3cr3tP@ssw0rd!"\n'
        self.assertIn("SC01", rules(source))

    def test_shell_true_flagged_shell_false_not(self):
        bad = (
            "import subprocess\n"
            "def run(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n"
        )
        good = (
            "import subprocess\n"
            "def run(cmd):\n"
            "    return subprocess.run(cmd, shell=False)\n"
        )
        self.assertIn("SC04", rules(bad))
        self.assertNotIn("SC04", rules(good))

    def test_pbkdf2_is_not_flagged(self):
        source = (
            "import hashlib\n"
            "def h(p, salt):\n"
            "    return hashlib.pbkdf2_hmac('sha256', p, salt, 200000)\n"
        )
        self.assertEqual(rules(source), [])

    def test_open_on_a_constant_is_not_flagged(self):
        source = (
            "def read():\n"
            "    with open('report.txt') as fh:\n"
            "        return fh.read()\n"
        )
        self.assertNotIn("SC08", rules(source))

    def test_open_on_a_parameter_is_flagged(self):
        source = (
            "def read(name):\n"
            "    with open(name) as fh:\n"
            "        return fh.read()\n"
        )
        self.assertIn("SC08", rules(source))

    def test_debug_false_is_not_flagged(self):
        source = "def serve(debug=False):\n    return debug\nserve(debug=False)\n"
        self.assertNotIn("SC07", rules(source))

    def test_eval_is_flagged(self):
        self.assertIn("SC03", rules("value = eval('2+2')\n"))


class SuppressionTests(unittest.TestCase):
    def test_ignore_with_rule_id(self):
        source = (
            "import pickle\n"
            "def f(blob):\n"
            "    return pickle.loads(blob)  # secure_review: ignore SC05\n"
        )
        self.assertEqual(rules(source), [])

    def test_ignore_a_different_rule_does_not_suppress(self):
        source = (
            "import pickle\n"
            "def f(blob):\n"
            "    return pickle.loads(blob)  # secure_review: ignore SC03\n"
        )
        self.assertEqual(rules(source), ["SC05"])

    def test_bare_ignore_silences_the_line(self):
        source = (
            "import pickle\n"
            "def f(blob):\n"
            "    return pickle.loads(blob)  # secure_review: ignore\n"
        )
        self.assertEqual(rules(source), [])


class WalkTests(unittest.TestCase):
    def test_directory_walk_finds_python_files(self):
        found = list(sr.iter_python_files([os.path.join(ROOT, "demo")]))
        self.assertEqual(len(found), 2)
        self.assertTrue(all(path.endswith(".py") for path in found))

    def test_unparseable_file_is_reported_not_crashed(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = sr.main([os.path.join(ROOT, "tests", "broken_sample.py")])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
