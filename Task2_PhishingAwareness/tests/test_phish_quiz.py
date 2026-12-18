#!/usr/bin/env python3
"""Tests for the phishing awareness quiz. Standard library only."""

import io
import os
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import emails  # noqa: E402
import phish_quiz  # noqa: E402


class SampleTests(unittest.TestCase):
    def test_every_sample_is_complete(self):
        required = {
            "id", "from_name", "from_addr", "subject", "body", "links",
            "attachment", "verdict", "flags", "explanation",
        }
        for email in emails.EMAILS:
            self.assertEqual(required - set(email), set(), "sample %s" % email.get("id"))
            self.assertIn(email["verdict"], ("phishing", "legitimate"))
            self.assertTrue(email["explanation"].strip())

    def test_ids_are_unique(self):
        ids = [e["id"] for e in emails.EMAILS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_phishing_samples_have_flags_and_legit_ones_do_not(self):
        for email in emails.EMAILS:
            if email["verdict"] == "phishing":
                self.assertGreaterEqual(len(email["flags"]), 3, "sample %s" % email["id"])
            else:
                self.assertEqual(email["flags"], [], "sample %s" % email["id"])

    def test_mix_is_balanced(self):
        # A quiz with no legitimate samples teaches suspicion, not judgement.
        verdicts = [e["verdict"] for e in emails.EMAILS]
        self.assertGreaterEqual(verdicts.count("legitimate"), 2)
        self.assertGreaterEqual(verdicts.count("phishing"), 5)

    def test_no_real_urls(self):
        # Everything must stay on reserved example domains.
        for email in emails.EMAILS:
            for shown, target in email["links"]:
                self.assertIn("example", target, "sample %s" % email["id"])
                self.assertIn("example", shown, "sample %s" % email["id"])


class JudgeTests(unittest.TestCase):
    def test_accepts_common_answers(self):
        self.assertTrue(phish_quiz.judge("l", "legitimate"))
        self.assertTrue(phish_quiz.judge("yes", "legitimate"))
        self.assertTrue(phish_quiz.judge("p", "phishing"))
        self.assertTrue(phish_quiz.judge("phishing", "phishing"))

    def test_rejects_wrong_answer(self):
        self.assertFalse(phish_quiz.judge("l", "phishing"))

    def test_unclear_answer_is_none(self):
        self.assertIsNone(phish_quiz.judge("maybe", "phishing"))


class SelectionTests(unittest.TestCase):
    def test_only_filters(self):
        samples = phish_quiz.select_samples("2,6", shuffle=False)
        self.assertEqual([e["id"] for e in samples], [2, 6])

    def test_unknown_id_exits(self):
        with self.assertRaises(SystemExit):
            phish_quiz.select_samples("99", shuffle=False)

    def test_shuffle_keeps_all_samples(self):
        samples = phish_quiz.select_samples(None, shuffle=True)
        self.assertEqual(len(samples), len(emails.EMAILS))


class RunTests(unittest.TestCase):
    def test_demo_prints_every_sample(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            phish_quiz.main(["--demo", "--no-color"])
        output = buffer.getvalue()
        self.assertEqual(output.count("Verdict:"), len(emails.EMAILS))
        self.assertIn("7 phishing, 3 legitimate", output)

    def test_interactive_scoring(self):
        # Sample 1 is phishing and sample 2 is phishing; answer one right, one wrong.
        buffer = io.StringIO()
        with mock.patch("builtins.input", side_effect=["p", "l"]):
            with redirect_stdout(buffer):
                phish_quiz.main(["--only", "1,2", "--no-color", "--interactive"])
        output = buffer.getvalue()
        self.assertIn("Score: 1/2", output)
        self.assertIn("Correct.", output)
        self.assertIn("Not quite.", output)

    def test_interactive_stops_cleanly_at_eof(self):
        buffer = io.StringIO()
        with mock.patch("builtins.input", side_effect=["p", EOFError]):
            with redirect_stdout(buffer):
                phish_quiz.main(["--only", "1,2", "--no-color", "--interactive"])
        self.assertIn("Score: 1/1", buffer.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
