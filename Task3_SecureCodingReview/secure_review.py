#!/usr/bin/env python3
"""secure_review.py - a small static reviewer for Python, built around one idea:
a finding you cannot explain is a finding you should not ship.

It parses each file with the standard library's ast module (never by grepping
text), then reports places where user-controlled data reaches something
dangerous, or where a control is missing. Every finding carries a rule id, a
severity, the line, the code, and what to do instead.

It is deliberately narrow: eight rules, each one a pattern I can explain and a
fix I can show. It is not a replacement for Bandit or Semgrep, and the README
says so.

Usage:
    python3 secure_review.py demo/vulnerable_app.py
    python3 secure_review.py demo/                # every .py under a directory
    python3 secure_review.py demo/ --json
    python3 secure_review.py demo/ --min-severity high

Exit code is 1 when any high-severity finding is present, so it can run in CI.

Author: Moaz Alaa - CodeAlpha Cyber Security internship, Task 3.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}

SECRET_NAME = re.compile(
    r"(pass(word|wd)?|secret|api_?key|access_?key|auth_?token|private_?key)",
    re.IGNORECASE,
)

SQL_KEYWORDS = re.compile(
    r"\b(select|insert|update|delete|replace)\b[\s\S]*\b(from|into|set|where|values)\b",
    re.IGNORECASE,
)

# Values that are obviously not a real credential, so the demo files and
# documentation examples do not trip the rule.
PLACEHOLDER_HINTS = ("example", "changeme", "placeholder", "your-", "xxx", "<", "dummy")

RULES = {
    "SC01": ("Credential written into source", "high",
             "Read it from the environment or a secret store and fail loudly when it is missing."),
    "SC02": ("SQL built by string formatting", "high",
             "Pass values as query parameters: cursor.execute(sql, (value,))."),
    "SC03": ("Dynamic code execution (eval/exec)", "high",
             "Parse the input and allow a whitelist of operations, or remove the feature."),
    "SC04": ("Shell command built from a string", "high",
             "Pass an argument list with shell=False, and validate the arguments first."),
    "SC05": ("Unsafe deserialisation (pickle)", "high",
             "Use json for data. Never unpickle bytes you did not create."),
    "SC06": ("Weak hash for a security purpose (md5/sha1)", "medium",
             "Use hashlib.pbkdf2_hmac or argon2 with a per-password salt for passwords."),
    "SC07": ("Debug mode enabled in a call", "medium",
             "Default debug to False and read it from configuration, never hardcode True."),
    "SC08": ("File path used without a containment check", "high",
             "Resolve the path, then confirm it stays inside an allowed base directory."),
}


class Finding:
    def __init__(self, rule, line, code, detail=""):
        title, severity, fix = RULES[rule]
        self.rule = rule
        self.title = title
        self.severity = severity
        self.fix = fix
        self.line = line
        self.code = code.strip()
        self.detail = detail

    def as_dict(self):
        return {
            "rule": self.rule,
            "title": self.title,
            "severity": self.severity,
            "line": self.line,
            "code": self.code,
            "detail": self.detail,
            "fix": self.fix,
        }


class Reviewer(ast.NodeVisitor):
    """Walks one module and collects findings.

    `scopes` is a stack of parameter-name sets, so a rule can tell the
    difference between open("report.txt") and open(name) inside a function
    whose caller chose `name`.
    """

    def __init__(self, source):
        self.lines = source.splitlines()
        self.findings = []
        self.scopes = []

    # -- helpers ----------------------------------------------------------
    def snippet(self, node):
        segment = ast.get_source_segment(self.lines_source, node)
        return (segment or "").splitlines()[0] if segment else ""

    def add(self, rule, node, detail=""):
        line = getattr(node, "lineno", 0)
        code = ""
        if 0 < line <= len(self.lines):
            code = self.lines[line - 1]
        self.findings.append(Finding(rule, line, code, detail))

    def current_params(self):
        names = set()
        for scope in self.scopes:
            names |= scope
        return names

    # -- scope tracking ---------------------------------------------------
    def visit_FunctionDef(self, node):
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._visit_function(node)

    def _visit_function(self, node):
        args = node.args
        params = {a.arg for a in list(args.args) + list(args.kwonlyargs)}
        if args.vararg:
            params.add(args.vararg.arg)
        if args.kwarg:
            params.add(args.kwarg.arg)
        self.scopes.append(params)
        try:
            self.generic_visit(node)
        finally:
            self.scopes.pop()

    # -- rules ------------------------------------------------------------
    def visit_Assign(self, node):
        self._check_secret(node)
        self.generic_visit(node)

    def _check_secret(self, node):
        for target in node.targets:
            if not isinstance(target, ast.Name):
                continue
            if not SECRET_NAME.search(target.id):
                continue
            value = node.value
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            literal = value.value
            if len(literal) < 8:
                continue
            lowered = literal.lower()
            if any(hint in lowered for hint in PLACEHOLDER_HINTS):
                continue
            self.add("SC01", node, "assigned to %s" % target.id)

    def visit_Call(self, node):
        self._check_sql_format(node)
        self._check_eval(node)
        self._check_shell(node)
        self._check_pickle(node)
        self._check_weak_hash(node)
        self._check_debug(node)
        self._check_open(node)
        self.generic_visit(node)

    def _looks_like_sql(self, node):
        text = ast.get_source_segment(self.lines_source, node) or ""
        return bool(SQL_KEYWORDS.search(text))

    def visit_JoinedStr(self, node):
        # f-string that builds a statement - the value becomes syntax.
        if self._looks_like_sql(node):
            self.add("SC02", node, "an f-string builds the statement")
        self.generic_visit(node)

    def visit_BinOp(self, node):
        # "SELECT ... " + value, or "SELECT ... %s" % value
        if isinstance(node.op, (ast.Add, ast.Mod)) and self._looks_like_sql(node):
            self.add("SC02", node, "a concatenation or %-format builds the statement")
        self.generic_visit(node)

    def _check_sql_format(self, node):
        # "SELECT ... {}".format(value)
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "format":
            if isinstance(func.value, ast.Constant) and isinstance(func.value.value, str):
                if SQL_KEYWORDS.search(func.value.value):
                    self.add("SC02", node, "str.format() builds the statement")

    def _check_eval(self, node):
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            self.add("SC03", node, "%s() on input" % node.func.id)

    def _check_shell(self, node):
        func = node.func
        if isinstance(func, ast.Attribute):
            if func.attr in {"system", "popen"} and isinstance(func.value, ast.Name) \
                    and func.value.id == "os":
                self.add("SC04", node, "os.%s() runs a shell" % func.attr)
                return
            if func.attr in {"run", "call", "check_output", "Popen"}:
                for keyword in node.keywords:
                    if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) \
                            and keyword.value.value is True:
                        self.add("SC04", node, "shell=True")
                        return

    def _check_pickle(self, node):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"load", "loads"}:
            if isinstance(func.value, ast.Name) and func.value.id == "pickle":
                self.add("SC05", node, "pickle.%s()" % func.attr)

    def _check_weak_hash(self, node):
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in {"md5", "sha1"}:
            if isinstance(func.value, ast.Name) and func.value.id == "hashlib":
                self.add("SC06", node, "hashlib.%s()" % func.attr)

    def _check_debug(self, node):
        for keyword in node.keywords:
            if keyword.arg == "debug" and isinstance(keyword.value, ast.Constant) \
                    and keyword.value.value is True:
                self.add("SC07", node, "debug=True")

    def _check_open(self, node):
        if not (isinstance(node.func, ast.Name) and node.func.id == "open"):
            return
        if not node.args:
            return
        first = node.args[0]
        if isinstance(first, ast.Name) and first.id in self.current_params():
            self.add("SC08", node, "open() on the parameter %r" % first.id)

    # set by review_source()
    lines_source = ""


SUPPRESSION = re.compile(r"secure_review:\s*ignore(?:\s+(SC\d\d))?")


def suppressed(source, finding):
    """A reviewer may disagree with a rule on a specific line.

    Writing '# secure_review: ignore SC08' on that line records the decision in
    the code, where the next reader will see it, instead of in a config file
    nobody opens. A bare '# secure_review: ignore' silences every rule on the
    line.
    """
    lines = source.splitlines()
    if not (0 < finding.line <= len(lines)):
        return False
    match = SUPPRESSION.search(lines[finding.line - 1])
    if not match:
        return False
    return match.group(1) in (None, finding.rule)


def review_source(source, filename="<string>"):
    """Return the list of findings for one module's source text."""
    tree = ast.parse(source, filename=filename)
    reviewer = Reviewer(source)
    reviewer.lines_source = source
    reviewer.visit(tree)
    findings = [f for f in reviewer.findings if not suppressed(source, f)]
    unique = {}
    for finding in findings:
        unique.setdefault((finding.line, finding.rule), finding)
    return sorted(unique.values(), key=lambda f: (f.line, f.rule))


def review_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return review_source(handle.read(), filename=path)


def iter_python_files(paths):
    for path in paths:
        if os.path.isdir(path):
            for root, _dirs, files in os.walk(path):
                for name in sorted(files):
                    if name.endswith(".py"):
                        yield os.path.join(root, name)
        else:
            yield path


def format_text(results, min_severity="low"):
    lines = []
    total = 0
    by_severity = {"high": 0, "medium": 0, "low": 0}
    for path, findings in results:
        shown = [f for f in findings if SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[min_severity]]
        if not shown:
            continue
        lines.append("")
        lines.append(path)
        lines.append("-" * min(len(path), 72))
        for finding in shown:
            total += 1
            by_severity[finding.severity] += 1
            lines.append(
                "  %-6s %s  line %-4d %s"
                % (finding.severity.upper(), finding.rule, finding.line, finding.title)
            )
            if finding.code:
                code = finding.code if len(finding.code) <= 78 else finding.code[:75] + "..."
                lines.append("         " + code)
            if finding.detail:
                lines.append("         why: " + finding.detail)
            lines.append("         fix: " + finding.fix)
    lines.append("")
    lines.append(
        "%d finding(s): %d high, %d medium, %d low"
        % (total, by_severity["high"], by_severity["medium"], by_severity["low"])
    )
    return "\n".join(lines), total, by_severity


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Small AST-based static reviewer for Python (defensive, educational)."
    )
    parser.add_argument("paths", nargs="+", help="files or directories to review")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--min-severity", default="low",
                        choices=["low", "medium", "high"], help="hide findings below this")
    parser.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "none"],
                        help="exit 1 when a finding at this severity or above is present")
    args = parser.parse_args(argv)

    results = []
    for path in iter_python_files(args.paths):
        try:
            results.append((path, review_file(path)))
        except SyntaxError as exc:
            print("%s: could not parse: %s" % (path, exc), file=sys.stderr)

    if args.json:
        payload = {
            "files": [{"path": path, "findings": [f.as_dict() for f in findings]}
                      for path, findings in results],
        }
        print(json.dumps(payload, indent=2))
        highest = max((SEVERITY_ORDER[f.severity] for _, fs in results for f in fs), default=0)
    else:
        text, _total, by_severity = format_text(results, args.min_severity)
        print(text)
        highest = 0
        for severity, count in by_severity.items():
            if count:
                highest = max(highest, SEVERITY_ORDER[severity])

    if args.fail_on == "none":
        return 0
    return 1 if highest >= SEVERITY_ORDER[args.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
