# Secure Coding Review

A secure code review of a sample Python app, using **Bandit** plus a small static reviewer for Python that reports dangerous patterns with a rule
id, a severity, the offending line, and the fix. It reads code with `ast`, not
with regular expressions over text, so it knows the difference between a string
that looks like SQL and a string that is passed to a query.

Built as Task 3 of the CodeAlpha Cyber Security internship.

## What it does

Eight rules, each one a pattern worth interrupting a review for:

| Rule | Severity | Finds |
| --- | --- | --- |
| SC01 | high | a credential written into source |
| SC02 | high | SQL assembled with an f-string, `+`, `%` or `.format()` |
| SC03 | high | `eval()` or `exec()` on a value |
| SC04 | high | `os.system`, `os.popen`, or `subprocess` with `shell=True` |
| SC05 | high | `pickle.load` / `pickle.loads` |
| SC06 | medium | `hashlib.md5` / `sha1` |
| SC07 | medium | `debug=True` in a call |
| SC08 | high | `open()` on a path the function received as a parameter |

Every finding carries a fix, because "this is bad" is not a review comment.

## Files

```
secure_review.py            the reviewer
demo/vulnerable_app.py      a deliberately insecure sample, nine weaknesses
demo/secure_app.py          the same functions, fixed
bandit/                     Bandit output, before and after the fixes
REPORT.md / REPORT.pdf      findings, fixes and the Bandit comparison
tests/test_secure_review.py 19 tests
```

## Requirements

Python 3.8 or newer. Standard library only.

## Run it

```bash
python3 secure_review.py demo/vulnerable_app.py
```

```
demo/vulnerable_app.py
----------------------
  HIGH   SC02  line 34   SQL built by string formatting
         query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
         why: an f-string builds the statement
         fix: Pass values as query parameters: cursor.execute(sql, (value,)).
  HIGH   SC05  line 40   Unsafe deserialisation (pickle)
         return pickle.loads(blob)
         why: pickle.loads()
         fix: Use json for data. Never unpickle bytes you did not create.
  ...
9 finding(s): 7 high, 2 medium, 0 low
```

Then the fixed version:

```bash
python3 secure_review.py demo/secure_app.py
# 0 finding(s): 0 high, 0 medium, 0 low
```

Both demo files run on their own, so the difference can be seen working and not
just read:

```bash
python3 demo/vulnerable_app.py
python3 demo/secure_app.py
```

## Bandit comparison

```bash
pip install bandit
bandit -r demo/vulnerable_app.py   # 7 issues: 2 high, 3 medium, 2 low
bandit -r demo/secure_app.py       # 3 low, all reviewed and accepted (see REPORT.md)
```

Bandit missed three of the nine planted weaknesses (a second hardcoded key, the
path traversal and `debug=True`); `secure_review.py` missed none of them, but has
eight rules against Bandit's many. Use both, then review by hand.

## Options

| Flag | Meaning |
| --- | --- |
| `--json` | machine-readable findings |
| `--min-severity low\|medium\|high` | hide findings below this |
| `--fail-on low\|medium\|high\|none` | exit 1 at this severity (default `high`) |

Accepts files or directories; directories are walked for `.py` files.

```bash
python3 secure_review.py . --min-severity medium
python3 secure_review.py demo/ --json
```

The non-zero exit code on high findings means it can sit in a pre-commit hook or
a CI step without any extra glue.

## Silencing a rule you disagree with

A reviewer sometimes has a reason the tool cannot see. Write it on the line:

```python
path = sys.argv[1]
with open(path) as handle:   # secure_review: ignore SC08
    ...
```

`# secure_review: ignore` alone silences every rule on that line. The decision
stays in the code, where the next reader will find it, rather than in a config
file nobody opens.

## How the rules work

Two mechanisms, and the choice between them is the interesting part.

**Assignment and call inspection** covers SC01, SC03, SC04, SC05, SC06, SC07:
walk the tree, look at each assignment target name and each call's function and
keywords. `hashlib.md5(...)` is a specific attribute on a specific module, so
this is exact.

**Scope tracking** covers SC08. The reviewer keeps a stack of parameter names
while it descends into functions, so `open("report.txt")` is ignored while
`open(name)` inside `def read(name)` is reported. Without that stack the rule
would fire on every `open()` in every file, which is the fastest way to make a
tool people stop running.

**String assembly** covers SC02. Any f-string, concatenation or `%` format whose
source contains both a statement verb and a clause keyword is reported, whether
or not it is passed to `execute()`. That is broader than strictly necessary and
it is a deliberate trade: a missed injection costs more than a false alarm on a
log message.

## Tests

```bash
python3 -m unittest discover -s tests
```

Nineteen tests. They pin the full rule set against the vulnerable demo, pin a
clean result on the fixed demo, check the CLI exit codes and JSON shape, and
cover each rule with a positive and a negative case: parameterised queries are
not flagged, `pbkdf2_hmac` is not flagged, `shell=False` is not flagged,
placeholder secrets are not flagged, `open()` on a literal is not flagged, and
each suppression form behaves as described. One test feeds it a file that does
not parse and checks that it reports and continues instead of crashing.

## Limits, stated plainly

- Eight rules is a short list. Bandit and Semgrep cover hundreds; this covers
  the eight I can explain and fix without looking anything up. Use them on real
  code.
- No data-flow analysis across functions. SC02 flags assembly, not reachability,
  so it cannot tell whether the assembled string ever reaches a database.
- SC08 reports `open()` on a parameter. For a CLI tool that is normal and the
  finding is a false alarm. It is a prompt to check the trust boundary, not a
  verdict, and the suppression comment exists for exactly that.
- It only understands Python, and only the syntax its own Python version can
  parse.
