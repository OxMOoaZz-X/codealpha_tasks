# Task 3 - Secure Coding Review

**CodeAlpha Cyber Security Internship · Moaz Alaa · December 2026**

## Objective

Review a Python application for security vulnerabilities using static analysis
tools and manual inspection, then recommend and apply secure coding fixes.

Two static analysers were used: **Bandit** (the standard open-source Python
security linter) and **`secure_review.py`**, a small AST-based reviewer written
for this task so that each rule could be explained and tested.

## What was built

`secure_review.py` parses Python with `ast` and reports eight patterns. Each
finding has a rule id, a severity, the line, the code, and the fix.

| Rule | Severity | Pattern |
| --- | --- | --- |
| SC01 | high | credential written into source |
| SC02 | high | SQL assembled by f-string, `+`, `%` or `.format()` |
| SC03 | high | `eval()` / `exec()` on a value |
| SC04 | high | `os.system`, `os.popen`, `subprocess(shell=True)` |
| SC05 | high | `pickle.load` / `pickle.loads` |
| SC06 | medium | `hashlib.md5` / `sha1` |
| SC07 | medium | `debug=True` |
| SC08 | high | `open()` on a path received as a parameter |

Two demo files go with it: `demo/vulnerable_app.py`, a small user-lookup service
with one weakness planted per rule, and `demo/secure_app.py`, the same functions
fixed. Both run on their own.

## Review of the sample application

Nine findings across eight rules (SC01 twice, two credentials).

| Line | Rule | Issue | Fix applied in `secure_app.py` |
| --- | --- | --- | --- |
| 23, 24 | SC01 | DB password and API key in source | read from the environment, refuse to start if missing |
| 29 | SC06 | MD5 for password hashing | `pbkdf2_hmac('sha256', …, 200000)` with a 16-byte per-password salt, stored with its parameters |
| 34 | SC02 | `f"… WHERE username = '{username}'"` | parameterised query: `execute(sql, (username,))` |
| 40 | SC05 | `pickle.loads` on data | `json.loads` with a 64 KB size limit |
| 45 | SC03 | `eval(expr)` | a whitelist evaluator over `ast` that accepts numbers and arithmetic only |
| 50 | SC04 | `os.system("ping -c 1 " + host)` | `subprocess.run([...], shell=False)` after a strict host pattern |
| 55 | SC08 | `open(name)` on a caller-supplied path | resolve, then confirm the path stays inside a base directory |
| 76 | SC07 | `serve(debug=True)` | `debug=False` by default |

The interesting column is the last one. Parameterising the query is a one-line
change; replacing `eval` with a whitelist evaluator is a design decision, because
the safe version of "evaluate this expression" is a small language, not a filter.

## Bandit: before and after

Bandit 1.9 was run on both demo files. Full output is in `bandit/`.

```
bandit -r demo/vulnerable_app.py   ->  7 issues: 2 high, 3 medium, 2 low
bandit -r demo/secure_app.py       ->  3 issues: 0 high, 0 medium, 3 low
```

| Weakness (line) | Bandit | secure_review.py |
| --- | --- | --- |
| DB password in source (23) | B105, low | SC01 |
| API key in source (24) | missed | SC01 |
| MD5 password hash (29) | B324, high | SC06 |
| SQL built with f-string (34) | B608, medium | SC02 |
| `pickle.loads` (40) | B301, medium (+ B403 on the import) | SC05 |
| `eval()` (45) | B307, medium | SC03 |
| `os.system` with concatenation (50) | B605, high | SC04 |
| `open()` on caller's path (55) | missed | SC08 |
| `debug=True` (76) | missed (B201 only matches Flask's `app.run`) | SC07 |

The three low findings left on `secure_app.py` are all about the fixed `ping()`
function: importing `subprocess` (B404), calling `ping` by name rather than full
path (B607), and a reminder to validate input to subprocess (B603). The input is
already validated against a strict host pattern and `shell=False` is set, so
these were reviewed and accepted rather than suppressed.

Neither tool is enough alone: Bandit has far more rules, but missed three of the
planted weaknesses here. Manual review is what confirms which findings are real.

## How the reviewer was tested

Nineteen unit tests, standard library only:

```
python3 -m unittest discover -s tests
Ran 19 tests - OK
```

1. **End to end on the demos.** The vulnerable file must produce exactly the
   nine expected findings, and the fixed file must produce none.
2. **Per-rule pairs.** Each rule has a positive and a negative case:
   `execute(sql, (value,))` is not flagged but `execute(f"...{value}")` is;
   `pbkdf2_hmac` is not flagged but `md5` is; `shell=False` is not flagged but
   `shell=True` is; `open("report.txt")` is not flagged but `open(name)` inside
   `def read(name)` is.
3. **CLI behaviour.** Exit code 1 on high findings, 0 when clean, and a JSON
   output with the fields the fix needs.
4. **Bad input.** A file that does not parse is reported and skipped.

Run over Tasks 1 and 2, the reviewer reports three SC08 findings, all on file
paths that come from the command line. Those are false positives by design: the
rule cannot tell a web request from `sys.argv`, so it flags the shape and a
`# secure_review: ignore SC08` comment records the human decision on the line.

## Result

- 9 findings on the vulnerable sample, 0 on the fixed one (`secure_review.py`).
- Bandit: 7 issues before (2 high), 3 low after, all reviewed.
- 19 tests passing.
- Exit code usable in CI as-is.

## Limitations

- Eight rules against hundreds in Bandit or Semgrep. This is a teaching reviewer,
  not a replacement.
- No interprocedural data flow. SC02 flags assembly whether or not the string ever
  reaches a database, which trades precision for recall on purpose.
- SC08 has a known false-positive class: any CLI tool that opens a path it was
  given.
- Python only, and only syntax its own interpreter can parse.

## Key takeaways

- A scanner is a starting point. Bandit and the custom reviewer each caught
  things the other missed, and manual review decided what was real.
- Secure fixes are often longer than the vulnerable code: `eval` is one line, a
  whitelist evaluator is about thirty. That is a design decision, not a patch.
