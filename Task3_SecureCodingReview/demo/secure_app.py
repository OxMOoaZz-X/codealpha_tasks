#!/usr/bin/env python3
"""The fixed version of vulnerable_app.py.

Same functions, same behaviour for legitimate input, one weakness closed per
rule. Run it to see the fixes work:

    python3 demo/secure_app.py

Each function says what it replaced, so the two files can be read side by side.
"""

import ast
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import subprocess
from pathlib import Path

# SC01 - no credential in source. The key is read from the environment, and the
# service refuses to start without it, so a missing secret fails loudly instead
# of silently falling back to a default that ends up in production.
API_KEY = None

PBKDF2_ITERATIONS = 200_000
HOST_PATTERN = re.compile(r"^[A-Za-z0-9.\-]{1,253}$")
REPORT_DIR = Path(__file__).resolve().parent


def require_api_key():
    """Fail at startup, not at the first request that needs the key."""
    global API_KEY
    API_KEY = os.environ.get("APP_API_KEY")
    if not API_KEY:
        raise RuntimeError("APP_API_KEY is not set")
    return API_KEY


def hash_password(password):
    """SC06 - salted PBKDF2 with a per-password salt, stored with its parameters.

    The stored string carries the algorithm, iteration count and salt so that a
    future increase in cost does not invalidate existing hashes.
    """
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        PBKDF2_ITERATIONS,
        salt.hex(),
        digest.hex(),
    )


def verify_password(password, stored):
    """Compare in constant time so the check does not leak the hash byte by byte."""
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
    )
    return hmac.compare_digest(digest.hex(), digest_hex)


def get_user(conn, username):
    """SC02 - the value travels as a parameter, never as SQL text.

    The database driver sends it separately from the statement, so there is no
    point at which input can become syntax.
    """
    return conn.execute(
        "SELECT id, username, role FROM users WHERE username = ?", (username,)
    ).fetchall()


def load_profile(blob):
    """SC05 - JSON parses data. It cannot construct objects or run code."""
    if len(blob) > 64 * 1024:
        raise ValueError("profile blob is larger than the accepted limit")
    return json.loads(blob.decode("utf-8"))


ALLOWED_BINARY_OPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Pow, ast.Mod)


def calculate(expr):
    """SC03 - a small evaluator that accepts numbers and arithmetic, nothing else.

    Every node is checked against a whitelist before anything is computed. The
    expression never reaches eval().
    """
    tree = ast.parse(expr, mode="eval")

    def walk(node):
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ALLOWED_BINARY_OPS):
            return _apply(node.op, walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            return -walk(node.operand)
        raise ValueError("unsupported expression: %s" % type(node).__name__)

    return walk(tree)


def _apply(op, left, right):
    if isinstance(op, ast.Add):
        return left + right
    if isinstance(op, ast.Sub):
        return left - right
    if isinstance(op, ast.Mult):
        return left * right
    if isinstance(op, ast.Div):
        return left / right
    if isinstance(op, ast.Pow):
        return left ** right
    return left % right


def ping(host):
    """SC04 - no shell, and the host is checked against a strict pattern first.

    With shell=False the argument list is passed to the program directly, so
    nothing in it is interpreted as a command.
    """
    if not HOST_PATTERN.match(host):
        raise ValueError("invalid host: %r" % host)
    result = subprocess.run(
        ["ping", "-c", "1", host],
        shell=False,
        capture_output=True,
        timeout=5,
        check=False,
    )
    return result.returncode


def read_report(name):
    """SC08 - resolve the path, then prove it stays inside the report directory.

    Resolution happens before the check, so '..' and symlinks are already
    collapsed when the comparison is made.
    """
    base = REPORT_DIR
    candidate = (base / name).resolve()
    if base not in candidate.parents and candidate != base:
        raise ValueError("path escapes the report directory")
    if not candidate.is_file():
        raise FileNotFoundError(name)
    return candidate.read_text()


def serve(debug=False):
    """SC07 - debug defaults to off and can only be switched on explicitly."""
    return {"debug": debug, "status": "not actually serving anything"}


def main():
    require_api_key()
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(1, "moaz", "intern"), (2, "sara", "analyst")],
    )

    stored = hash_password("synthetic-password")
    print("password hash (pbkdf2):", stored.split("$")[0], "...")
    print("verify correct password:", verify_password("synthetic-password", stored))
    print("verify wrong password:  ", verify_password("wrong", stored))
    print("lookup moaz:", get_user(conn, "moaz"))
    print("lookup injection attempt:", get_user(conn, "' OR '1'='1"))
    print("calculate 2+2:", calculate("2 + 2"))
    print("profile:", load_profile(json.dumps({"name": "moaz"}).encode()))
    try:
        print("ping:", ping("127.0.0.1"))
    except (FileNotFoundError, subprocess.SubprocessError) as exc:
        print("ping: skipped (%s)" % exc)
    print("serve:", serve())


if __name__ == "__main__":
    os.environ.setdefault("APP_API_KEY", "demo-only-value")
    main()
