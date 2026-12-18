#!/usr/bin/env python3
"""TRAINING TARGET - deliberately insecure. Do not deploy this anywhere.

This is the "before" file for the secure coding review. It is a small user
lookup service with eight planted weaknesses, one per rule in secure_review.py.
It exists so the reviewer has something real to find, and so the fixed version
in secure_app.py can be compared against it line by line.

Nothing here is an exploit. The demo at the bottom runs on synthetic rows in an
in-memory database and never touches the network or the filesystem beyond the
one file it is asked to read.

Every weakness is marked with a comment naming the rule, so a reader can match
the code to the finding.
"""

import hashlib
import os
import pickle
import sqlite3

# SC01 - credential in source
DB_PASSWORD = "S3cr3tP@ssw0rd!"
API_KEY = "sk_live_9f8a7b6c5d4e3f2a1b"


def hash_password(password):
    """SC06 - MD5 is fast by design, which is exactly wrong for passwords."""
    return hashlib.md5(password.encode()).hexdigest()


def get_user(conn, username):
    """SC02 - the username is pasted straight into the SQL text."""
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchall()


def load_profile(blob):
    """SC05 - unpickling runs code. Never unpickle data you did not create."""
    return pickle.loads(blob)


def calculate(expr):
    """SC03 - eval on input is arbitrary code execution with extra steps."""
    return eval(expr)


def ping(host):
    """SC04 - string built into a shell command."""
    return os.system("ping -c 1 " + host)


def read_report(name):
    """SC08 - the path comes from the caller with no containment check."""
    with open(name) as handle:
        return handle.read()


def serve(debug=False):
    """Pretend entry point, so the debug flag has somewhere to live."""
    return {"debug": debug, "status": "not actually serving anything"}


def main():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(1, "moaz", "intern"), (2, "sara", "analyst")],
    )
    print("password hash (md5):", hash_password("synthetic-password"))
    print("lookup moaz:", get_user(conn, "moaz"))
    print("calculate 2+2:", calculate("2 + 2"))
    print("profile:", load_profile(pickle.dumps({"name": "moaz", "role": "intern"})))
    print("ping:", ping("127.0.0.1"))
    print("serve:", serve(debug=True))


if __name__ == "__main__":
    main()
