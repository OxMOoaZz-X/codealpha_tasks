#!/usr/bin/env python3
"""Build index.html (the GitHub Pages training page) from emails.py.

The quiz on the page uses the same ten synthetic samples as phish_quiz.py, so
there is one source of truth. Re-run after editing emails.py:

    python3 build_site.py
"""
import json
import os

from emails import EMAILS

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    with open(os.path.join(HERE, "site_template.html"), encoding="utf-8") as fh:
        template = fh.read()
    data = json.dumps(EMAILS, ensure_ascii=False).replace("</", "<\\/")
    page = template.replace("__EMAILS_JSON__", data)
    with open(os.path.join(HERE, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(page)
    print("wrote index.html with %d samples" % len(EMAILS))


if __name__ == "__main__":
    main()
