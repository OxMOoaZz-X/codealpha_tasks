#!/usr/bin/env python3
"""phish_quiz.py - a phishing awareness quiz you can actually finish in 10 minutes.

You are shown a synthetic email. You say whether it is phishing or legitimate.
Then every red flag is explained, whether you got it right or not, because the
goal is calibration rather than a score.

This is a reading exercise, not a lure builder. There is no template, no
credential page and no working link anywhere in this repository: the samples in
emails.py are invented and point at reserved example domains.

Usage:
    python3 phish_quiz.py                 # interactive
    python3 phish_quiz.py --demo          # print every sample with its answer
    python3 phish_quiz.py --only 2,6      # just those samples
    python3 phish_quiz.py --shuffle

Author: Moaz Alaa - CodeAlpha Cyber Security internship, Task 2.
"""

from __future__ import annotations

import argparse
import random
import sys
import textwrap

import emails

YES = {"y", "yes", "l", "legit", "legitimate", "1", "s", "safe"}
NO = {"n", "no", "p", "phish", "phishing", "2"}

RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
DIM = "\033[2m"


class Palette:
    """Colours only when someone is actually looking at a terminal."""

    def __init__(self, enabled):
        self.enabled = enabled

    def paint(self, text, code):
        if not self.enabled:
            return text
        return code + text + RESET

    def bold(self, text):
        return self.paint(text, BOLD)

    def red(self, text):
        return self.paint(text, RED)

    def green(self, text):
        return self.paint(text, GREEN)

    def yellow(self, text):
        return self.paint(text, YELLOW)

    def dim(self, text):
        return self.paint(text, DIM)


def wrap(text, width=72, indent="    "):
    return "\n".join(
        textwrap.fill(paragraph, width=width, initial_indent=indent,
                      subsequent_indent=indent)
        for paragraph in text.split("\n")
    )


def render_email(email, palette):
    """Show the message the way a mail client would, headers included."""
    lines = []
    lines.append("")
    lines.append(palette.bold("-" * 72))
    lines.append(palette.bold("Sample %d" % email["id"]))
    lines.append(palette.bold("-" * 72))
    lines.append("From:     %s <%s>" % (email["from_name"], email["from_addr"]))
    if email["reply_to"]:
        lines.append("Reply-To: %s" % email["reply_to"])
    lines.append("Subject:  %s" % email["subject"])
    if email["attachment"]:
        lines.append("Attach:   %s" % email["attachment"])
    lines.append("")
    for body_line in email["body"]:
        lines.append("  " + body_line)
    if email["links"]:
        lines.append("")
        lines.append(palette.dim("  (link targets, as the mail client would show them)"))
        for shown, target in email["links"]:
            lines.append(palette.dim("    %s -> %s" % (shown, target)))
    lines.append("")
    return "\n".join(lines)


def ask(prompt_text, palette):
    """Read one answer. Returns None at end of input."""
    try:
        return input(palette.bold(prompt_text)).strip().lower()
    except EOFError:
        print()
        return None


def judge(answer, verdict):
    """Map a typed answer to a verdict. Returns True/False/None (unclear)."""
    if answer in YES:
        guess = "legitimate"
    elif answer in NO:
        guess = "phishing"
    else:
        return None
    return guess == verdict


def reveal(email, correct, palette):
    """Print the verdict and every flag, right or wrong."""
    if correct:
        print(palette.green("  Correct."))
    elif correct is False:
        print(palette.red("  Not quite."))
    verdict_word = "PHISHING" if email["verdict"] == "phishing" else "LEGITIMATE"
    colour = palette.red if email["verdict"] == "phishing" else palette.green
    print("  Verdict: " + colour(verdict_word))
    print()
    if email["flags"]:
        print(palette.bold("  What gives it away:"))
        for flag in email["flags"]:
            print(wrap("* " + flag, indent="    "))
    else:
        print(palette.bold("  Why it is safe:"))
    print()
    print(palette.bold("  Why:"))
    print(wrap(email["explanation"]))
    print()


def run_interactive(samples, palette):
    score = 0
    asked = 0
    missed_flags = []

    for email in samples:
        print(render_email(email, palette))
        answer = ask("  Legitimate or phishing? [l/p] ", palette)
        if answer is None:
            print("  Input ended early - stopping here.")
            break
        correct = judge(answer, email["verdict"])
        if correct is None:
            print("  I did not understand that answer, counting it as a miss.")
        asked += 1
        if correct:
            score += 1
        else:
            missed_flags.extend(email["flags"])
        reveal(email, correct, palette)

    if asked == 0:
        print("No questions answered. Run with --demo to see the samples.")
        return

    print("=" * 72)
    print(palette.bold("Score: %d/%d" % (score, asked)))
    print("=" * 72)
    if missed_flags:
        print()
        print("The flags you missed, in one list. These are the ones to watch for:")
        for flag in missed_flags:
            print(wrap("- " + flag, indent="  "))
    print()
    print(wrap(
        "The habit worth keeping is not 'spot the fake'. It is: open the service "
        "yourself instead of following a link, and never act on urgency that a "
        "stranger created. That covers most of this list on its own."
    ))
    print()


def run_demo(samples, palette):
    for email in samples:
        print(render_email(email, palette))
        reveal(email, None, palette)
    print("=" * 72)
    print("%d samples: %d phishing, %d legitimate."
          % (len(samples),
             sum(1 for e in samples if e["verdict"] == "phishing"),
             sum(1 for e in samples if e["verdict"] == "legitimate")))
    print("=" * 72)


def select_samples(only, shuffle):
    samples = list(emails.EMAILS)
    if only:
        wanted = {int(part) for part in only.replace(" ", "").split(",") if part}
        unknown = wanted - {e["id"] for e in samples}
        if unknown:
            raise SystemExit("no sample with id(s): %s" % sorted(unknown))
        samples = [e for e in samples if e["id"] in wanted]
    if shuffle:
        random.shuffle(samples)
    return samples


def main(argv=None):
    parser = argparse.ArgumentParser(description="Phishing awareness quiz (synthetic samples).")
    parser.add_argument("--demo", action="store_true", help="show every sample with its answer")
    parser.add_argument("--interactive", action="store_true",
                        help="ask questions even when stdin is not a terminal")
    parser.add_argument("--only", metavar="IDS", help="comma-separated sample ids, e.g. 2,6")
    parser.add_argument("--shuffle", action="store_true", help="randomise the order")
    parser.add_argument("--no-color", action="store_true", help="plain output")
    args = parser.parse_args(argv)

    interactive = args.interactive or (sys.stdin.isatty() and not args.demo)
    palette = Palette(enabled=interactive and not args.no_color)
    samples = select_samples(args.only, args.shuffle)

    if not interactive and not args.demo:
        print("Standard input is not a terminal, so this would block.")
        print("Use --demo to print every sample with its answer.\n")
        run_demo(samples, palette)
        return 0

    print()
    print(palette.bold("Phishing awareness quiz"))
    print("%d synthetic emails. For each one: legitimate, or phishing?" % len(samples))
    print(palette.dim("Every sample is explained after your answer, right or wrong."))

    if args.demo:
        run_demo(samples, palette)
    else:
        run_interactive(samples, palette)
    return 0


if __name__ == "__main__":
    sys.exit(main())
