# Phishing Awareness Training

An interactive training page that teaches how to recognise phishing emails, fake
websites and social engineering, with three real-world cases and a ten-email
quiz that explains every answer.

Built as Task 2 of the CodeAlpha Cyber Security internship.

**Live page:** `https://OxMOoaZz-X.github.io/CodeAlpha_PhishingAwareness/`

## What is in here

```
index.html             the training page (open it in any browser)
site_template.html     page source; build_site.py fills in the quiz data
build_site.py          rebuilds index.html from emails.py
emails.py              ten synthetic emails, each with its flags and explanation
phish_quiz.py          the same quiz in the terminal
CHECKLIST.md           one-page red flag reference
tests/test_phish_quiz.py   14 tests
```

## The page

1. What phishing is
2. Types: email, spear, whaling/BEC, smishing, vishing, clone
3. Red flags: a sample email where each suspicious part explains itself on click
4. Social engineering tricks
5. Real cases: Twitter 2020, Google/Facebook 2013-15, RSA 2011 (sources linked)
6. Quiz: ten emails, three of them legitimate on purpose
7. What to do if you already clicked

There is no lure builder here, no credential page and no working link. Every
address is invented and every URL sits on a reserved example domain.

## Publish it with GitHub Pages

After pushing the repo: **Settings > Pages > Source: Deploy from a branch >
Branch: `main`, folder `/ (root)` > Save.** The link appears at the top of that
page within a minute or two.

## Terminal version

### Requirements

Python 3.8 or newer. No third-party packages.

### Run it

```bash
python3 phish_quiz.py
```

You get one email at a time:

```
------------------------------------------------------------------------
Sample 3
------------------------------------------------------------------------
From:     IT Service Desk <it-support@examp1e-corp.com>
Subject:  Action required: password expires today

  Hello,

  Your password expires today. If you do not reset it before 17:00 you
  will lose access to email and shared drives.

  Reset your password here: https://examp1e-corp.com.reset-portal.example

  (link targets, as the mail client would show them)
    https://examp1e-corp.com.reset-portal.example -> examp1e-corp.com.reset-portal.example

  Legitimate or phishing? [l/p]
```

Answer `l` or `p`, and it tells you the verdict, every red flag, and why:

```
  Not quite.
  Verdict: PHISHING

  What gives it away:
    * Subdomain trick: the real domain is reset-portal.example, not examp1e-corp.com.
    * Lookalike 'examp1e-corp' with a digit 1.
    * Deadline pressure set to today.
    * No ticket number, no reference, nothing you could verify against.

  Why:
    Read a domain from the right. 'examp1e-corp.com.reset-portal.example'
    is owned by reset-portal.example; everything to its left is just a
    label the attacker chose to look convincing.
```

At the end you get a score and one consolidated list of the flags you missed,
which is the part worth reading twice.

## Options

| Flag | Meaning |
| --- | --- |
| `--demo` | print every sample with its answer, no typing |
| `--only 2,6` | only those sample ids |
| `--shuffle` | random order |
| `--no-color` | plain output |
| `--interactive` | ask questions even when stdin is not a terminal |

```bash
python3 phish_quiz.py --demo --no-color
python3 phish_quiz.py --only 2,6,8
```

## Using it with a group

The quiz is the natural centre of a short session: run it individually first,
then go through the samples where people disagreed. Sample 4 and sample 10 exist
to make that discussion possible, because the disagreement usually turns out to
be about "this looks like marketing" rather than about links.

`CHECKLIST.md` is the handout. Keep it to one page or nobody reads it.

## Tests

```bash
python3 -m unittest discover -s tests
```

Fourteen tests. They check that every sample is structurally complete, that
phishing samples carry at least three flags and legitimate ones carry none, that
the set stays balanced, that every link stays on a reserved domain, that the
answer parser accepts the obvious inputs, and that the interactive loop scores
correctly and stops cleanly when input ends.

## Limits

- Ten samples is a practice set, not a curriculum. It cannot cover every attack
  shape, and it says nothing about how a person behaves under real pressure.
- The samples are text. Real phishing arrives with images, tracking pixels and a
  sending infrastructure, and none of that is represented here.
- Reading skills do not replace technical controls. SPF, DKIM, DMARC, link
  scanning and MFA stop far more attacks than any amount of training.
