# Task 2 - Phishing Awareness Training

**CodeAlpha Cyber Security Internship · Moaz Alaa · December 2026**

## Objective

Create a training module that teaches people to recognise phishing emails, fake
websites and social engineering, using real-world examples and an interactive
quiz.

## Deliverable

An interactive training page (`index.html`, hosted on GitHub Pages) with seven
sections, plus a terminal version of the same quiz (`phish_quiz.py`) and a
one-page checklist (`CHECKLIST.md`).

| Section | Content |
| --- | --- |
| 1. What it is | Definition and the three things phishing wants: a credential, money, or code execution |
| 2. Types | Email, spear phishing, whaling/BEC, smishing, vishing, clone phishing |
| 3. Red flags | A clickable sample email: each suspicious part explains itself |
| 4. Tricks | Urgency, authority, fear, greed/curiosity, secrecy |
| 5. Real cases | Twitter 2020, Google/Facebook invoice fraud 2013-15, RSA 2011, with sources |
| 6. Quiz | Ten emails, verdict, explanation, score, review of misses |
| 7. If you clicked | Response steps and how to report in Gmail and Outlook |

## Real-world cases (sources linked on the page)

- **Twitter, July 2020 (vishing).** Attackers called employees posing as the
  internal IT help desk and sent them to a fake VPN login page, then hijacked
  high-profile accounts for a bitcoin scam. Source: New York DFS report.
- **Google and Facebook, 2013-2015 (BEC).** Fake invoices in the name of a real
  supplier, Quanta Computer; about $23M and $99M paid. Source: CyberScoop.
- **RSA, 2011 (spear phishing).** An email with "2011 Recruitment plan.xls"
  was retrieved from junk and opened; a Flash exploit installed a backdoor.
  Source: Dark Reading.

## Design decisions

- **Three of the ten quiz emails are legitimate.** A quiz made only of attacks
  teaches suspicion, not judgement.
- **Every answer is explained,** right or wrong, so a lucky guess becomes a
  recognised pattern.
- **Nothing is reusable as a lure.** Every sample is invented, every link is on
  a reserved example domain, and a test fails if a real URL is added.
- **One source of truth.** `build_site.py` builds the page's quiz from
  `emails.py`, the same data the terminal quiz uses.

## Testing

```bash
python3 -m unittest discover -s tests
Ran 14 tests - OK
```

The tests check that every sample is complete, phishing samples carry at least
three flags and legitimate ones none, every link stays on a reserved domain, and
the terminal quiz scores correctly. The web page was checked in a headless
browser: all ten questions answer, score, and reset with no script errors.

## Limits

- Ten samples is a practice set, not a curriculum.
- Text only: no images, tracking pixels or sending infrastructure.
- Training is one layer. SPF, DKIM, DMARC, link scanning and MFA stop more
  attacks than any quiz.
