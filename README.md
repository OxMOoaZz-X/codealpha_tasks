# CodeAlpha Cyber Security Internship

Three tasks completed during the CodeAlpha Cyber Security internship (November 2026 batch) by **Moaz Alaa**.

| # | Task | What it does | Tools | Links |
|---|------|--------------|-------|-------|
| 1 | [Network Sniffer](Task1_NetworkSniffer/) | Captures live traffic or reads a `.pcap`, decodes Ethernet, IPv4, TCP, UDP and ICMP headers, and reports cleartext traffic, port-scan patterns and checksum issues | Python, Scapy, Npcap | [Code](Task1_NetworkSniffer/) |
| 2 | [Phishing Awareness Training](Task2_PhishingAwareness/) | Interactive training page: phishing types, a sample email with clickable red flags, three real-world attacks, and a 10-email quiz with explanations | HTML, JavaScript, GitHub Pages | [Live page](https://oxmooazz-x.github.io/CodeAlpha_PhishingAwareness/) · [Code](Task2_PhishingAwareness/) |
| 3 | [Secure Coding Review](Task3_SecureCodingReview/) | Review of a Python app with nine planted vulnerabilities, using Bandit, an AST-based reviewer and manual review, then fixed and re-scanned | Python, Bandit, `ast` | [Report](Task3_SecureCodingReview/REPORT.md) · [Code](Task3_SecureCodingReview/) |

## Highlights

**Task 1 - Network Sniffer**
- Hand-written parsers for every header shown, with live capture on Windows through Scapy and Npcap.
- In a live capture, a plain HTTP request and its response were fully readable, while HTTPS showed only encrypted bytes.
- Recognises checksum offloading: outgoing packets captured before the network card fills in the checksum are reported as offloading, not corruption.

**Task 2 - Phishing Awareness Training**
- Real cases with sources: Twitter 2020 (phone-based attack on staff), the Google and Facebook fake-invoice fraud (2013-2015), and the RSA SecurID breach (2011).
- Three of the ten quiz emails are legitimate on purpose, so the quiz tests judgement rather than suspicion.

**Task 3 - Secure Coding Review**
- Weaknesses covered: SQL injection, hardcoded secrets, MD5 password hashing, `eval()`, `pickle`, shell command injection, path traversal and debug mode.
- Bandit found 7 of the 9; it missed a hardcoded API key, the path traversal and `debug=True`.
- After the fixes: 0 findings from the reviewer, and no high or medium findings from Bandit.

## Running the tasks

Each folder has its own README with full instructions. Quick start:

```bash
# Task 1 - analyse the sample capture (no extra packages needed)
cd Task1_NetworkSniffer
python sniffer.py --read sample/sample_traffic.pcap

# Task 2 - open index.html in a browser, or run the terminal quiz
cd Task2_PhishingAwareness
python phish_quiz.py

# Task 3 - scan the vulnerable and fixed versions
cd Task3_SecureCodingReview
python secure_review.py demo/vulnerable_app.py
python secure_review.py demo/secure_app.py
```

Every task has unit tests: `python -m unittest discover -s tests`

## Ethics

The sniffer was only run on my own machine and network. The phishing samples are synthetic and use reserved example domains. The vulnerable code in Task 3 is a deliberate training sample, and its credentials are fake.

## Contact

[GitHub](https://github.com/OxMOoaZz-X)
