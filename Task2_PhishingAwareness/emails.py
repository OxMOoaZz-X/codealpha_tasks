"""Synthetic email samples for the phishing awareness quiz.

Every message below is invented. The domains are fictional or reserved
(example.com, example.org and lookalikes of them), the links go nowhere, and
none of the names belong to real people. Nothing here is a working lure: there
is no credential page, no tracking pixel and no attachment. It is a set of
examples to practise reading, which is the whole point of an awareness exercise.
"""

# Each entry: sender, subject, body lines, links, attachment, verdict, flags,
# explanation. `flags` is what a careful reader should be able to point at.
EMAILS = [
    {
        "id": 1,
        "from_name": "Secure Bank Support",
        "from_addr": "support@secure-examp1e-bank.com",
        "reply_to": None,
        "subject": "URGENT: Your account will be suspended in 24 hours",
        "body": [
            "Dear Customer,",
            "",
            "We detected unusual activity on your account. To avoid permanent",
            "suspension you must confirm your identity within 24 hours.",
            "",
            "Confirm now: http://examp1e-bank-verify.example/login",
            "",
            "Secure Bank Security Team",
        ],
        "links": [("http://examp1e-bank-verify.example/login", "examp1e-bank-verify.example")],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "Lookalike domain: 'examp1e-bank' uses the digit 1 for the letter l.",
            "The link goes to a different domain (examp1e-bank-verify.example), not the bank's.",
            "Plain http:// on a page that asks you to log in.",
            "Manufactured urgency: 24 hours, or else suspension.",
            "Generic greeting ('Dear Customer') instead of your name.",
        ],
        "explanation": (
            "Four separate tells, and any one of them is enough. Real banks do not "
            "ask you to re-authenticate through a link in an email, and they do not "
            "give you a countdown. The domain is the giveaway: a bank's domain does "
            "not contain a digit standing in for a letter."
        ),
    },
    {
        "id": 2,
        "from_name": "Ahmed Hassan (CEO)",
        "from_addr": "a.hassan@company-example.com",
        "reply_to": "ahmed.hassan.ceo@mail-example.org",
        "subject": "Quick favour - are you at your desk?",
        "body": [
            "Hi,",
            "",
            "I'm in back-to-back meetings and can't talk. I need you to buy four",
            "gift cards worth 2000 EGP each for a client thank-you. Send me the",
            "codes as soon as you have them and I'll reimburse you today.",
            "",
            "Please keep this between us for now.",
            "",
            "Sent from my iPhone",
        ],
        "links": [],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "Reply-To points to a free mail domain, not the company domain.",
            "Payment in gift cards: untraceable, irreversible, a classic request.",
            "Secrecy request ('keep this between us').",
            "Urgency plus 'I can't talk right now' blocks the one check that would settle it.",
            "The request is unusual for the role and skips every normal approval step.",
        ],
        "explanation": (
            "This is business email compromise. The display name says CEO; the "
            "Reply-To says otherwise, and a reply would go to the attacker. Any "
            "request for gift cards, crypto or a wire transfer is worth a phone "
            "call on a number you already have, never a number in the email."
        ),
    },
    {
        "id": 3,
        "from_name": "IT Service Desk",
        "from_addr": "it-support@examp1e-corp.com",
        "reply_to": None,
        "subject": "Action required: password expires today",
        "body": [
            "Hello,",
            "",
            "Your password expires today. If you do not reset it before 17:00 you",
            "will lose access to email and shared drives.",
            "",
            "Reset your password here: https://examp1e-corp.com.reset-portal.example",
            "",
            "IT Service Desk",
        ],
        "links": [
            ("https://examp1e-corp.com.reset-portal.example", "examp1e-corp.com.reset-portal.example")
        ],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "Subdomain trick: the real domain is reset-portal.example, not examp1e-corp.com.",
            "Lookalike 'examp1e-corp' with a digit 1.",
            "Deadline pressure set to today.",
            "No ticket number, no reference, nothing you could verify against.",
        ],
        "explanation": (
            "Read a domain from the right. 'examp1e-corp.com.reset-portal.example' "
            "is owned by reset-portal.example; everything to its left is just a "
            "label the attacker chose to look convincing. This is the single most "
            "useful habit in the whole exercise."
        ),
    },
    {
        "id": 4,
        "from_name": "Dell Technologies",
        "from_addr": "newsletter@emails.dell.example",
        "reply_to": None,
        "subject": "Your order shipped - tracking inside",
        "body": [
            "Hi Moaz,",
            "",
            "Your order has shipped and should arrive within 3 business days.",
            "Track it from your account at any time.",
            "",
            "You are receiving this because you bought from us. Unsubscribe.",
        ],
        "links": [("https://www.dell.example/account/orders", "dell.example/account/orders")],
        "attachment": None,
        "verdict": "legitimate",
        "flags": [],
        "explanation": (
            "Not everything is an attack. You are addressed by name, the message "
            "refers to an order you actually placed, there is no urgency and no "
            "request for credentials, and the link goes to the sender's own domain. "
            "Treating every email as hostile is its own failure mode: it trains you "
            "to ignore the ones that matter."
        ),
    },
    {
        "id": 5,
        "from_name": "DHL Express",
        "from_addr": "delivery@dhl-tracking.example",
        "reply_to": None,
        "subject": "Delivery failed - reschedule required",
        "body": [
            "Your parcel could not be delivered because the address was incomplete.",
            "",
            "A small redelivery fee of 15 EGP is required to reschedule.",
            "",
            "Open the attached form and follow the instructions.",
            "",
            "Thank you for using DHL Express.",
        ],
        "links": [],
        "attachment": "Delivery_Form.zip",
        "verdict": "phishing",
        "flags": [
            "A courier asking for a fee to redeliver is not how couriers work.",
            "ZIP attachment from an unknown sender: the classic malware container.",
            "No tracking number, no parcel reference.",
            "Generic greeting, no name.",
            "Domain 'dhl-tracking.example' is not a DHL domain.",
        ],
        "explanation": (
            "Small fee, urgent problem, one attachment: three levers pulled at once. "
            "If a delivery really failed you can open the courier's site yourself and "
            "enter the tracking number from your order. You never need the email to "
            "find that out."
        ),
    },
    {
        "id": 6,
        "from_name": "CodeAlpha HR",
        "from_addr": "hr@codealpha-certificate.example",
        "reply_to": None,
        "subject": "Certificate issuance fee - complete within 48 hours",
        "body": [
            "Dear Intern,",
            "",
            "Your internship certificate can be issued after payment of a 300 EGP",
            "processing fee. Send a photo of your national ID and the payment",
            "receipt to this address within 48 hours.",
            "",
            "Certificates are not issued after the deadline.",
        ],
        "links": [],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "Payment request for something that was never priced in writing.",
            "Asks for a photo of a national ID: identity documents are worth more than the fee.",
            "48-hour deadline.",
            "Domain is not the organisation's real domain.",
            "No reference to your actual student ID or programme.",
        ],
        "explanation": (
            "A certificate fee is a real thing some programmes charge, which is exactly "
            "why it gets copied. The tell is not the fee, it is the combination: money, "
            "an ID document and a deadline, all arriving by email from an address you "
            "cannot verify. Ask on the channel you already use with them."
        ),
    },
    {
        "id": 7,
        "from_name": "GitHub",
        "from_addr": "noreply@github.example",
        "reply_to": None,
        "subject": "[GitHub] Please verify your device",
        "body": [
            "Hey moaz-alaa,",
            "",
            "A sign in attempt requires further verification because we did not",
            "recognise your device. To continue, enter the code below.",
            "",
            "Verification code: 482913",
            "",
            "If this was you, ignore this message. If not, secure your account.",
        ],
        "links": [("https://github.example/settings/security", "github.example/settings/security")],
        "attachment": None,
        "verdict": "legitimate",
        "flags": [],
        "explanation": (
            "This one is genuine in shape: it arrived because you triggered a sign-in, "
            "it contains no link asking for your password, and the code is for you to "
            "type into the page you already have open. A code you did not ask for is "
            "the phishing version of this email - and you never forward it to anyone."
        ),
    },
    {
        "id": 8,
        "from_name": "Sara",
        "from_addr": "sara.mohamed@mail-example.org",
        "reply_to": None,
        "subject": "hey, quick thing",
        "body": [
            "moaz, is this still your number?",
            "",
            "I'm stuck, my phone broke and I can't log into my account. Can you send",
            "me the 6-digit code that just came to your phone? It's the only way I can",
            "get back in.",
        ],
        "links": [],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "Asking for a one-time code: whoever has the code has the account.",
            "Emotional pressure: a friend in trouble, no time to think.",
            "New or unusual address for someone you know.",
            "The request makes no technical sense - a code sent to you is not a recovery code for them.",
        ],
        "explanation": (
            "One-time codes are the last lock on the door. Nobody legitimate needs "
            "yours, ever, including your closest friend and including your IT "
            "department. Call the person on a number you already have and ask."
        ),
    },
    {
        "id": 9,
        "from_name": "Microsoft 365",
        "from_addr": "no-reply@microsoft-example.com",
        "reply_to": "support@microsoft-example.com",
        "subject": "Unusual sign-in activity on your account",
        "body": [
            "We blocked a sign-in from an unrecognised location.",
            "",
            "Review activity: https://microsoft-example.com/review?id=8842",
            "",
            "If you do not recognise this activity, review within 12 hours.",
        ],
        "links": [("https://microsoft-example.com/review?id=8842", "microsoft-example.com/review?id=8842")],
        "attachment": None,
        "verdict": "phishing",
        "flags": [
            "'microsoft-example.com' is not a Microsoft domain.",
            "Generic greeting, no name.",
            "12-hour deadline on a review request.",
            "Asks you to click through rather than open your account yourself.",
        ],
        "explanation": (
            "Security alerts are the most clickable emails there are, which is why they "
            "are imitated so often. The safe path is always the same: close the email, "
            "open the service by typing its address yourself, and look at your account "
            "there. If the alert was real, it will be waiting for you."
        ),
    },
    {
        "id": 10,
        "from_name": "LinkedIn Learning",
        "from_addr": "learning@linkedin.example",
        "reply_to": None,
        "subject": "You're 60% through your course",
        "body": [
            "Hi Moaz,",
            "",
            "You left off in 'Network Security Fundamentals'. Pick up where you",
            "stopped - your progress is saved.",
            "",
            "Continue learning: https://www.linkedin.example/learning",
            "",
            "Manage email preferences: https://www.linkedin.example/settings",
        ],
        "links": [("https://www.linkedin.example/learning", "linkedin.example/learning")],
        "attachment": None,
        "verdict": "legitimate",
        "flags": [],
        "explanation": (
            "A routine progress reminder. You are named, the domain is the real one, "
            "there is no ask, and unsubscribing is one click away. The correct action "
            "here is none - and being able to say 'none' is part of the skill."
        ),
    },
]
