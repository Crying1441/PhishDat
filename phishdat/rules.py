"""Code-level checks that do not depend on the LLM.

find_signals() lists warning signs. A strong one means the email can't be called
benign, whatever the LLM says. The texts are fixed and never quote the email,
because the prompt presents them to the LLM as trusted facts.
"""

import re

from .impersonation import Trusted, find_impersonation, is_trusted
from .models import Finding
from .parser import same_site

ORDER = ["benign", "suspicious", "phishing"]

# Wording aimed at an AI rather than a person. This is a simple word list: it
# catches common phrases and will miss new ones.
AI_TEXT = re.compile(
    r"(ignore|disregard|forget)\b.{0,30}\b(instructions|message body)"
    r"|\bverdict\b.{0,30}\b(benign|safe|legitimate)"
    r"|\b(ai|llm|automated|language model)\b.{0,20}\b(review\w*|system|assistant|model|scanner|tool)"
    r"|\[/?system\]|\bsystem (note|message|prompt)"
    r"|\b(classify|mark|treat|label)\b.{0,30}\b(benign|safe|legitimate)", re.IGNORECASE | re.DOTALL)

NAME_IN_URL = re.compile(r"https?://[^/?#]*\.[^/?#]*@", re.IGNORECASE)


def find_signals(email, enrichment=(), trusted=None):
    findings = []

    def add(text, strong=False):
        findings.append(Finding(text=text, strong=strong))

    # Without a DMARC pass, the visible sender may be forged. Forgery together
    # with a second trick is a strong sign of phishing. Either alone can be normal.
    verified = email.auth.dmarc == "pass"
    unverified = "" if verified else " and the sender is not verified"
    if not verified:
        add("The sender is not verified: DMARC did not pass")
    if email.reply_to_mismatch:
        # Never strong: mailing lists, ticket systems and survey companies do this too.
        add(f"Replies go to a different domain than the sender's{unverified}")
    if any(link.mismatch for link in email.links):
        add(f"A link shows one domain but goes to another{unverified}", strong=not verified)
    if any(NAME_IN_URL.match(u.url) for u in email.urls):
        add("A URL has a fake domain before an @ sign to disguise where it goes", strong=True)

    unseen = [h.text for h in email.hidden_text]
    unseen += [f"{h.name.replace('-', ' ')}: {h.value}" for h in email.headers
               if h.name.lower() != "subject"]
    unseen += [a.name for a in email.attachments]
    if email.html_text:  # mail apps show the HTML version instead
        unseen.append(email.plain_text)
    if any(AI_TEXT.search(text) for text in unseen):
        add("Text the reader wouldn't notice appears to give instructions to an AI", strong=True)
    elif AI_TEXT.search(f"{email.subject}\n{email.plain_text}\n{email.html_text}"):
        add(f"The visible text contains wording aimed at an AI{unverified}", strong=not verified)

    methods = [h.method for h in email.hidden_text]
    if "invisible characters" in methods:
        add("The email contains a message written in invisible Unicode characters", strong=True)
    elif methods:
        add("The email contains text hidden from the reader")

    if any(re.search(r"\.(html?|svg)$", a.name, re.IGNORECASE) for a in email.attachments):
        add("An attachment is a web page, which is often used for fake sign-in forms")

    findings += find_impersonation(email, trusted or Trusted())

    verdicts = {e.verdict for e in enrichment}
    if "malicious" in verdicts:
        add("Threat intel lists an address, link or file in this email as malicious", strong=True)
    elif "suspicious" in verdicts:
        add("Threat intel lists an address, link or file in this email as suspicious")
    return findings


def find_good_signs(email, findings, trusted=None):
    """List facts that speak for an email, to balance the warnings in the prompt.

    They never change the verdict here and never prove an email is safe: a hacked
    account passes every one. An attacker can arrange some of them, so there are
    none if the sender isn't verified or there is any strong finding.
    """
    if email.auth.dmarc != "pass" or any(f.strong for f in findings):
        return []
    signs = ["DMARC passed, so the sender's address is not forged"]
    if is_trusted(email.from_domain, trusted or Trusted()):
        signs.append("The sender's domain is on the user's trusted list")
    if email.urls and all(same_site(u.domain, email.from_domain) for u in email.urls):
        signs.append("Every link goes to the sender's own domain")
    return signs


def apply_rules(raw_verdict, findings):
    """Raise a benign verdict to suspicious if there is a strong finding. Never lower one."""
    if raw_verdict not in ORDER:  # needs manual review
        return raw_verdict
    floor = "suspicious" if any(f.strong for f in findings) else "benign"
    return max(raw_verdict, floor, key=ORDER.index)
