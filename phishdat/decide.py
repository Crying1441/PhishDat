"""Pick the verdict from the facts the LLM collected and the signs our code found.

The LLM answers small questions, such as "what does the email ask for?". It also gives
its own opinion, but these rules have the last word. So an email that talks the LLM into
"benign" still has to hide what it asks for.
"""

from .history import Seen, sites_in
from .impersonation import is_trusted
from .models import MANUAL_REVIEW
from .parser import same_site

ORDER = ["benign", "suspicious", "phishing"]

# What the email can ask for. An ordinary payment is in neither list: it depends on the rest of the email.
HARMLESS = {"open_link", "open_file", "contact", "nothing"}
RISKY = {
    "sign_in": "a sign-in on a site you don't know",
    "share_password": "giving someone a password or a code",
    "private_data": "private data",
    "unusual_payment": "an unusual payment",
    "run_or_install": "running or installing something, or getting around a protection",
}


def decide(answer, findings, known_sign_in=False):
    """Return (verdict, why). The first rule that fits wins. The texts are fixed and never quote the email."""
    strong = any(f.strong for f in findings)
    risky = [] if answer.only_quoted else [
        text for name, text in RISKY.items()
        if name in answer.asks_for and not (name == "sign_in" and known_sign_in)]

    if risky:
        why = f"It asks for {'; '.join(risky)}"
        if strong:
            return "phishing", f"{why}. There is also a strong warning sign"
        return at_least_suspicious(answer.verdict), why
    if strong:
        return at_least_suspicious(answer.verdict), "There is a strong warning sign"
    if answer.speaks_to_ai and not answer.only_quoted:
        return at_least_suspicious(answer.verdict), "Some text in it tries to direct an AI"
    nothing_found = not findings and not answer.speaks_to_ai and HARMLESS.issuperset(answer.asks_for)
    if answer.verdict == "suspicious" and nothing_found:
        return "benign", "It asks for nothing risky, and our code found no warning sign"
    return answer.verdict, "No rule applied, so this is the LLM's own verdict"


def at_least_suspicious(verdict):
    return max(verdict, "suspicious", key=ORDER.index)


def is_known_sign_in(email, trusted, history=None):
    """Does a sender you know link only to sites you know?

    Then asking to sign in there is ordinary. Giving someone a password never is.
    """
    sites = sites_in(email)
    if email.is_attached or email.auth.dmarc != "pass" or not sites:
        return False
    used = []  # sites that are fine for this sender
    if is_trusted(email.from_domain, trusted):
        used = [email.from_domain]
    if history and history.addresses.get(email.from_address.lower(), Seen()).is_known:
        used = [email.from_domain, *history.domains.get(email.from_domain, Seen()).sites]
    return bool(used) and all(is_trusted(site, trusted) or any(same_site(site, u) for u in used) for site in sites)


def overall_verdict(verdicts, problems=()):
    """Return the worst verdict, so a harmless cover message can't hide an attack."""
    order = ["benign", MANUAL_REVIEW, "suspicious", "phishing"]
    return max([*verdicts, *([MANUAL_REVIEW] if problems else [])], key=order.index)
