"""Learn from a folder of good email who normally writes to you.

    python -m phishdat learn folder

It saves only addresses, domains, mail servers and counts to history.json, which
stays on this computer. No subject or text is kept, and nothing is sent anywhere.

Every fact here is mild: it informs the LLM and never decides alone. Nobody checks
the list by hand, and a hacked or patient attacker can be in it. That is also why a
known sender is not the same as one on your trusted list.
"""

import re
from email.utils import getaddresses, parsedate_to_datetime
from functools import cached_property
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from .config import SetupError
from .impersonation import MIN_NAME, Trusted, imitates, is_trusted
from .models import Finding
from .parser import EmailParseError, parse_file, same_site

HISTORY_FILE = Path("history.json")
MIN_EMAILS = 3  # fewer than this, or all on one day, doesn't make a sender known
MIN_DAYS = 2
MANY_SITES = 50  # different sites linked from one email
# Where a link has to be to count as a site the sender uses. Pictures and hidden links don't.
LINK_SOURCES = {"link", "form", "frame", "redirect", "text", "inside another link"}


class Seen(BaseModel):
    """What earlier good email from one address or domain looked like."""

    model_config = ConfigDict(extra="forbid")

    verified: int = 0  # emails that passed DMARC
    unverified: int = 0
    days: int = 0  # different days with a verified email
    sites: list[str] = []  # linked in verified emails. Filled in for domains only

    @property
    def is_known(self):
        return self.verified >= MIN_EMAILS and self.days >= MIN_DAYS


class History(BaseModel):
    model_config = ConfigDict(extra="forbid")

    addresses: dict[str, Seen] = {}
    domains: dict[str, Seen] = {}
    servers: dict[str, dict[str, int]] = {}  # IP address: {sender's domain: emails}

    @cached_property
    def known(self):
        """The known domains whose name is long enough to recognize an imitation of it."""
        found = []
        for name, seen in self.domains.items():
            if seen.is_known and re.fullmatch(r"[\w-]+(\.[\w-]+)+", name):
                [short_name] = Trusted(domains=[name]).names
                if len(short_name) >= MIN_NAME:
                    found.append(name)
        return Trusted(domains=found)


def sites_in(email):
    return {u.domain.removeprefix("www.") for u in email.urls if u.domain and u.source in LINK_SOURCES}


def learn(emails):
    """Build a History from good emails."""
    history, days, seen_before = History(), {}, set()
    for email in emails:
        address, domain = email.from_address.lower(), email.from_domain
        if not domain or (email.message_id and email.message_id in seen_before):
            continue  # the same email can be in more than one folder
        seen_before.add(email.message_id)
        if email.sender_ip:
            server = history.servers.setdefault(email.sender_ip, {})
            server[domain] = server.get(domain, 0) + 1
        for name, group in ((address, history.addresses), (domain, history.domains)):
            entry = group.setdefault(name, Seen())
            if email.auth.dmarc != "pass":  # the sender may be forged, so only count it
                entry.unverified += 1
                continue
            entry.verified += 1
            days.setdefault(name, set()).add(_day(email.date))
            entry.days = len(days[name] - {None})
            if name == domain:
                entry.sites = sorted({*entry.sites, *sites_in(email)})
    return history


def _day(date):
    try:
        return parsedate_to_datetime(date).date()
    except (ValueError, TypeError, IndexError, OverflowError):
        return None


def read_folder(folder, is_bad):
    """Return (emails to learn from, number left out as bad, number that can't be read).

    is_bad is a check by the caller. Emails with a strong warning sign must not be learned.
    """
    good, bad, unreadable = [], 0, 0
    for path in sorted(Path(folder).rglob("*.eml")):
        try:
            email = parse_file(path)
        except (EmailParseError, OSError):
            unreadable += 1
            continue
        if is_bad(email):
            bad += 1
        else:
            good.append(email)
    return good, bad, unreadable


def save_history(history, path=HISTORY_FILE):
    Path(path).write_text(history.model_dump_json(indent=1) + "\n", encoding="utf-8", newline="\n")


def load_history(path=HISTORY_FILE):
    """Read the saved history. Without a file there is none, and nothing changes."""
    try:
        return History.model_validate_json(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (ValidationError, OSError, UnicodeDecodeError):
        raise SetupError(f"{Path(path).name} can't be read. Run the learn command again.") from None


def unusual_signs(email, history, trusted):
    """Warnings: what is different from this sender's earlier email. Never strong."""
    texts = []
    sender = history.addresses.get(email.from_address.lower(), Seen())
    domain = history.domains.get(email.from_domain, Seen())
    if domain.is_known and not domain.unverified and email.auth.dmarc != "pass":
        texts.append("The user's earlier emails from this domain passed DMARC, but this one did not")
    if sender.is_known and _new_sites(email, domain, trusted):
        texts.append("The user has earlier emails from this address, but a link goes to a site that nobody "
                     "at the sender's domain linked to before")
    others = {email.from_domain, *(a.rpartition("@")[2].lower() for a in email.reply_to)}
    others.update(sorted(sites_in(email))[:MANY_SITES])  # more sites than that are a strong warning anyway
    if any(imitates(name, history.known) and name not in history.domains and not is_trusted(name, trusted)
           and not imitates(name, trusted) for name in others):
        texts.append("The sender, reply address or a link imitates a domain the user has earlier emails from")
    return [Finding(text=text, strong=False) for text in texts]


def _new_sites(email, domain, trusted):
    return [site for site in sites_in(email) if not is_trusted(site, trusted)
            and not any(same_site(site, used) for used in (email.from_domain, *domain.sites))]


def usual_signs(email, history, trusted):
    """Good signs: what is the same as in this sender's earlier email.

    A hacked account looks familiar too. So as soon as something is unusual, familiarity is not mentioned.
    """
    if email.is_attached or email.reply_to_mismatch or unusual_signs(email, history, trusted):
        return []
    if len(getaddresses([h.value for h in email.headers if h.name.lower() == "from"])) != 1:
        return []  # with two senders, it isn't clear which one the checks were for
    sender = history.addresses.get(email.from_address.lower(), Seen())
    if email.auth.dmarc == "pass":
        if sender.is_known:
            return [f"The user has {sender.verified} earlier good emails from this exact address, "
                    f"on {sender.days} different days"]
        return []
    # A badly set up sender fails every time. Its mail server tells it apart from a forger,
    # but only if nobody else in the history uses the same one.
    domain = history.domains.get(email.from_domain, Seen())
    server = history.servers.get(email.sender_ip, {})
    if not domain.verified and set(server) == {email.from_domain} and server[email.from_domain] >= MIN_EMAILS:
        return ["The user's earlier good emails from this domain failed DMARC too, and came from the same mail server"]
    return []
