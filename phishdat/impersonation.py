"""Spot senders and links that pretend to be someone you trust.

The trusted list is your own file, trusted.json. These checks don't use the LLM,
so nothing written in an email can talk them out of a finding.
"""

import re
from functools import cached_property
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator

from .config import SetupError
from .enrich import is_ip
from .letters import mixes_alphabets, to_latin
from .models import Finding
from .parser import domain_of, same_site

TRUSTED_FILE = Path("trusted.json")

# Characters that are easy to mistake for each other, all turned into one form.
SWAPS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s")]
MIN_NAME = 6  # shorter names turn up inside ordinary words


class Trusted(BaseModel):
    """Who you deal with. Subdomains of a listed domain are trusted too."""

    model_config = ConfigDict(extra="forbid")

    domains: list[str] = []
    people: list[str] = []

    @field_validator("domains")
    @classmethod
    def tidy_domains(cls, domains):
        domains = [d.strip().lower().strip(".") for d in domains]
        if any(not re.fullmatch(r"[\w-]+(\.[\w-]+)+", d) for d in domains):
            raise ValueError("not a domain")
        return domains

    @field_validator("people")
    @classmethod
    def need_full_names(cls, people):
        if any(len(name.split()) < 2 for name in people):
            raise ValueError("use full names")
        return people

    @cached_property
    def names(self):
        """The name part of each domain, such as tallowmere. The longest part, so not "mail"."""
        return {max(_simplify(_decode(d)).split(".")[:-1], key=len).replace("-", "")
                for d in self.domains}


def load_trusted(path=TRUSTED_FILE):
    """Read the trusted list. Without a file the list is empty."""
    try:
        return Trusted.model_validate_json(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        return Trusted()
    except ValidationError as error:
        where = ", ".join(sorted({str(e["loc"][0]) if e["loc"] else "JSON" for e in error.errors()}))
        raise SetupError(f"{Path(path).name} has a problem in: {where}. "
                         "See trusted.example.json for the format.") from None
    except (OSError, UnicodeDecodeError):
        raise SetupError(f"{Path(path).name} can't be read.") from None


def find_impersonation(email, trusted):
    """Return findings. A strong one rules out a benign verdict."""
    findings = []

    def add(text, strong=True):
        findings.append(Finding(text=text, strong=strong))

    senders = [email.from_domain, *(a.rpartition("@")[2].lower() for a in email.reply_to)]
    if any(imitates(domain, trusted) for domain in senders):
        add("The sender or reply address imitates a trusted domain")
    linked = {u.domain for u in email.urls} | {domain_of(link.url) for link in email.links}
    if any(imitates(domain, trusted) for domain in linked):
        add("A link goes to a domain that imitates a trusted one")

    texts = [email.from_name, email.subject, email.plain_text, email.html_text,
             *(_decode(domain) for domain in senders)]
    if any(mixes_alphabets(text) for text in texts):
        add("Letters from another alphabet are used to imitate normal ones")

    if email.from_domain and not is_trusted(email.from_domain, trusted):
        shown_name = _simplify(email.from_name)
        if any(name in re.sub(r"[\W_]+", "", shown_name) for name in trusted.names if len(name) >= MIN_NAME):
            add("The sender uses a trusted company's name from an outside address")
        if any(_is_named(shown_name, _simplify(person)) for person in trusted.people):
            # People do write from personal addresses, so alone this is only a mild sign.
            strong = email.auth.dmarc != "pass"
            add("The sender uses a known person's name from an outside address"
                + ("" if strong else " (people also write from private addresses)"), strong=strong)
    # Mailing lists show "ann@one.example via List", so skip those.
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", email.from_name)
    if shown and " via " not in email.from_name and not same_site(shown.group(1).lower(), email.from_domain):
        add("The sender's name shows a different email address than the real one", strong=email.auth.dmarc != "pass")
    return findings


def _is_named(shown, person):
    """True if the shown name has every word of the person's name, or is one letter away from it."""
    if set(re.findall(r"\w+", person)) <= set(re.findall(r"\w+", shown)):
        return True
    a, b = (re.sub(r"[\W_]+", "", name) for name in (shown, person))
    return a == b or _one_typo(a, b)


def is_trusted(domain, trusted):
    return any(domain == d or domain.endswith("." + d) for d in trusted.domains)


def imitates(domain, trusted):
    """True if an unlisted domain looks like, or contains, a trusted name."""
    if not domain or is_ip(domain) or is_trusted(domain, trusted):
        return False
    parts = [_simplify(part).replace("-", "") for part in _decode(domain).split(".")[:-1]]
    return any(part == name or (len(name) >= MIN_NAME and (name in part or _one_typo(part, name)))
               for part in parts for name in trusted.names)


def _decode(domain):
    """Show international domains, which start with xn--, in their real letters."""
    parts = []
    for part in domain.lower().split("."):
        if part.startswith("xn--"):
            try:
                part = part[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass  # not valid, so compare it as written
        parts.append(part)
    return ".".join(parts)


def _simplify(text):
    """Turn text into a form where lookalikes are equal: accents, alphabets, rn and m."""
    text = to_latin(text)
    for old, new in SWAPS:
        text = text.replace(old, new)
    return text


def _one_typo(a, b):
    """True if one added, missing, changed or swapped letter separates the two."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    start = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    a, b = a[start:], b[start:]
    return (a[1:] == b[1:] or a[1:] == b or a == b[1:]
            or (a[:2] == b[:2][::-1] and a[2:] == b[2:]))
