"""Look up an email's indicators through a threat intel provider.

A provider is any object with a lookup(indicator) method that returns an
Enrichment. The mock provider reads a local file and is the default.
"""

import ipaddress
import json
from pathlib import Path
from typing import Protocol

from .models import Enrichment, Indicator

MOCK_FILE = Path(__file__).with_name("mock_intel.json")


class Provider(Protocol):
    def lookup(self, indicator: Indicator) -> Enrichment: ...


class MockProvider:
    """Made-up answers from mock_intel.json.

    Most sample domains are deliberately missing from the file and one entry is
    a false alarm. Otherwise the mock data would give away the right verdicts.
    """

    def __init__(self):
        self.data = json.loads(MOCK_FILE.read_text(encoding="utf-8"))

    def lookup(self, indicator):
        verdict, detail = self.data[indicator.type].get(
            indicator.value, ("unknown", "Not in the mock data"))
        return Enrichment(indicator=indicator, verdict=verdict, detail=detail, source="mock")


def find_indicators(email):
    """List the domains, IPs, URLs and file hashes in an email, without duplicates."""
    hosts = [email.from_domain, *(a.rpartition("@")[2].lower() for a in email.reply_to),
             *(u.domain for u in email.urls)]
    found = [("ip" if is_ip(host) else "domain", host) for host in hosts]
    found.append(("ip", email.sender_ip))
    found += [("url", u.url) for u in email.urls]
    found += [("file", a.sha256) for a in email.attachments]
    return [Indicator(type=kind, value=value)
            for kind, value in dict.fromkeys(found) if value]


def enrich(email, provider: Provider):
    return [provider.lookup(indicator) for indicator in find_indicators(email)]


def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False
