"""Draft block list suggestions and make email text safe to show.

Suggestions are drafts for an analyst. Nothing here submits or changes anything.
"""

import ipaddress
import re

from .enrich import is_ip
from .models import BlockSuggestion

DEFAULT_EXPIRY = "30 days"
MAX_URL_ENTRY = 250  # Microsoft's limit


def display(text):
    """Make email text safe to print on one line: defanged URLs, no control characters."""
    text = re.sub(r"http(?=s?://)", "hxxp", text, flags=re.IGNORECASE)
    return "".join(c if c.isprintable() else f"\\u{{{ord(c):x}}}" for c in text)


def suggest_blocks(email, enrichment):
    """Return (suggestions, notes). Notes explain what was left out and why."""
    suggestions, notes = [], []
    intel = {e.indicator.value: e for e in enrichment if e.verdict in ("malicious", "suspicious")}
    own_domains = {address.rpartition("@")[2].lower() for address in email.to}

    def is_own(domain):
        return any(domain == own or domain.endswith("." + own) for own in own_domains if own)

    def reason(text, value):
        found = intel.get(value)
        return f"{text}. Threat intel ({found.source}): {found.verdict}." if found else f"{text}."

    _suggest_sender(email, is_own, reason, suggestions, notes)

    # Image hosts are left out: phishing emails often load a real company's logo.
    targets = dict.fromkeys(u.domain for u in email.urls if u.source not in ("image", "link text"))
    for domain in dict.fromkeys(u.domain for u in email.urls if u.source == "link text"):
        if domain not in targets:
            notes.append(f"No URL entry for {domain}: it appears only as link text and may be "
                         "the real site of an impersonated company.")
    for domain in targets:
        entry = _url_entry(domain)
        if is_own(domain):
            notes.append(f"No URL entry for {domain}: it is the recipient's own domain.")
        elif not entry:
            notes.append(f"No URL entry for {domain}: the block list doesn't accept this format.")
        else:
            suggestions.append(BlockSuggestion(
                entry_type="URL", value=entry, expires=DEFAULT_EXPIRY,
                reason=reason("Linked in the email", domain),
                caution="Blocks the whole site and its subdomains. Check that it isn't a "
                        "legitimate or shared service."))

    for attachment in email.attachments:
        if not attachment.size:
            notes.append("No file entry for an empty attachment: its hash matches every empty file.")
        elif attachment.content_type == "message/rfc822":
            notes.append("No file entry for an attached email. Triage that email on its own.")
        else:
            suggestions.append(BlockSuggestion(
                entry_type="File", value=attachment.sha256, expires=DEFAULT_EXPIRY,
                reason=reason("Attached to the email", attachment.sha256),
                caution="Matches this exact file only. Check that it isn't a common file, "
                        "such as a logo."))

    if email.sender_ip in intel:
        if ":" in email.sender_ip:
            suggestions.append(BlockSuggestion(
                entry_type="IP address", value=email.sender_ip, expires=DEFAULT_EXPIRY,
                reason=reason("Sent the email", email.sender_ip),
                caution="Other senders may share this address."))
        else:
            notes.append(f"No IP entry for {email.sender_ip}: the Tenant Allow/Block List takes "
                         "only IPv6. Use the connection filter policy for IPv4.")
    return suggestions, notes


def _suggest_sender(email, is_own, reason, suggestions, notes):
    if not email.from_domain:
        notes.append("No sender entry: the email has no valid From address.")
    elif email.auth.dmarc == "pass":
        if is_own(email.from_domain):
            notes.append("No sender entry: the email really came from the recipient's own domain. "
                         "Check that account for compromise.")
            return
        suggestions.append(BlockSuggestion(
            entry_type="Email address", value=email.from_address, expires=DEFAULT_EXPIRY,
            reason=reason("Sent the email and passed DMARC", email.from_domain),
            caution="Also stops your users from sending to this address. If it belongs to a real "
                    "partner, their account may be compromised, so contact them first."))
    elif email.sender_ip and ":" not in email.sender_ip:
        # The sender may be forged. Blocking the address could block the real owner,
        # so block only this domain when it is sent from this network.
        network = ipaddress.ip_network(f"{email.sender_ip}/24", strict=False)
        suggestions.append(BlockSuggestion(
            entry_type="Spoofed sender", value=f"{email.from_domain}, {network}",
            expires="never (Microsoft's fixed setting)",
            reason=reason(f"The sender was not verified (DMARC: {email.auth.dmarc})",
                          email.from_domain),
            caution="Check that no legitimate service sends for this domain from this network."))
    else:
        notes.append("No sender entry: the sender was not verified and may be forged, and the "
                     "email shows no IPv4 address to pair with it.")


def _url_entry(domain):
    """Return the domain as a block list URL entry, or None if it can't be one."""
    if is_ip(domain):
        return domain if ":" not in domain else None
    try:
        entry = domain.encode("idna").decode("ascii")  # the list takes only ASCII
    except UnicodeError:
        return None
    valid = re.fullmatch(r"([a-z0-9_-]+\.)+[a-z0-9-]{2,}", entry)
    return entry if valid and len(entry) <= MAX_URL_ENTRY else None
