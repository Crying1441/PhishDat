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


def verdict_lines(verdict):
    """Describe the verdict, keeping the LLM's opinion apart from the code rules."""
    lines = [f"Verdict: {verdict.final_verdict.upper()}"]
    if verdict.llm == "mock":
        lines.append("MOCK LLM: this verdict only tests the code. Do not rely on it.")
    if verdict.problem:
        lines.append(f"Reason for manual review: {display(verdict.problem)}")
    else:
        lines.append(f"LLM verdict: {verdict.raw_verdict} (confidence {verdict.confidence:.2f}, "
                     f"model {display(verdict.model)}, {verdict.mode} mode)")
    if verdict.raw_verdict != verdict.final_verdict:
        lines.append("Code rules raised the verdict because of the strong findings below.")
    for finding in verdict.findings:
        lines.append(f"  - {'STRONG: ' if finding.strong else ''}{finding.text}")
    if verdict.good_signs:
        lines.append("Good signs (these don't prove it is safe):")
        lines += [f"  - {sign}" for sign in verdict.good_signs]
    if verdict.reasons:
        lines.append("Reasons given by the LLM:")
    for reason in verdict.reasons:
        warning = " (NOT FOUND in the email)" if reason.evidence_found is False else ""
        lines.append(f"  - {display(reason.reason[:300])}")
        lines.append(f"    Evidence: \"{display(reason.evidence[:300])}\"{warning}")
    return lines


def ticket_note(result):
    """Draft a note for the ticket. An analyst must check and approve it."""
    lines = ["PHISHING REPORT TRIAGE - DRAFT, PENDING ANALYST APPROVAL", *overall_lines(result)]
    for title, part in result.parts():
        email = part.email
        lines += [*([f"--- {title} ---"] if title else []),
                  f"Subject: {display(email.subject)}",
                  f"From: {display(f'{email.from_name} <{email.from_address}>')}",
                  f"To: {display(', '.join(email.to))}",
                  f"Message-ID: {display(email.message_id)}",
                  *verdict_lines(part.verdict),
                  "Suggested blocks (pending analyst approval):"]
        lines += [f"  - {s.entry_type}: {display(s.value)}" for s in part.suggestions] or ["  - none"]
    if result.overall_verdict != "benign":
        lines += ["Suggested next steps:",
                  "  - Run the KQL to find other recipients and anyone who clicked.",
                  "  - If someone entered a password, follow the account compromise process."]
    lines.append("No action has been taken by PhishDat.")
    return "\n".join(lines)


def overall_lines(result):
    """Sum up a file that holds more than one email. Empty for a single email."""
    if not result.attached and not result.problems:
        return []
    lines = [f"OVERALL VERDICT: {result.overall_verdict.upper()} (the worst verdict in this file)"]
    lines += [f"  - {title or 'This email'}: {part.verdict.final_verdict}" for title, part in result.parts()]
    return lines + [f"  - Not judged: {problem}" for problem in result.problems]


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
        elif attachment.content_type == "message/rfc822" or attachment.name.lower().endswith(".eml"):
            notes.append("No file entry for an attached email: it is judged separately.")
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
    elif is_own(email.from_domain) and any(
            a.content_type == "message/rfc822" for a in email.attachments):
        # Mail inside a company often has no DMARC result, so don't call it forged.
        notes.append("No sender entry: this may be a colleague's report. If it isn't, check that account.")
    elif email.auth.dmarc == "pass":
        if is_own(email.from_domain):
            notes.append("No sender entry: the email really came from the recipient's own domain. "
                         "Check that account for compromise.")
            return
        if email.is_attached:
            # Someone could attach a made-up email to get a real company blocked.
            notes.append(f"No sender entry: {email.from_address} is shown as passing DMARC, but an attached "
                         "email's headers can be edited. Confirm it in Defender before blocking it.")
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
            caution="Check that no legitimate service sends for this domain from this network."
                    + (" An attached email's headers can be edited, so confirm them in Defender first."
                       if email.is_attached else "")))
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
