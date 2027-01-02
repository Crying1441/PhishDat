"""Draft block list suggestions and make email text safe to show.

Suggestions are drafts for an analyst. Nothing here submits or changes anything.
"""

import ipaddress
import re

from .enrich import is_ip
from .impersonation import Trusted, is_trusted
from .models import BlockSuggestion
from .parser import same_site

DEFAULT_EXPIRY = "30 days"
MAX_URL_ENTRY = 250  # Microsoft's limit
HELD_BACK = "held back until you confirm that it is phishing"  # a draft's status
# Advice by what the email asks for, as the LLM saw it.
ADVICE = {
    "sign_in": "If someone signed in there, follow the account compromise process.",
    "share_password": "If someone gave away a password or a code, follow the account compromise process.",
    "private_data": "If someone gave away card, bank or personal data, tell the bank or your privacy contact.",
    "unusual_payment": "If someone paid, call the bank right away and ask for a recall. Check any new account "
                       "details with the company, on a number you already have.",
    "run_or_install": "If someone ran or installed something, isolate that computer and start your malware process.",
}
ASKS_FOR = {"sign_in": "a sign-in", "share_password": "a password or a code", "private_data": "private data",
            "unusual_payment": "an unusual payment", "run_or_install": "running or installing something",
            "ordinary_payment": "an ordinary payment", "open_link": "opening a link", "open_file": "opening a file",
            "contact": "a reply or a call", "nothing": "nothing"}


def display(text):
    """Make email text safe to print on one line: defanged URLs, no control characters."""
    text = re.sub(r"http(?=s?://)", "hxxp", text, flags=re.IGNORECASE)
    return "".join(c if c.isprintable() else f"\\u{{{ord(c):x}}}" for c in text)


def next_steps(verdicts):
    """Suggest what to do, by what the emails ask for. Without an answer, the sign-in advice is the safe default."""
    asked = {name for v in verdicts for name in v.asks_for}
    advice = [text for name, text in ADVICE.items() if name in asked] or [ADVICE["sign_in"]]
    return ["Suggested next steps:",
            "  - Run the KQL to find other recipients, and anyone who clicked or wrote back.",
            *(f"  - {text}" for text in advice)]


def asks_for_text(verdict):
    return ", ".join(ASKS_FOR[name] for name in verdict.asks_for)


def verdict_lines(verdict):
    """Describe the verdict, keeping the LLM's opinion apart from what our code decided."""
    lines = [f"Verdict: {verdict.final_verdict.upper()}"]
    if verdict.llm == "mock":
        lines.append("MOCK LLM: this verdict only tests the code. Do not rely on it.")
    if verdict.problem:
        lines.append(f"Reason for manual review: {display(verdict.problem)}")
    else:
        if verdict.why:
            lines.append(f"Why: {verdict.why}")
        if verdict.asks_for:
            lines.append(f"The email asks for (says the LLM): {asks_for_text(verdict)}")
        lines.append(f"LLM verdict: {verdict.raw_verdict} (confidence {verdict.confidence:.2f}, "
                     f"model {display(verdict.model)}, {verdict.mode} mode)")
    if verdict.raw_verdict != verdict.final_verdict:
        lines.append("Our code rules changed the LLM's verdict.")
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
                  *block_lines(part.suggestions)]
    if result.overall_verdict != "benign":
        lines += next_steps([part.verdict for _, part in result.parts() if part.verdict.final_verdict != "benign"])
    lines.append("No action has been taken by PhishDat.")
    return "\n".join(lines)


def block_lines(drafts):
    """List the block drafts for a ticket note. Held-back ones are only counted, so nobody pastes them by mistake."""
    ready, held_back = split_drafts(drafts)
    lines = [f"  - {s.entry_type}: {display(s.value)}" for s in ready]
    if held_back:
        lines.append(f"  - {held_back_text(held_back)}")
    return ["Suggested blocks (pending analyst approval):", *(lines or ["  - none"])]


def overall_lines(result):
    """Sum up a file that holds more than one email. Empty for a single email."""
    if not result.attached and not result.problems:
        return []
    lines = [f"OVERALL VERDICT: {result.overall_verdict.upper()} (the worst verdict in this file)"]
    lines += [f"  - {title or 'This email'}: {part.verdict.final_verdict}" for title, part in result.parts()]
    return lines + [f"  - Not judged: {problem}" for problem in result.problems]


def hold_back(result):
    """Hold back the block drafts of every email that isn't called phishing.

    A wrong block can cut off an honest company, so an unsure verdict isn't enough.
    An attached email is judged on its own. The email that brought it counts as the
    worst one in the file, because whoever sends an attack is part of it.
    """
    verdicts = [(result, result.overall_verdict), *((r, r.verdict.final_verdict) for r in result.attached)]
    for part, verdict in verdicts:
        if verdict != "phishing":
            for draft in part.suggestions:
                draft.status = HELD_BACK


def split_drafts(drafts):
    """Return (ready, held back)."""
    return [d for d in drafts if d.status != HELD_BACK], [d for d in drafts if d.status == HELD_BACK]


def held_back_text(held_back):
    return (f"Held back: {len(held_back)}, from email that wasn't called phishing. "
            "A wrong block can cut off an honest company, so check first.")


def suggest_blocks(email, enrichment, trusted=None):
    """Return (suggestions, notes). Notes explain what was left out and why.

    Domains on the user's trusted list are never drafted. The To address is only
    a hint about which domain is yours, because the sender wrote it.
    """
    trusted = trusted or Trusted()
    suggestions, notes = [], []
    intel = {e.indicator.value: e for e in enrichment if e.verdict in ("malicious", "suspicious")}
    recipients = [address.rpartition("@")[2].lower() for address in email.to if "@" in address]

    def caution(text, domain):
        if any(same_site(domain, recipient) for recipient in recipients):
            return f"The recipient's address uses this domain too. If it is your own, don't block it. {text}"
        return text

    def reason(text, value):
        found = intel.get(value)
        return f"{text}. Threat intel ({found.source}): {found.verdict}." if found else f"{text}."

    _suggest_sender(email, trusted, caution, reason, suggestions, notes)

    maybe_real = {"link text": "as link text", "inside another link": "inside another link",
                  "second address": "as the second address of a link"}
    # Image hosts are left out: phishing emails often load a real company's logo.
    targets = dict.fromkeys(u.domain for u in email.urls
                            if u.source not in ("image", *maybe_real))
    for domain, source in dict.fromkeys((u.domain, u.source) for u in email.urls):
        if domain not in targets and source in maybe_real:
            notes.append(f"No URL entry for {domain}: it appears only {maybe_real[source]} and may be "
                         "the real site of an impersonated company.")
    for domain in targets:
        entry = _url_entry(domain)
        if is_trusted(domain, trusted):
            notes.append(f"No URL entry for {domain}: it is on your trusted list. If the page itself is harmful, "
                         "report it to them.")
        elif not entry:
            notes.append(f"No URL entry for {domain}: the block list doesn't accept this format.")
        else:
            suggestions.append(BlockSuggestion(
                entry_type="URL", value=entry, expires=DEFAULT_EXPIRY,
                reason=reason("Linked in the email", domain),
                caution=caution("Blocks the whole site and its subdomains. Check that it isn't a "
                                "legitimate or shared service.", domain)))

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


def _suggest_sender(email, trusted, caution, reason, suggestions, notes):
    if not email.from_domain:
        notes.append("No sender entry: the email has no valid From address.")
    elif email.auth.dmarc == "missing" and caution("", email.from_domain):
        notes.append("No sender entry: this may be mail from inside your own company, which often has no DMARC result.")
    elif email.auth.dmarc == "pass":
        if email.is_attached:
            # Someone could attach a made-up email to get a real company blocked.
            notes.append(f"No sender entry: {email.from_address} is shown as passing DMARC, but an attached "
                         "email's headers can be edited. Confirm it in Defender before blocking it.")
            return
        if is_trusted(email.from_domain, trusted):
            notes.append(f"No sender entry: the email really came from {email.from_domain}, which is on your "
                         "trusted list. Check that account for compromise.")
            return
        suggestions.append(BlockSuggestion(
            entry_type="Email address", value=email.from_address, expires=DEFAULT_EXPIRY,
            reason=reason("Sent the email and passed DMARC", email.from_domain),
            caution=caution("Also stops your users from sending to this address. If it belongs to a real "
                            "partner, their account may be compromised, so contact them first.", email.from_domain)))
    elif email.sender_ip and ":" not in email.sender_ip:
        # The sender may be forged. Blocking the address could block the real owner,
        # so block only this domain when it is sent from this network.
        network = ipaddress.ip_network(f"{email.sender_ip}/24", strict=False)
        suggestions.append(BlockSuggestion(
            entry_type="Spoofed sender", value=f"{email.from_domain}, {network}",
            expires="never (Microsoft's fixed setting)",
            reason=reason(f"The sender was not verified (DMARC: {email.auth.dmarc})",
                          email.from_domain),
            caution=caution("Check that no legitimate service sends for this domain from this network."
                            + (" An attached email's headers can be edited, so confirm them in Defender first."
                               if email.is_attached else ""), email.from_domain)))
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
