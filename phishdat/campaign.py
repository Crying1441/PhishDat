"""Group related reports, so ten reports of one attack are handled as one campaign.

Emails belong together if they share a sender or reply address, a linked site or
an attached file. The sender controls all of these, so three things keep an
attacker from quietly pulling an honest email into a campaign, or hiding in one:

- Things on your trusted list, link text, hidden links and pictures never connect emails.
  A sender address that failed DMARC only connects to the same address failing again.
- Every campaign says what connects it, and shows each email's own verdict.
- Queries and block drafts come only from emails that weren't called benign. A draft
  is held back until one of the emails it comes from is called phishing.
"""

import re
from collections import Counter

from pydantic import BaseModel

from .decide import overall_verdict
from .impersonation import Trusted, is_trusted
from .kql import build_queries
from .models import BlockSuggestion, KqlQuery, TriageResult
from .parser import EmailParseError, domain_of, same_site
from .reply import draft_reply, reply_for
from .report import HELD_BACK, block_lines, display, next_steps
from .triage import triage_bytes

MAX_REPORTS = 25  # each one can take the model a while
PICTURE = re.compile(r"\.(png|jpe?g|gif|bmp|webp|ico)$", re.IGNORECASE)  # logos are in honest emails too
ORDER = ["phishing", "suspicious", "needs manual review", "benign"]  # worst first
# Where a link has to be to connect two emails. A sender can plant an honest address in the other places.
LINK_SOURCES = {"link", "form", "frame", "redirect", "text"}


class Report(BaseModel):
    """One file."""

    name: str
    result: TriageResult | None = None  # None if the file can't be read
    problem: str = ""


class Member(BaseModel):
    """One judged email. A report can hold several."""

    report: str  # file name
    title: str  # such as "Attached email 1", or "" if the file is the email itself
    result: TriageResult
    verdict: str
    cover: TriageResult | None = None  # the message it was attached to
    problems: list[str] = []  # parts of the same file that weren't judged


class Campaign(BaseModel):
    """One or more emails that belong together."""

    members: list[Member]
    shared: list[str]  # what connects them
    verdict: str  # the worst one
    queries: list[KqlQuery]
    suggestions: list[BlockSuggestion]
    notes: list[str]
    ticket_note: str = ""


def triage_many(files, provider, client, mode="defended", trusted=None, progress=lambda text: None,
                history=None):
    """Judge every (name, bytes) and group them. Return (reports, campaigns), the worst campaigns first."""
    reports = []
    for number, (name, data) in enumerate(files, start=1):
        progress(f"Checking {number} of {len(files)}")
        try:
            reports.append(Report(name=name, result=triage_bytes(data, provider, client, mode, trusted, history)))
        except EmailParseError as error:  # one broken file must not stop the others
            reports.append(Report(name=name, problem=f"Needs manual review: {error}"))
    members = [member for report in reports if report.result for member in _members(report)]
    campaigns = [_build(group, trusted) for group in _group(members, trusted)]
    return reports, sorted(campaigns, key=lambda c: (ORDER.index(c.verdict), -len(c.members)))


def _members(report):
    """The emails to group. A harmless cover message is only the reporter's note, so it isn't one.

    If part of the file couldn't be judged, none of its emails count as benign.
    """
    result = report.result
    has_note = bool(result.attached) and result.verdict.final_verdict == "benign"
    return [Member(report=report.name, title=title, result=part, cover=result if has_note else None,
                   verdict=overall_verdict([part.verdict.final_verdict], part.email.unread + result.problems),
                   problems=result.problems)
            for title, part in result.parts() if not (has_note and part is result)]


# Grouping

def find_clues(email, trusted=None):
    """Return the things that can connect this email to others, as (kind, value)."""
    trusted = trusted or Trusted()
    clues = set()
    addresses = list(email.reply_to)
    if email.auth.dmarc == "fail" and email.from_address:
        # Probably forged, so it must not connect to mail from the person who really has this address.
        clues.add(("sender address (DMARC failed)", email.from_address.lower()))
    elif not _is_reporter(email, trusted):  # colleagues send many unrelated reports
        addresses.append(email.from_address)
    for address in addresses:
        if "@" in address and not is_trusted(domain_of("mailto:" + address), trusted):
            clues.add(("sender or reply address", address.lower()))
    for url in email.urls:
        if url.source in LINK_SOURCES and not is_trusted(url.domain, trusted):
            clues.add(("linked site", url.domain.removeprefix("www.")))
    for file in email.attachments:
        kind = file.content_type if not PICTURE.search(file.name) else "image/"
        if file.size and not kind.startswith(("image/", "message/")):
            clues.add(("attached file (SHA-256)", file.sha256))
    return clues


def _group(members, trusted):
    """Put emails with a clue in common together. Links in a chain count: A-B and B-C make A-B-C."""
    groups = []  # (clues, members)
    for member in members:
        clues, together = find_clues(member.result.email, trusted), [member]
        separate = []
        for group in groups:
            if group[0] & clues:
                clues, together = clues | group[0], group[1] + together
            else:
                separate.append(group)
        groups = [*separate, (clues, together)]
    return [together for _, together in groups]


# One set of queries, block drafts and one ticket note per campaign

def _build(members, trusted):
    counts = Counter(clue for m in members for clue in find_clues(m.result.email, trusted))
    shared = [f"{kind} {value}, in {count} emails"
              for (kind, value), count in sorted(counts.items(), key=lambda c: (-c[1], c[0])) if count > 1]
    campaign = Campaign(members=members, shared=shared, verdict=overall_verdict([m.verdict for m in members]),
                        queries=[], suggestions=[], notes=[])
    bad = [m for m in members if m.verdict != "benign"]
    if not bad:
        campaign.notes = ["No queries or block drafts: every email here was called benign."]
    else:
        # Someone who sends an attack as an attachment is part of it. Someone who reports one isn't.
        covers = {m.report: m.cover for m in bad if m.cover}
        outsiders = [cover for cover in covers.values() if not _is_reporter(cover.email, trusted)]
        reporters = sorted({c.email.from_address for c in covers.values() if _is_reporter(c.email, trusted)})
        parts = [m.result for m in bad] + outsiders
        campaign.queries, notes = build_queries(*(part.email for part in parts))
        drafts = {}
        for draft in (d for part in parts for d in part.suggestions):
            same = drafts.get((draft.entry_type, draft.value))
            if not same or same.status == HELD_BACK:  # one email called phishing is enough to hand it out
                drafts[draft.entry_type, draft.value] = draft
        campaign.suggestions = list(drafts.values())
        if len(bad) < len(members):
            notes.insert(0, "Some emails here were called benign although they share something with the others. "
                            "Check those by hand. The queries and block drafts leave them out. If they are connected "
                            "by a site that many companies use, add it to trusted.json and try again.")
        if reporters:
            notes.append(f"Left out as reporters: {', '.join(reporters)}. If you don't know one of them, "
                         "check their report on its own.")
        campaign.notes = list(dict.fromkeys(notes + [note for part in parts for note in part.notes]))
    campaign.ticket_note = _ticket_note(campaign)
    return campaign


def _is_reporter(cover, trusted):
    """True if this looks like a colleague passing on an email.

    The sender writes the To line, so that is only used when there is no trusted list.
    """
    if cover.auth.dmarc == "fail":
        return False
    if trusted and trusted.domains:
        return is_trusted(cover.from_domain, trusted)
    return any(same_site(cover.from_domain, domain_of("mailto:" + to)) for to in cover.to)


def _ticket_note(campaign):
    """Draft one note for the whole campaign. An analyst must check and approve it."""
    members = campaign.members
    many = len(members) > 1
    lines = [f"PHISHING {'CAMPAIGN' if many else 'REPORT'} TRIAGE - DRAFT, PENDING ANALYST APPROVAL",
             f"VERDICT: {campaign.verdict.upper()}" + (f" (the worst of {len(members)} emails)" if many else "")]
    if any(m.result.verdict.llm == "mock" for m in members):
        lines.append("MOCK LLM: these verdicts only test the code. Do not rely on them.")
    if many:
        lines += ["What connects them:", *(f"  - {display(text)}" for text in campaign.shared)]
    lines.append("Emails:")
    for m in members:
        email = m.result.email
        lines += [f"  - {m.verdict.upper()}: {display(email.subject)}",
                  f"    From: {display(f'{email.from_name} <{email.from_address}>')}",
                  f"    To: {display(', '.join(email.to))}",
                  f"    Message-ID: {display(email.message_id)}",
                  f"    File: {display(m.report)}{', ' + m.title.lower() if m.title else ''}"]
        lines += [f"    Not judged in this file: {problem}" for problem in m.problems]
    signs = Counter((f.strong, f.text) for m in members for f in m.result.verdict.findings)
    if signs:
        lines.append("Warning signs found by code:")
        lines += [f"  - {'STRONG: ' if strong else ''}{text}{f' ({count} emails)' if many else ''}"
                  for (strong, text), count in sorted(signs.items(), key=lambda s: (-s[0][0], -s[1], s[0][1]))]
    lines += block_lines(campaign.suggestions)
    if campaign.verdict != "benign":
        lines += next_steps([m.result.verdict for m in members if m.verdict != "benign"])
    lines.append("No action has been taken by PhishDat.")
    return "\n".join(lines)


def draft_replies(reports, campaigns):
    """One reply per file, as (file names, reply). Files that need the same reply are listed together."""
    # A harmless-looking email that is connected to an attack isn't cleared yet.
    in_attack = {m.report for c in campaigns if c.verdict != "benign" for m in c.members}
    replies = {}
    for report in reports:
        reply = (reply_for(report.result, report.name in in_attack) if report.result
                 else draft_reply("needs manual review", []))
        replies.setdefault(reply, []).append(report.name)
    return [(names, reply) for reply, names in replies.items()]


def overview(reports, campaigns):
    """Sum up everything that was checked, in one or two sentences."""
    groups = sum(len(c.members) > 1 for c in campaigns)
    single = len(campaigns) - groups

    def count(number, word):
        return f"{number} {word}{'' if number == 1 else 's'}"
    text = f"{count(len(reports), 'report')}: {count(groups, 'campaign')} and {count(single, 'single email')}."
    unread = sum(1 for r in reports if r.problem)
    return text + (f" {count(unread, 'file')} can't be read." if unread else "")
