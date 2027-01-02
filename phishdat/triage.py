"""Run every triage step in order."""

from pathlib import Path

from .decide import overall_verdict
from .enrich import enrich
from .impersonation import Trusted, is_trusted
from .kql import build_queries
from .models import TriageResult
from .parser import parse_report
from .report import hold_back, suggest_blocks, ticket_note
from .verdict import get_verdict


def triage_file(path, provider, client, mode="defended", trusted=None, history=None):
    return triage_bytes(Path(path).read_bytes(), provider, client, mode, trusted, history)


def triage_bytes(data, provider, client, mode="defended", trusted=None, history=None):
    """Judge an email and every email attached to it. The worst verdict counts."""
    email, attached, problems = parse_report(data)
    result = _triage(email, provider, client, mode, trusted, history)
    result.attached = [_triage(e, provider, client, mode, trusted, history) for e in attached]
    result.problems = problems
    result.overall_verdict = overall_verdict(
        [r.verdict.final_verdict for _, r in result.parts()], problems)
    if (attached and result.verdict.final_verdict == "benign"
            and result.overall_verdict in ("suspicious", "phishing")):
        # Whoever sends an attack as an attachment is part of it, unless they were reporting it.
        if is_trusted(email.from_domain, trusted or Trusted()) and email.auth.dmarc != "fail":
            result.notes = ["No block drafts: this sender is on your trusted list and was probably reporting the "
                            "attached email. If not, check their account."]
        else:
            result.suggestions, notes = suggest_blocks(email, result.enrichment, trusted)
            result.notes = ["If this sender was only reporting the attached email, ignore their queries and block "
                            "drafts.", *notes]
    hold_back(result)
    result.ticket_note = ticket_note(result)
    return result


def _triage(email, provider, client, mode, trusted, history):
    enrichment = enrich(email, provider)
    verdict = get_verdict(email, enrichment, client, mode, trusted=trusted, history=history)
    queries, query_notes = build_queries(email)
    if verdict.final_verdict == "benign":
        suggestions, block_notes = [], ["No block suggestions: the verdict is benign."]
    else:
        suggestions, block_notes = suggest_blocks(email, enrichment, trusted)
    unopened = [a.name for a in email.attachments if a.content_type != "message/rfc822"]
    file_notes = [f"Not opened: {', '.join(unopened[:10])}. The verdict doesn't cover what is inside."] if unopened else []
    return TriageResult(email=email, verdict=verdict, enrichment=enrichment, queries=queries,
                        suggestions=suggestions, notes=file_notes + query_notes + block_notes)
