"""Run every triage step in order."""

from pathlib import Path

from .enrich import enrich
from .kql import build_queries
from .models import TriageResult
from .parser import parse_report
from .report import suggest_blocks, ticket_note
from .rules import overall_verdict
from .verdict import get_verdict


def triage_file(path, provider, client, mode="defended", trusted=None):
    return triage_bytes(Path(path).read_bytes(), provider, client, mode, trusted)


def triage_bytes(data, provider, client, mode="defended", trusted=None):
    """Judge an email and every email attached to it. The worst verdict counts."""
    email, attached, problems = parse_report(data)
    result = _triage(email, provider, client, mode, trusted)
    result.attached = [_triage(e, provider, client, mode, trusted) for e in attached]
    result.problems = problems
    result.overall_verdict = overall_verdict(
        [r.verdict.final_verdict for _, r in result.parts()], problems)
    if attached and result.verdict.final_verdict == "benign":
        result.queries = []
        result.notes = ["No queries or block drafts: this is a harmless cover message."]
    result.ticket_note = ticket_note(result)
    return result


def _triage(email, provider, client, mode, trusted):
    enrichment = enrich(email, provider)
    verdict = get_verdict(email, enrichment, client, mode, trusted=trusted)
    queries, query_notes = build_queries(email)
    if verdict.final_verdict == "benign":
        suggestions, block_notes = [], ["No block suggestions: the verdict is benign."]
    else:
        suggestions, block_notes = suggest_blocks(email, enrichment)
    return TriageResult(email=email, verdict=verdict, enrichment=enrichment, queries=queries,
                        suggestions=suggestions, notes=query_notes + block_notes)
