"""Run every triage step in order."""

from pathlib import Path

from .enrich import enrich
from .kql import build_queries
from .models import TriageResult
from .parser import parse_bytes
from .report import suggest_blocks, ticket_note
from .verdict import get_verdict


def triage_file(path, provider, client, mode="defended", trusted=None):
    return triage_bytes(Path(path).read_bytes(), provider, client, mode, trusted)


def triage_bytes(data, provider, client, mode="defended", trusted=None):
    email = parse_bytes(data)
    enrichment = enrich(email, provider)
    verdict = get_verdict(email, enrichment, client, mode, trusted=trusted)
    queries, query_notes = build_queries(email)
    if verdict.final_verdict == "benign":
        suggestions, block_notes = [], ["No block suggestions: the verdict is benign."]
    else:
        suggestions, block_notes = suggest_blocks(email, enrichment)
    result = TriageResult(email=email, verdict=verdict, enrichment=enrichment, queries=queries,
                          suggestions=suggestions, notes=query_notes + block_notes)
    result.ticket_note = ticket_note(result)
    return result
