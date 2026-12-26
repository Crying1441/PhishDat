"""Run every triage step in order."""

from .enrich import enrich
from .kql import build_queries
from .models import TriageResult
from .parser import parse_file
from .report import suggest_blocks


def triage_file(path, provider):
    email = parse_file(path)
    enrichment = enrich(email, provider)
    queries, query_notes = build_queries(email)
    suggestions, block_notes = suggest_blocks(email, enrichment)
    return TriageResult(email=email, enrichment=enrichment, queries=queries,
                        suggestions=suggestions, notes=query_notes + block_notes)
