# PhishDat

A Python tool that triages reported phishing emails with a local LLM and is tested against prompt injection.

**Status:** phases 1 and 2 of 7 are done: synthetic test emails, email parser, mock threat intel, Defender KQL and block list suggestions. There is no LLM verdict yet.

All test emails are synthetic. PhishDat only recommends actions; it never blocks, deletes or sends anything. The project's safety rules are in [CLAUDE.md](CLAUDE.md).

## Try it

Needs Python 3.11 or later. On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m phishdat triage samples/emails/sample_001.eml
.\.venv\Scripts\python -m pytest
```

Threat intel results are made up (mock) for now. Queries are printed, never run. Add `--test-kql` to print them with fake rows, ready to paste into a free Azure Data Explorer cluster.

To regenerate the test emails, run `.\.venv\Scripts\python scripts/generate_samples.py`.
