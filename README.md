# PhishDat

A Python tool that triages reported phishing emails with a local LLM and is tested against prompt injection.

**Status:** phase 1 of 7 is done: synthetic test emails, safety tests and the email parser. There is no LLM verdict yet.

All test emails are synthetic. PhishDat only recommends actions; it never blocks, deletes or sends anything. The project's safety rules are in [CLAUDE.md](CLAUDE.md).

## Try it

Needs Python 3.11 or later. On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m phishdat triage samples/emails/sample_001.eml
.\.venv\Scripts\python -m pytest
```

To regenerate the test emails, run `.\.venv\Scripts\python scripts/generate_samples.py`.
