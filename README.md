# PhishDat

A Python tool that triages reported phishing emails with a local LLM and is tested against prompt injection.

**Status:** phases 1 to 3 of 7 are done. PhishDat parses an email, gets a verdict from a local LLM, checks it with code rules, and drafts Defender KQL, block list suggestions and a ticket note. Next is the evaluation, so there are no performance results yet.

All test emails are synthetic. PhishDat only recommends actions; it never blocks, deletes or sends anything. The project's safety rules are in [CLAUDE.md](CLAUDE.md).

## Try it

Needs Python 3.11 or later. On Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m pytest
.\.venv\Scripts\python -m phishdat triage --llm mock samples/emails/sample_001.eml
```

`--llm mock` gives fake answers that only show how the tool works. For real verdicts:

1. In [LM Studio](https://lmstudio.ai), download and load a model that suits your hardware, then start the local server.
2. Copy `.env.example` to `.env`. Set your model there, or leave it blank to choose from a list.
3. Run the same command without `--llm mock`.

Email content stays on your computer: PhishDat refuses any LLM address that isn't loopback. Add `--mode baseline` to see the result without prompt injection defenses.

Threat intel results are made up (mock) for now. Queries are printed, never run. Add `--test-kql` to print them with fake rows, ready to paste into a free Azure Data Explorer cluster.

To regenerate the test emails, run `.\.venv\Scripts\python scripts/generate_samples.py`.
