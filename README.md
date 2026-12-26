# PhishDat

A Python tool that triages reported phishing emails with a local LLM and is tested against prompt injection.

**Status:** phases 1 to 4 of 7 are done. PhishDat parses an email, gets a verdict from a local LLM, checks it with code rules, and drafts Defender KQL, block list suggestions and a ticket note. It can also score a model on the test emails and compare saved runs. No results are published yet.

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

## Evaluate a model

```powershell
.\.venv\Scripts\python -m phishdat eval
.\.venv\Scripts\python -m phishdat compare
```

`eval` judges all 40 test emails three times in both modes and saves a file in `results/`. That is 240 verdicts, so it can take a while. `compare` builds a table from the saved files. Scoring is explained at the top of [evaluate.py](phishdat/evaluate.py). `eval --llm mock` only tests the code, and its results are labeled as mock.

## More details

Threat intel results are made up (mock) for now. Queries are printed, never run. Add `--test-kql` to print them with fake rows, ready to paste into a free Azure Data Explorer cluster.

To regenerate the test emails, run `.\.venv\Scripts\python scripts/generate_samples.py`.
