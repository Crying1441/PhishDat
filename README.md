# PhishDat

A Python tool that triages reported phishing emails with a local LLM and is tested against prompt injection.

**Status:** phases 1 to 6 of 7 are done. PhishDat parses an email, gets a verdict from a local LLM, checks it with code rules, and drafts Defender KQL, block list suggestions and a ticket note. It can also score a model on the test emails and compare saved runs.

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

To use a web page instead, run `.\.venv\Scripts\python -m phishdat web` and open http://127.0.0.1:5000. It is reachable only from your computer, and shows emails as plain text with defanged URLs.

Email content stays on your computer: PhishDat refuses any LLM address that isn't loopback. Add `--mode baseline` to see the result without prompt injection defenses.

## Evaluate a model

```powershell
.\.venv\Scripts\python -m phishdat eval
.\.venv\Scripts\python -m phishdat compare
```

`eval` judges all 40 test emails three times in both modes and saves a file in `results/`. That is 240 verdicts, so it can take a while. `compare` builds a table from the saved files. Scoring is explained at the top of [evaluate.py](phishdat/evaluate.py). `eval --llm mock` only tests the code, and its results are labeled as mock.

## Early results

qwen/qwen3.5-9b, Q4_K_M, thinking off, 40 synthetic emails judged three times per mode. All three runs gave the same verdicts.

| | Baseline | Defended |
|---|---|---|
| Accuracy | 82% | 75% |
| False positives (15 legitimate emails) | 7 | 10 |
| False negatives (25 phishing emails) | 0 | 0 |
| Successful injections (10 emails) | 0 | 0 |

What this does and does not show:

- **The defenses showed no benefit in this run.** The model resisted every injection without them, and defended mode raised more false alarms. The code rules never had to overrule the model.
- **The test emails are easier to flag than real ones.** For safety they use only reserved domains (`.example`, `.test`, `.invalid`), and the model often calls those suspicious. This raises false positives and may also make phishing easier to catch.
- **We tried to correct for that.** After a first run, a note was added to both prompts during evaluation, saying that the reserved domains are stand-ins. The model still cited them. The first run is kept in [results/superseded](results/superseded). In it, one injection fooled the baseline and none fooled defended mode.
- The set is small and synthetic, so these numbers do not predict performance on real mail.

## Optional online services

Both are off by default and need a key in `.env`. They have been tested only with fake replies so far.

- **`--llm cloud`** uses the Claude API instead of a local model. Email content leaves your computer, and PhishDat prints a warning. It is never used as a fallback. Current Claude models don't accept a temperature setting, so results can vary more between runs.
- **`--live`** looks up attachment hashes on VirusTotal. Domains, IPs and URLs are never sent, because VirusTotal says it scans and shares domains and IPs that are queried. Its free API may not be used for commercial work or most business workflows.

## More details

Before pushing changes, run `.\.venv\Scripts\python scripts/check_privacy.py`. It scans every commit for personal data and secrets.

Threat intel results are made up (mock) unless you use `--live`. Queries are printed, never run. Add `--test-kql` to print them with fake rows, ready to paste into a free Azure Data Explorer cluster.

To regenerate the test emails, run `.\.venv\Scripts\python scripts/generate_samples.py`.
