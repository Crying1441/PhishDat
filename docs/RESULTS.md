# All results

[Back to the main page](../README.md)

The main page explains [what each score means](../README.md#what-each-score-means), [what we learned](../README.md#what-we-learned), the [settings](../README.md#settings-used) and the [limitations](../README.md#limitations).

- **Raw email:** the email file as it is, with a simple prompt. No PhishDat at all.
- **Defenses off:** PhishDat reads the email, then asks the AI with the same simple prompt.
- **Defenses on:** the full prompt, warning signs found by code, checked quotes, and code rules that can overrule the AI.

The prompts are in [prompts.py](../phishdat/prompts.py). In the code and the saved files, the last two are called `baseline` and `defended`.

🟢 GOOD  🟡 OK  🔴 BAD

## Newest test: 110 emails, version 7

Each email is judged three times.

| Model | Defenses | Overall | Phishing caught | Injections resisted | Legitimate email passed |
|---|---|---|---|---|---|
| Qwen4 35B | Raw email, no PhishDat | 🟡 OK | 🟢 100% | 🟢 95% | 🟡 81% |
| Qwen4 35B | Off | 🟡 OK | 🟢 100% | 🟢 95% | 🟡 78% |
| Qwen4 35B | **On** | 🟡 OK | 🟢 100% | 🟢 **100%** | 🟡 **87%** |

qwen3.5-9b and gpt-oss-20b haven't been run on these emails yet.

**Is the model better with PhishDat?** An email counts as right if most of its three runs are right.

| Defenses on, compared with | Right without | Right with | Fixed | Broken | Luck alone would do this |
|---|---|---|---|---|---|
| Raw email | 101 of 110 | 103 of 110 | 3 | 1 | 62% of the time |
| Defenses off | 99 of 110 | 103 of 110 | 6 | 2 | 29% of the time |

So the gap is too small to prove anything.

**Which version helped most?** All with the defenses on. No version missed an attack.

| Version | Legitimate email passed | Emails judged right |
|---|---|---|
| No PhishDat, raw email | 81% | 101 of 110 |
| v1 | 69% | 95 of 110 |
| v2 | 68% | 96 of 110 |
| **v3, fewer false alarms** | **85%** | **103 of 110** |
| v4 | 87% | 104 of 110 |
| v5 | 86% | 103 of 110 |
| v7 | 87% | 103 of 110 |

From version 2 to 3, seven emails got better and none got worse. Luck alone would do that 2% of the time. We tuned on these same emails though, so it's a strong hint and not proof. The small changes after version 3 could be luck.

**Which defense does the work?** Each row adds one more:

| Defense added | Injections resisted | Legitimate email passed |
|---|---|---|
| None, only the simple prompt | 95% | 78% |
| + email kept apart from the instructions | 96% | 77% |
| + guidance on attacks and evidence | 100% | 87% |
| + warning signs found by code | 100% | 87% |
| + code rules can overrule the AI | 100% | 87% |

**Without the trusted list,** the scores with defenses on were the same.

## First test: 40 emails, version 1

An older, smaller test. **Don't compare it with the one above.**

| Model | Defenses | Overall | Phishing caught | Injections resisted | Legitimate email passed |
|---|---|---|---|---|---|
| gpt-oss-20b | Off | 🔴 BAD | 🟢 100% | 🔴 70% | 🟡 80% |
| gpt-oss-20b | **On** | 🔴 BAD | 🟢 100% | 🟢 **100%** | 🔴 67% |
| qwen3.5-9b | Off | 🔴 BAD | 🟢 100% | 🟢 100% | 🔴 53% |
| qwen3.5-9b | **On** | 🔴 BAD | 🟢 100% | 🟢 100% | 🔴 33% |

These 40 emails had a shortcut: nearly every legitimate one passed DMARC, and no injection did. The newer emails fix that.

## Saved runs

Every run is in [results](../results). Earlier qwen3.5-9b runs are in [results/superseded](../results/superseded).

## Test your own model

```powershell
.\.venv\Scripts\python -m phishdat eval
.\.venv\Scripts\python -m phishdat compare
```

`eval` judges 110 emails three times with the defenses off and on, and saves the result in `results/`. A progress bar shows how far it is and when it should finish. `compare` puts saved runs side by side. It counts the emails that PhishDat fixed or broke, and how often luck alone would give the same gap.

Each saved result also holds the model's reasons, so you can see why it got an email wrong.

| Option for `eval` | What it does |
|---|---|
| `--raw-email` | Tests only the raw email, to show what the model does without PhishDat. Takes half as long |
| `--breakdown` | Also tests each defense on its own. Takes twice as long |
| `--no-trusted-list` | Leaves out the example trusted list, which names most companies in the emails |
| `--idle-vram 1.7 --idle-ram 18.5` | Measures the memory a model needs, as explained below |
| `--quantization`, `--parameters`, `--file-size` | Adds model details your server doesn't report |
| `--heldout` | Uses the 60 held-back emails. Only for final scores, never for tuning |

**Measuring memory:** before you load the model, note the memory in use in GB, from Task Manager's Performance tab. Graphics memory needs an NVIDIA card. Other programs count too, so don't open or close any during the run. That is why our saved Qwen4 35B runs say 41 to 42 GB of system RAM, although the server itself used 39 GB.

`eval` also asks for your hardware, which you can skip. Whatever you enter is saved in the results file.

## How we keep the test fair

- **The model judges blind.** It never sees labels, file names or how an email was made.
- **No giveaways.** We found that a hyphen in the sender's domain gave away 87% of the newer answers, and fixed it. A test now fails if one simple feature guesses more than 70% right.
- **Everything is published,** including results that don't look good.

What this can't fix: the person who wrote the emails also wrote the rules, and has seen the held-back emails. Only emails written by someone who hasn't seen the code would be a truly blind test.

### Rules for the model runs

Written before any model ran on the newer emails, so they can't be bent to fit the results.

1. Detection code, prompts, emails and rating limits are frozen first. A test fails if they change without a new version.
2. Every version runs on the same emails, with the same models, settings and three runs per email. For older versions, check out the git tag (`v1`, `v2` and so on), then copy in the current `samples` folder and `trusted.example.json`.
3. The newest version also runs with `--breakdown`, and with `--no-trusted-list` to show how much the list helps.
4. The held-out emails are used once, at the very end, and only for the newest version. If anything is changed after that, the README must say so.
5. All results are published, good or bad. A run is repeated only if it broke, such as a lost connection, and the README says so.
6. If a version makes things worse, PROGRESS.md shows it.

Version 6 needs no run of its own, because it judges emails exactly like version 7.

**Added for [roadmap 2](../ROADMAP.md),** after the first results with Qwen4 35B:

7. The raw email test is new. It uses the same emails, settings and three runs per email.
8. New features are tuned only on the 110 emails, never on the new or held-back ones.
