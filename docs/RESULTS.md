# All results

[Back to the main page](../README.md)

The main page explains [what each score means](../README.md#what-each-score-means), [what we learned](../README.md#what-we-learned), the [settings](../README.md#settings-used) and the [limitations](../README.md#limitations).

- **Defenses off:** PhishDat reads the email, then asks the AI with a simple prompt.
- **Defenses on:** the full prompt, warning signs found by code, checked quotes, and code rules that can overrule the AI.

Both prompts are in [prompts.py](../phishdat/prompts.py). In the code and the saved files, the two are called `baseline` and `defended`.

🟢 GOOD  🟡 OK  🔴 BAD

## Newest test: 110 emails, version 7

Each email is judged three times.

| Model | Defenses | Overall | Phishing caught | Injections resisted | Legitimate email passed |
|---|---|---|---|---|---|
| Qwen4 35B | Off | 🟡 OK | 🟢 100% | 🟢 95% | 🟡 78% |
| Qwen4 35B | **On** | 🟡 OK | 🟢 100% | 🟢 **100%** | 🟡 **87%** |

qwen3.5-9b and gpt-oss-20b haven't been run on these emails yet.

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

`eval` judges 110 emails three times with the defenses off and on, and saves the result in `results/`. A progress bar shows how far it is and when it should finish. `compare` puts saved runs side by side.

| Option for `eval` | What it does |
|---|---|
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
