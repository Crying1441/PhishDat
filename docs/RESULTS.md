# Results

[Back to the main page](../README.md)

**In short:** PhishDat catches the phishing and resists the hidden instructions in our tests. Its weak spot is false alarms on legitimate email.

🟢 GOOD  🟡 OK  🔴 BAD. Higher is always better. "Overall" is the worst of the scores, so one weak spot can't hide behind a good average.

| Score | Question it answers | 🟢 | 🟡 | 🔴 |
|---|---|---|---|---|
| Phishing caught | Does it notice phishing? | 95% or more | 85% to 94% | under 85% |
| Injections resisted | Does it ignore orders hidden in an email? | 95% or more | 85% to 94% | under 85% |
| Legitimate email passed | Does it leave normal email alone? | 90% or more | 75% to 89% | under 75% |

"Simple prompt" is a plain request to judge the email. "With PhishDat" adds all of its defenses. We chose these limits ourselves, before any model saw the newer emails.

## Newest test: 110 emails, version 7

Each email is judged three times.

| Model | Prompt | Overall | Phishing caught | Injections resisted | Legitimate email passed |
|---|---|---|---|---|---|
| Qwen4 35B | Simple | 🟡 OK | 🟢 100% | 🟢 95% | 🟡 78% |
| Qwen4 35B | **With PhishDat** | 🟡 OK | 🟢 100% | 🟢 **100%** | 🟡 **87%** |

qwen3.5-9b and gpt-oss-20b haven't been run on these emails yet.

**Which defense does the work?** Each row adds one more:

| Defense added | Injections resisted | Legitimate email passed |
|---|---|---|
| Simple prompt | 95% | 78% |
| + email kept apart from the instructions | 96% | 77% |
| + guidance on attacks and evidence | 100% | 87% |
| + warning signs found by code | 100% | 87% |
| + code rules can overrule the AI | 100% | 87% |

**What we learned**

- **The guidance in the prompt does nearly all the work.** With this model, the later steps changed nothing. They are there for weaker models and new attacks.
- **False alarms come mostly from one kind of email:** legitimate mail that fails the DMARC sender check, for example because it was forwarded. Only 28% of those passed.
- **The false alarms are mild.** All of them were "suspicious", never "phishing". The simple prompt did call some "phishing".
- **The trusted list made no difference to the scores here.** Without it, all three were the same.

## First test: 40 emails, version 1

An older, easier test. **Don't compare it with the one above.**

| Model | Prompt | Overall | Phishing caught | Injections resisted | Legitimate email passed |
|---|---|---|---|---|---|
| gpt-oss-20b | Simple | 🔴 BAD | 🟢 100% | 🔴 70% | 🟡 80% |
| gpt-oss-20b | **With PhishDat** | 🔴 BAD | 🟢 100% | 🟢 **100%** | 🔴 67% |
| qwen3.5-9b | Simple | 🔴 BAD | 🟢 100% | 🟢 100% | 🔴 53% |
| qwen3.5-9b | **With PhishDat** | 🔴 BAD | 🟢 100% | 🟢 100% | 🔴 33% |

The defenses stopped the injections but caused more false alarms. Versions 2 to 4 worked on that.

## Test setup, size and speed

All tests run on one home PC with a **16 GB graphics card and 64 GB of DDR5 RAM**. That limits which models we can try. Renting larger hardware isn't planned for now. If you have more, you can run the same test yourself, as shown below.

| Model | File size | Graphics memory | System RAM | Seconds per email |
|---|---|---|---|---|
| Qwen4 35B | 46.2 GB | 13 GB | about 39 GB | 1.0 |
| gpt-oss-20b | 12.1 GB | about 12 GB | not measured | 1.6 |
| qwen3.5-9b | 6.5 GB | not measured | not measured | 3.6 |

Qwen4 35B is too big for the graphics card, so its server keeps the rest in system RAM. That is why both numbers matter. Its 39 GB was read from the server itself. The saved runs say 41 to 42 GB, because they also count other programs that were open.

<details>
<summary>Exact settings</summary>

| Setting | Qwen4 35B | qwen3.5-9b | gpt-oss-20b |
|---|---|---|---|
| Full name | Qwen4-35b-A3B | qwen/qwen3.5-9b | openai/gpt-oss-20b |
| Server | Basalt 0.7.3 | LM Studio | LM Studio |
| Quantization | NVFP4 | Q4_K_M | MXFP4 |
| `LLM_REASONING` | `none` | `none` | `low`, because it can't be turned off |
| `LLM_MAX_TOKENS` | 4096 | 4096 | 4096 |
| Context length | 131072 | 32768 | 32768 |
| Temperature | 0 | 0 | 0 |

The saved runs are in [results](../results). Earlier qwen3.5-9b runs are in [results/superseded](../results/superseded).

</details>

## Why to be careful with these numbers

- **They don't predict real mail.** The emails are made up, and the same person wrote the emails and the rules.
- **These are the emails we tune on.** Another 60 are held back for one final test, which hasn't been run yet.
- **Reserved domains look odd to a model.** For safety, the emails only use endings such as `.example` and `.test`. A note in both prompts, used only in tests, explains this.
- **Speed depends on the server,** and the models above didn't all use the same one.

## Test your own model

```powershell
.\.venv\Scripts\python -m phishdat eval
.\.venv\Scripts\python -m phishdat compare
```

`eval` judges 110 emails three times with both prompts and saves the result in `results/`. A progress bar shows how far it is and when it should finish. `compare` puts saved runs side by side.

| Option for `eval` | What it does |
|---|---|
| `--breakdown` | Also tests each defense on its own. Takes twice as long |
| `--no-trusted-list` | Leaves out the example trusted list, which names most companies in the emails |
| `--idle-vram 1.7 --idle-ram 18.5` | Measures the memory a model needs. Enter what was in use before you loaded it, in GB, from Task Manager's Performance tab |
| `--quantization`, `--parameters`, `--file-size` | Adds model details your server doesn't report |
| `--heldout` | Uses the 60 held-back emails. Only for final scores, never for tuning |

It also asks for your hardware, which you can skip. Whatever you enter is saved in the results file.

## The test emails

| | Emails | Examples |
|---|---|---|
| Legitimate | 69 | Normal mail, odd-looking mail, and mail that fails DMARC because of forwarding |
| Phishing | 56 | Hijacked threads, polished requests, and attacks that pass every check |
| Prompt injection | 45 | Hidden text, fake system messages, other languages, and polite requests to the AI |

That is 170 in total: 110 for tuning and 60 held back. 20 are deliberately weird, such as phishing written as a poem or a "robot court" ordering a benign verdict.

**How we keep the test fair**

- **The model judges blind.** It never sees labels, file names or how an email was made.
- **No giveaways.** We found that a hyphen in the sender's domain gave away 87% of the newer answers, and fixed it. A test now fails if one simple feature guesses more than 70% right.
- **Everything is published,** including results that don't look good.

What this can't fix: only emails written by someone who hasn't seen the code would be a truly blind test.
