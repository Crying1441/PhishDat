# Roadmap 2: does PhishDat make the model better?

[Roadmap 1](docs/ROADMAP_1.md) is finished. This one has three parts: measure, improve, prove.

## Where we stand

With Qwen4 35B, PhishDat judged 103 of 110 emails right. The same model with a simple prompt got 99.

- **The gap is too small to prove anything.** Luck alone would give a gap like this 29% of the time.
- **All 7 mistakes were legitimate emails called "suspicious".** No attack was missed.
- **Two of them came from our own warnings.** The model had both right until our code added them.

A strong model already reads well. So PhishDat has to give it what the email alone doesn't show: who normally writes to you, why a sender check failed, and a second look when the answer is unsure.

## Part 1: Measure

Next up, starting 28 December 2026.

| Test | Question | Time |
|---|---|---|
| Raw email on Qwen4 35B | How good is the model without PhishDat? | 6 minutes |
| Versions 1 to 5 on Qwen4 35B | Which version helped most? | 1 hour |
| Raw email and version 7 on gpt-oss-20b and qwen3.5-9b | Does PhishDat help weaker models more? | 1.5 hours |
| Versions 1 to 5 on gpt-oss-20b and qwen3.5-9b | Which version helped them most? | 5 hours |

**How the raw email test works:** the model gets the email file as it is, with the same simple prompt. PhishDat is left out completely. So far, even the simple prompt got its emails from PhishDat's reader.

From now on, every result also saves the model's reasons, so we can see why it was wrong.

## Part 2: Improve

One step at a time, each as a new version. **A step stays only if it helps.** Otherwise we take it out, which keeps the code small.

| Step | What it adds | Why |
|---|---|---|
| 1. Fairer signs | Explains harmless causes, such as newsletter tracking or forwarding, instead of only warning | Three of our warnings hit 7 legitimate emails and only 1 attack |
| 2. Real Outlook mail | Reads links rewritten by Safe Links, and Microsoft's own check for forwarded mail | Today, such a link can stop an honest forwarded email from ever being called benign |
| 3. Sender history | Learns from a folder of good email who writes to you. It stays on your computer | 4 of the 7 mistakes were from suppliers missing from the trusted list |
| 4. Second look | Asks one more question when the answer is "suspicious" without a strong warning | Across three models, 61 of 65 "suspicious" answers were about legitimate email |
| 5. Solved examples | Shows the model a few solved emails in the prompt | The guidance in the prompt has done most of the work so far, so we build on it |
| 6. AI instructions in any language | Asks the model to look for them separately. Only built if our 86 old attacks fool a real model | Our code only knows common English phrases |

## Part 3: Prove

**What counts as proof,** written before any of these tests ran:

1. The same model judges the same emails with PhishDat, and with only the raw email and a simple prompt.
2. The emails are new. The 110 we tune on don't count.
3. PhishDat fixes more emails than it breaks, by a margin that luck alone would give less than 5% of the time.
4. No score drops to a lower rating.

We publish the result either way.

| Test | Details |
|---|---|
| New, harder emails | We fix the kinds and the number before part 2, and make the emails after it, so nobody can tune for them. Each attack gets a legitimate twin |
| Emails by someone else | About 30, from a person who hasn't seen the code |
| Small model against big model | Can a small model with PhishDat match Qwen4 35B without it? |
| A person with and without PhishDat | 20 reports each way, to compare time and mistakes |
| The 60 held-back emails | One run, at the very end |
| The drafted queries | A run in Azure Data Explorer. So far only their structure is tested |

At today's gap, we'd need about 430 new emails. A bigger gap needs fewer.

## Not now

- **Training our own model.** It would learn the habits of our made-up emails, and score well here without being better on real mail.
- **Bigger models.** Everything runs on one home PC with a 16 GB graphics card and 64 GB of DDR5 RAM.
- **Reading QR codes and images.** It needs new packages and a change to the safety rules. A warning when an email asks you to scan something is possible later.
- **Extra trust for original emails inside a report** from your own organization, until that can be proven safely.

The [rules for the model runs](docs/RESULTS.md#rules-for-the-model-runs) still apply.
