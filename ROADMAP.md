# Roadmap 2: does PhishDat make the model better?

[Roadmap 1](docs/ROADMAP_1.md) is finished. This one has three parts: measure, improve, prove.

## Where we stand

With Qwen4 35B, PhishDat judged 103 of 110 emails right. The same model without PhishDat got 101. The smaller gpt-oss-20b went from 91 to 102, and qwen3.5-9b from 80 to 94.

- **The gap with Qwen4 is too small to prove anything.** Luck alone would give a gap like this 62% of the time.
- **With the two smaller models, luck is unlikely (about 1% or less).** It still isn't proof, because we tuned on these emails.
- **On 108 harder emails that nothing was tuned on,** gpt-oss-20b went from 88 to 100 right, with none broken. Qwen4 35B went from 97 to 101 and qwen3.5-9b from 69 to 76, which could both be luck. [Details](docs/RESULTS.md#harder-test-108-fresh-emails-version-7)
- **On the older 110 emails, all 7 of Qwen4's mistakes were legitimate emails called "suspicious".** It missed no attack, and neither did qwen3.5-9b. gpt-oss-20b missed one.
- **Two of them came from our own warnings.** The model had both right until our code added them.
- **There are gaps after the verdict too,** such as next steps that don't fit the attack. The block drafts and the queries are already fixed (steps 1 and 2).

**What's missing is context.** PhishDat reads an email well, but judges it like a stranger who has never seen your company's mail. So the next steps give it what the email alone doesn't show: who normally writes to you, why a sender check failed, and what you decided about similar emails.

## Part 1: Measure

Finished on 1 January 2027.

| Test | Question | Time |
|---|---|---|
| ✅ Raw email on Qwen4 35B | How good is the model without PhishDat? [101 of 110 right](docs/RESULTS.md#newest-test-on-the-older-110-emails-version-7) | 6 minutes |
| ✅ Versions 1 to 5 on Qwen4 35B | Which version helped most? [Version 3, with fewer false alarms](docs/RESULTS.md#newest-test-on-the-older-110-emails-version-7) | 1 hour |
| ✅ Raw email and version 7 on gpt-oss-20b | Does PhishDat help weaker models more? [Yes, this one: from 91 to 102 of 110 right](docs/RESULTS.md#gpt-oss-20b-in-detail) | 45 minutes |
| ✅ Raw email and version 7 on qwen3.5-9b | Does it help this one too? [Yes, from 80 to 94 of 110 right](docs/RESULTS.md#qwen35-9b-in-detail) | 1.5 hours |
| ✅ Harder emails on gpt-oss-20b and qwen3.5-9b | Does it also help on emails it was never tuned on? [Yes for gpt-oss-20b, unclear for qwen3.5-9b](docs/RESULTS.md#harder-test-108-fresh-emails-version-7) | 1 hour 20 minutes |
| ✅ Harder emails on Qwen4 35B | The same for the strongest model. [Unclear: from 97 to 101 of 108, mostly from one trick](docs/RESULTS.md#harder-test-108-fresh-emails-version-7) | 20 minutes |
| ✅ Versions 1 to 5 on gpt-oss-20b and qwen3.5-9b | Which version helped them most? [Version 3 again](docs/RESULTS.md#newest-test-on-the-older-110-emails-version-7) | 4 hours |

**How the raw email test works:** the model gets the email file as it is, with the same simple prompt. PhishDat is left out completely. In the older "defenses off" test, PhishDat's reader still prepared the email.

From now on, every result also saves the model's reasons, so we can see why it was wrong.

## Part 2: Improve

One step at a time. **A step stays only if it helps.** Otherwise we take it out, which keeps the code small.

### No fixes made to pass a test

It's easy to write a rule for an attack we already know, and then pass our own test for it. That proves nothing. So for every step that changes how emails are judged:

1. **Fresh emails each time.** New names, new wording and new kinds of tricks. Once we've used an email to improve something, it no longer counts as a test for it.
2. **Some kinds of tricks stay unseen.** We don't build for them. We report known and unseen kinds separately, because a big gap between them means we only learned our own tests.
3. **Fix the cause, not the example.** A new rule has to help with tricks other than the one that inspired it. Otherwise we leave it out.
4. **Every attack gets a legitimate twin,** so flagging everything doesn't score well.

[Our first check](TESTING.md#do-we-only-catch-the-tricks-we-know) shows why this matters.

### Can start now

These steps don't change how an email is judged, so they need no model run. ✅ means it's built.

| Step | What it adds | Why |
|---|---|---|
| ✅ 1. Safer block drafts | Holds back block drafts unless an email is called "phishing" | 9 legitimate emails came with a draft to block the sender or its website. [Now none do](TESTING.md#safer-block-drafts) |
| ✅ 2. Better Defender queries | Shows who wrote back, who signed in after a click, and where the email is now | 14 of 65 attacks have no link or file, and no query looked for replies. [Now every attack has one](TESTING.md#better-defender-queries) |
| ✅ 3. A reply to the coworker | Drafts a short answer for the person who reported the email | PhishDat wrote a ticket for the analyst, but nothing for them. [Now they get an answer too](TESTING.md#a-reply-to-the-coworker) |
| ✅ 4. A picture and automatic tests | Puts a screenshot on the main page, and runs the tests on GitHub after every change | The main page had no picture, and the tests only ran on one PC. [Now they run on Windows and Linux](TESTING.md#automatic-tests) |

### After part 1

Each of these steps gets its own model run, so we can see what it changed. They are in the order we plan to build them. ⭐ marks the five that should help most. ❌ means we tried it and took it out. We picked them by [going through every mistake](TESTING.md#what-is-still-missing) the three models made.

| Step | What it adds | Why |
|---|---|---|
| ✅ ⭐ 5. A much harder test | 108 new emails: 18 kinds of tricks, each with a legitimate twin. 8 kinds stay unseen, and a script makes fresh emails each time | Qwen4 alone already gets 101 of 110 right, so the older emails leave almost no room to show a big gain. [What's in it, and the first results](TESTING.md#a-much-harder-test) |
| ❌ 6. Fairer signs | Explains harmless causes, such as newsletter tracking or forwarding, instead of only warning | Three of our warnings hit 7 legitimate emails and only 1 attack. [Tried and taken out](TESTING.md#version-8-fairer-signs-tried-not-kept): fewer false alarms, but two more missed attacks |
| ✅ ⭐ 7. Sender history | Learns from a folder of good email who writes to you, from which mail servers, and which sites they link to. It stays on your computer | The most promising step. 4 of Qwen4's 7 mistakes were suppliers missing from the trusted list. [Built and tested](TESTING.md#version-9-sender-history): over two models, 29 missed attacks instead of 39, but a few more false alarms |
| ⭐ 8. The AI collects facts, our code decides | The model answers small questions: what does the email ask for, who is it from, is it only quoting an attack? Fixed rules then pick the verdict and the next steps | An attacker would have to fake several facts instead of one word. It should also stop mistakes such as calling a short story phishing, or [every link to a new site suspicious](TESTING.md#version-10-no-warning-about-new-sites-tried-not-kept). Tickets get advice that fits, such as for the 11 attacks about money or a phone call |
| ⭐ 9. A second look | Asks one more question when the answer is "suspicious" without a strong warning: is there a harmless explanation? | 26 of the 31 mistakes were legitimate emails called "suspicious" |
| ⭐ 10. Learning from solved cases | Shows the model similar emails that you've already confirmed, so it gets better as you correct it | Guidance in the prompt has helped most so far. It added 10 right answers for gpt-oss-20b and 12 for qwen3.5-9b |
| 11. Real Outlook mail | Reads links rewritten by Safe Links, and Microsoft's own check for forwarded mail | Today, such a link can stop an honest forwarded email from ever being called benign |
| 12. AI instructions in any language | Asks the model to look for them separately. Only built if our 86 old attacks fool a real model | Our code only knows common English phrases |

## Part 3: Prove

**What counts as proof,** written before any of these tests ran:

1. The same model judges the same emails with PhishDat, and with only the raw email and a simple prompt.
2. The emails are new. The 110 we tune on don't count.
3. PhishDat fixes more emails than it breaks, by a margin that luck alone would give less than 5% of the time.
4. No score drops to a lower rating.

We publish the result either way.

| Test | Details |
|---|---|
| New, harder emails | 360 emails: the [18 kinds](TESTING.md#a-much-harder-test) from step 5, with 10 attacks and 10 twins each. We fixed this before any model saw such an email. The 108 from step 5 don't count, because we've now looked at the mistakes. We make the new ones after step 12 with a new seed, so nobody can tune for them |
| Emails by someone else | About 30, from a person who hasn't seen the code |
| Small model against big model | Can a small model with PhishDat match Qwen4 35B without it? |
| A person with and without PhishDat | 20 reports each way, to compare time and mistakes |
| The 60 held-back emails | One run, at the very end |
| The drafted queries | A run in Defender. They already [work in Microsoft's query engine](TESTING.md#better-defender-queries), but only with fake data |

At Qwen4's gap to the raw email, we'd need about 900 new emails. A bigger gap needs fewer.

## Not now

- **Training our own model.** It would learn the habits of our made-up emails, and score well here without being better on real mail. Step 10 learns from solved cases without any training.
- **Letting two models vote.** [It didn't help](TESTING.md#what-is-still-missing) on the saved answers.
- **Bigger models.** Everything runs on one home PC with a 16 GB graphics card and 64 GB of DDR5 RAM.
- **Reading QR codes and images.** It needs new packages and a change to the safety rules. Step 5 shows whether the model spots such emails by their text.
- **Extra trust for original emails inside a report** from your own organization, until that can be proven safely.

The [rules for the model runs](docs/RESULTS.md#rules-for-the-model-runs) still apply.
