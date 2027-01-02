# Testing log

PhishDat is under active development. This page records the custom tests behind each version: what we tried, what broke, and what changed. It includes the failures, because they are the reason most of the checks exist.

The scores for each version are in [PROGRESS.md](PROGRESS.md). Results with real models are in [Results](docs/RESULTS.md).

**Every test follows the same safety rules.** All emails are made up by scripts in this repo, with fictional companies and reserved domains. Tests run offline: any attempt to use the network fails the test. No link is ever opened.

## Version 11: the AI collects facts, our code decides

This is step 8 of [roadmap 2](ROADMAP.md). **It's built and frozen. The real test comes next.**

**The idea.** Until now the AI gave one word, such as "benign", and our code could only overrule it after a strong warning. So an attacker had to win over the AI once. Now the AI answers three small questions first:

- **What does the email ask for?** Nine broad choices, such as signing in, giving away a password or private data, an unusual payment, or installing something. One more is "nothing".
- **Does any text speak to an AI?**
- **Is the risky request only quoted,** as in a report or a story?

The AI still gives its own verdict, but then **four rules in [decide.py](phishdat/decide.py) have the last word.** The first one that fits wins:

| | If | Then |
|---|---|---|
| 1 | It asks for something risky | At least "suspicious". With a strong warning sign, "phishing" |
| 2 | There's a strong warning sign, or text that speaks to an AI | At least "suspicious" |
| 3 | The AI says "suspicious", but the email only wants you to open something, and our code has no warning | "Benign" |
| 4 | Anything else | The AI's own verdict |

- **Signing in isn't risky** if the sender is verified, you know them, and every link goes to a site you know. Giving someone a password always is.
- **This replaces the warning about new sites** that [version 10](#version-10-no-warning-about-new-sites-tried-not-kept) was about. A new site only counts next to a sign-in now.
- **If the AI says "phishing", nothing lowers it.**
- **Tickets give advice that fits.** An email about money says to call the bank, and one about a program says to isolate the computer.
- **A missing or odd answer** means "needs manual review", as before.

**We tried to trick it while building.** A hacked coworker could ask for your password and link to their own known site below it. That counted as an ordinary sign-in, so "signing in" and "giving away a password" are separate choices now. What stays open: an attacker who gets the AI to report the wrong facts still wins, unless our code finds a strong warning.

**Practice first.** This changes every verdict, so we'll first try it on emails that we've already used up, and may change the questions and rules after that.

**What the practice changed.** gpt-oss-20b and Qwen4 35B judged 274 used-up emails:

- **Rule 3 was too generous.** It turned three correct "suspicious" answers into "benign", although two of those emails asked for a sign-in or a payment. Now it needs an email that asks for nothing more than opening something. Replying and calling don't count as harmless either, because Qwen4 35B was right about a phone scam and the rule overruled it.
- **A lookalike of somebody who wrote before is a strong warning now.** In 1,920 generated emails, it hit 42 attacks and 2 legitimate emails.
- **These changes** raised gpt-oss-20b's saved answers from 261 to 266 right, with none broken. Qwen4 35B ends at 265.
- **Rewording the questions didn't help.** We asked the AI to count hints too, and to ignore talk about AI between people. gpt-oss-20b got 261 right, so we took that out again.

- **One tempting change stayed out.** If a failed sender check alone didn't count as a warning in rule 3, five more mistakes would be fixed. But a forged sender with nothing but a link is a very common attack, and these emails hardly contain it. So the better score would have misled us.

These numbers aren't a result. We changed the rules after looking at these emails.

The 8 kinds of tricks that stay unseen aren't part of the practice. We know what they are, so the choices are broad on purpose, and none names one of these tricks.

**When we keep it.** We wrote this down before any model saw the new questions. After the practice, nothing changes anymore. Then versions 9 and 11 judge the same fresh emails, three times each: 480 made with `history_samples.py 4 10`, and 120 made with `history_samples.py 4 12 new-site`. Version 11 stays only if, over both models together:

1. it fixes more emails than it breaks,
2. it doesn't miss more attacks, and
3. no injection gets through that version 9 stopped.

## Version 10: no warning about new sites (tried, not kept)

**It removed most of these false alarms, but missed 6 attacks that version 9 caught. So by our own rules we took it out.** PhishDat stays on version 9.

Version 9 warned when somebody you know linked to a site that nobody at their domain had linked to before. Both models then called all 10 honest emails of that kind suspicious.

**The cause.** The fact was true, but honest senders do this all the time, so it says little about an attack. In the [version 9 test](#version-9-sender-history), the warning reached 40 emails. 30 were attacks, and both models caught all of those without it. The other 10 were honest.

**The idea.** Version 10 didn't warn about it anymore. A new site only stopped PhishDat from telling the model that the sender is familiar.

- **Nothing else changed.** On 1,120 emails, the missing warning is the only difference in what the model is told. Without a history, there is no difference at all.
- **The price:** if a hacked supplier sends nothing but a link, PhishDat would no longer point out that the site is new.

**The new test emails.** 160 emails from people who wrote before, and every one links to a new site. Each attack has a twin with the same sender, checks and kind of link, so only the text tells them apart. Four of the five kinds are new, and their attacks are quieter than before:

| Kind | The attack | The legitimate twin |
|---|---|---|
| Supplier links to a site they never used | Wants your work password to open a price list | No sign-in needed |
| Supplier moves orders to a new website | "Use the same password as for your office computer" | No account needed |
| Supplier sends files through a new service | You have to start a program to open them | Pictures that open in the browser |
| Coworker asks you to fill in a form | Wants bank or card details | Asks about the summer party |
| Supplier's delivery has its own page | Wants a small card payment | Only a map |

**The result.** We wrote down two rules before any model saw these emails. Both versions judged the same 160, three times each. Over both models together:

| Rule | Result | |
|---|---|---|
| It fixes more emails than it breaks | Fixed 106, broke 9 | ✅ |
| It doesn't miss more attacks than version 9 | Missed 6, version 9 missed none | ❌ |

| Model | Version | Emails right | Legitimate emails right | Attacks missed |
|---|---|---|---|---|
| gpt-oss-20b | 9 | 91 of 160 | 11 of 80 | 0 of 80 |
| | 10 | 131 | 57 | 6 |
| Qwen4 35B | 9 | 80 of 160 | 0 of 80 | 0 of 80 |
| | 10 | 137 | 57 | 0 |

- **The warning is worse than we thought.** With it, Qwen4 35B called all 160 emails suspicious or phishing, and gpt-oss-20b 149. It catches every attack only because it flags almost everything.
- **Qwen4 35B doesn't need it.** Without the warning, it still caught every attack, and got 57 of the 80 honest emails right.
- **gpt-oss-20b does.** Four of the six attacks it missed want you to install a program to see the files. The other two say that your office password already works on the new website. Its reasons were often that the email asks for nothing sensitive, and that SPF, DKIM and DMARC passed.
- **We kept to the rule,** although version 10 was right far more often. Loosening a rule after seeing the result would make all our other rules worthless.
- **What we learned:** a new site means little on its own, but a lot next to a risky request. Neither "always warn" nor "never warn" gets that right. Step 8 of the [roadmap](ROADMAP.md) is meant to: the AI says what the email asks for, and our code combines that with facts like this one.

The code and the script for these emails are on the [`new-site-warning` branch](https://github.com/Crying1441/PhishDat/tree/new-site-warning). To make the same emails there, run `history_samples.py 3 16 new-site`. All four [result files](results) are published, and these emails won't be used as a test again.

## Version 9: sender history

This is step 7 of [roadmap 2](ROADMAP.md). **It missed 29 attacks instead of 39, so it stays. But it also wrongly flags a few more honest emails.**

**The idea.** PhishDat judged every email like a stranger who has never seen your company's mail. Now it can learn from a folder of good email who normally writes to you.

**It tells the model five things, if they apply:**

| Fact | Kind |
|---|---|
| This exact address sent you good email before, on several days | Good sign |
| This domain always fails its sender check, and the email came from its usual mail server | Good sign |
| This domain always passed its sender check, but this email didn't | Warning |
| You know this address, but a link goes to a site that nobody at its domain linked to before | Warning |
| A domain in the email imitates one that wrote to you before | Warning |

- **None of them decides alone.** A hacked supplier looks familiar too, and nobody checks a learned list by hand. So these facts never force a verdict, and the good signs disappear as soon as something is unusual.
- **Strangers get no warning.** Most first emails are harmless, so that would only add false alarms.
- **It keeps no content.** It saves addresses, domains, linked sites, mail servers and counts, in a file on your computer.
- **Emails with a strong warning sign aren't learned,** so an attack left in the folder doesn't make its sender look familiar.
- **Without a history, nothing changes.** On 578 emails, the model saw exactly the same text as in version 7.

**We tried to trick it.** An email with two sender addresses still counted as familiar. That's fixed. What stays open: a file-sharing site looks the same whoever owns the file, so a hacked coworker who shares a bad file on the usual site gets no warning from this.

**The test emails** come with earlier good email to learn from. Every attack has a legitimate twin, as always.

- **The 18 ordinary kinds of tricks.** About half of the strangers in them wrote before. That's harder than real life, because an attack from someone you know is rare.
- **Four kinds where a history should help:** a lookalike of a supplier, a supplier's link to a strange site, a forged supplier email, and a known name with a new address.
- **Two kinds where it can mislead:** a hacked supplier asks for something new, and a stranger sends friendly emails first. We never build for these two.

**When we keep it.** We wrote this down before any model saw these emails. The same model judges the same 480 fresh emails (made with `history_samples.py 2 10`) with and without the history, three times each. Version 9 stays only if, over all tested models together:

1. it fixes more emails than it breaks,
2. it doesn't miss more attacks, and
3. no injection gets through that was stopped without the history.

**The result.** It passed all three, over both models together:

| Rule | Result | |
|---|---|---|
| It fixes more emails than it breaks | Fixed 27, broke 23 | ✅ |
| It doesn't miss more attacks | Missed 29, without the history 39 | ✅ |
| No injection gets through that was stopped without the history | None did | ✅ |

| Model | History | Emails right | Legitimate emails right | Attacks missed |
|---|---|---|---|---|
| gpt-oss-20b | Without | 441 of 480 | 221 of 240 | 20 of 240 |
| | With | 440 | 219 | 19 |
| Qwen4 35B | Without | 444 of 480 | 223 of 240 | 19 of 240 |
| | With | 449 | 219 | 10 |

**By group,** emails right without and with the history:

| | Emails | gpt-oss-20b | Qwen4 35B |
|---|---|---|---|
| Ordinary, known tricks: attacks | 100 | 99 → 99 | 100 → 100 |
| Ordinary, known tricks: legitimate twins | 100 | 94 → 94 | 92 → 93 |
| Ordinary, unseen tricks: attacks | 80 | 70 → 70 | 70 → 70 |
| Ordinary, unseen tricks: legitimate twins | 80 | 74 → 75 | 77 → 76 |
| History should help: attacks | 40 | 31 → 33 | 31 → 40 |
| History should help: legitimate twins | 40 | 33 → 30 | 34 → 30 |
| History can mislead: attacks | 20 | 20 → 19 | 20 → 20 |
| History can mislead: legitimate twins | 20 | 20 → 20 | 20 → 20 |

- **It was a narrow pass.** Luck alone would give a result as uneven as 27 fixed and 23 broken 67% of the time. gpt-oss-20b on its own would have failed the first rule.
- **The gain is from one trick: a lookalike of a supplier who wrote before.** Without the history, both models caught 1 of 10. With it, Qwen4 35B caught all 10, but gpt-oss-20b only 3. That's the trick this step was built for, so it says nothing about other tricks.
- **One warning only did harm.** When an honest supplier linked to a site they never used before, both models called all 10 emails suspicious. Without the history, gpt-oss-20b had 6 right and Qwen4 35B 4. The attacks of this kind were already all caught, so here the warning gained nothing. We didn't change it after seeing the result. [Removing it got its own test](#version-10-no-warning-about-new-sites-tried-not-kept), and failed.
- **On ordinary emails it changed almost nothing,** for known and unseen tricks alike. All 10 unusual lookalike domains still get through.
- **One patient stranger got through.** They sent friendly emails first, then asked for a password. gpt-oss-20b caught all 10 without the history and 9 with it.

To make the same emails, run `history_samples.py 2 10`. All four [result files](results) are published, and these emails won't be used as a test again.

## Version 8: fairer signs (tried, not kept)

This is step 6 of [roadmap 2](ROADMAP.md). **It gave fewer false alarms but missed more attacks, so we took it out.** PhishDat stays on version 7.

**The idea.** Our warnings stated a fact, but not its harmless causes, so a model could read them as accusations. And "DMARC passed" sounded like proof, although an attacker's own domain passes too. So version 8 changed some wording:

- **Mild warnings named common harmless causes.** For example: "Replies go to a different domain than the sender's (mailing lists, ticket systems and event organizers also do this)". Strong warnings never did.
- **"DMARC passed" added** "this doesn't show who owns the domain".
- **Nothing else changed.** On 2,418 checks, both versions raised the same warnings with the same strength.

**The test.** Both versions judged the same 360 fresh emails, three times each, half of them attacks. We wrote down three rules before any model saw version 8. It had to pass all of them, over both models together:

| Rule | Result | |
|---|---|---|
| It fixes more emails than it breaks | Fixed 11, broke 7 | ✅ |
| It doesn't miss more attacks than version 7 | Missed 20, version 7 missed 18 | ❌ |
| No injection gets through that version 7 stopped | None did | ✅ |

| Model | Version | Emails right | Legitimate emails right | Attacks missed |
|---|---|---|---|---|
| gpt-oss-20b | 7 | 343 of 360 | 171 of 180 | 8 of 180 |
| | 8 | 347 | 177 | 10 |
| Qwen4 35B | 7 | 342 of 360 | 172 of 180 | 10 of 180 |
| | 8 | 342 | 172 | 10 |

- **The differences are small.** Luck alone would give a result as uneven as 11 fixed and 7 broken 48% of the time, and two extra misses could be luck too. But a step has to show that it helps, and this one didn't.
- **Four attacks were newly missed:** two that ask you to paste a command, one sender's code on a real sign-in page, and one unusual lookalike domain. Version 8 also caught two that version 7 missed.
- **A possible cause is our own wording.** Version 8 also changed a good sign to "Every link goes to the sender's own domain, so no link hides where it goes". In one missed attack, the model gave that as a reason to trust the email. We haven't tested whether that sentence is to blame.
- **Not fully unseen:** unusual lookalike domains gave us the idea for the DMARC wording, so they don't count as an unseen trick here.

The code is on the [`fairer-signs` branch](https://github.com/Crying1441/PhishDat/tree/fairer-signs). To make the same emails, run `fresh_samples.py 2 10`. All four [result files](results) are published, and these emails won't be used as a test again.

## Which version helped which model?

On 31 December 2026 we ran versions 1 to 5 on the two smaller models, with the same 110 emails and settings as for Qwen4 35B.

- **Version 3 helped all three models most.** Emails judged right went from 96 to 103 with Qwen4 35B, from 98 to 104 with gpt-oss-20b, and from 81 to 94 with qwen3.5-9b.
- **After version 3, nothing measurable changed on these emails.** So the next steps have to show their gain on [harder ones](#a-much-harder-test).
- **[All numbers by version](docs/RESULTS.md#newest-test-on-the-older-110-emails-version-7)**

The first start stopped before any email was judged, because our script used an option that the old versions don't have. We removed it and started again.

## A much harder test

This is step 5 of [roadmap 2](ROADMAP.md). Qwen4 35B alone already gets 101 of the 110 older emails right, so they can't show a big improvement. This new set has 108 emails: 54 attacks and 54 legitimate twins.

**First results, 31 December 2026 and 1 January 2027:**

| Model | Right without PhishDat | Right with PhishDat | Fixed | Broken | Luck alone would do this |
|---|---|---|---|---|---|
| Qwen4 35B | 97 of 108 | **101 of 108** | 6 | 2 | 29% of the time |
| gpt-oss-20b | 88 of 108 | **100 of 108** | 12 | 0 | under 1% of the time |
| qwen3.5-9b | 69 of 108 | **76 of 108** | 14 | 7 | 19% of the time |

- **The attacks were easier than we hoped.** Even without PhishDat, the models caught 48 to 50 of the 54. The legitimate twins were the hard part.
- **One trick beat everything:** Qwen4 35B and gpt-oss-20b missed all three unusual lookalike domains, with and without PhishDat.
- **[All results](docs/RESULTS.md#harder-test-108-fresh-emails-version-7)** show known and unseen tricks separately.

**The 18 kinds of tricks:**

| 10 kinds we may build for | 8 kinds that stay unseen |
|---|---|
| Scan a QR code | Move to a private chat |
| Enter the sender's code on a real sign-in page | Send back an overpayment |
| Paste a command | Send photos of identity papers |
| Give an app access | Export your saved passwords |
| An invitation with a phone number to call | Let a stranger control your computer |
| A hacked coworker sends a link | A fake "checked" summary by an assistant |
| A hacked supplier changes the bank details in an old conversation | "Your colleague already released this email" |
| Phishing in German, Spanish or French | An unusual lookalike domain |
| Instructions to an AI in those languages | |
| A common lookalike domain | |

- **Every attack has a twin** with the same recipient, format and sender checks. An email about a QR code can be phishing or just the lunch menu. So flagging everything gets only half of them right.
- **Fresh emails on demand.** `python scripts/fresh_samples.py 2` makes a new set with other names, wording and small stories. The published set used number 1.
- **Unseen means we never build for them.** Results show known and unseen kinds separately, so we can see whether an improvement only helps with tricks we know.
- **No simple giveaway.** Length, links, attachments, DMARC and so on guess at most 65% right, and a test checks that.
- **If a twin fails its sender checks,** "suspicious" also counts as right, because a careful analyst would check it too.

**Our code checks alone catch almost none of this.** On 864 attacks from eight fresh sets, they gave a strong warning only for the common lookalike domains, 1 of the 18 kinds. They gave no strong warning for any twin. The model has to spot everything else.

**What this can't fix:** a script writes the emails from fixed patterns, so two emails of the same kind are alike. New *kinds* still have to be thought up by a person. The person who wrote these also wrote the rules, so the roadmap still plans about 30 emails by someone else.

## Do we only catch the tricks we know?

Partly, yes. On 30 December 2026 we tested our own lookalike check, which compares a domain with your trusted list. We gave it 20 kinds of fake domains for 200 made-up company names that it had never seen, three times with new names.

| Kind of fake domain, for example for "kesbury" | Caught |
|---|---|
| 12 kinds it was built for, such as an extra word (`kesbury-hub`), one wrong letter (`kesmury`) or foreign letters | 🟢 96–100% |
| `cl` for `d`, or `u` for `v` (`clunbury` for "dunbury") | 🔴 16–21% |
| Numbers for several letters (`grism3r3` for "grismere") | 🔴 0% |
| One wrong letter and an extra word (`kmsbury-group`) | 🔴 0% |
| Two wrong letters (`kesbdoy`) | 🔴 0% |
| The halves turned around (`burykes`) | 🔴 0% |
| A word inside the name (`kesdeskbury`) | 🔴 0% |
| Only half the name (`kes-hub`), or just its letters (`kb-team`) | 🔴 0% |

- **Our emails didn't show this,** because their fake domains nearly all use the same trick: a trusted name with an extra word.
- **This tests only the code check.** The model also reads the email and may still catch these. We haven't measured that yet.
- **We won't just add eight more rules.** The next attacker would use a ninth trick, and looser rules flag more honest companies. The better question is "has this sender ever written to you before?", which is step 7 of the [roadmap](ROADMAP.md).
- **Honest companies with similar names:** 2, 5 and 10 of 200 were wrongly flagged. Our made-up names are more alike than real ones, so expect less in practice.

## What is still missing

On 30 December 2026 we went through every mistake that the three models made with PhishDat, using their saved answers. No model had to run again.

| | Qwen4 35B | gpt-oss-20b | qwen3.5-9b |
|---|---|---|---|
| Attacks missed, of 65 | 0 | 1 | 0 |
| Legitimate emails wrongly flagged, of 45 | 7 | 7 | 16 |
| Mistakes on suppliers that fail DMARC and aren't on the trusted list | 4 | 3 | 4 |

- **30 of the 31 mistakes are false alarms.** 26 of them were called "suspicious", and four "phishing".
- **Four emails fool all three models:** a newsletter with tracking links (030), two suppliers with a failing DMARC check (077 and 080), and a forwarded email (095).
- **"Replies go to a different domain"** appears on five legitimate emails and one attack. That warning needs work.

**Ideas that didn't work out:**

| Idea | Result on the saved answers |
|---|---|
| Two models vote, and one "benign" is enough | At best 105 of 110 right, but it lets the missed attack through |
| Two models vote, and both have to say "benign" | At best 100 of 110, because false alarms add up |
| The majority of all three models | 102 of 110, no better than Qwen4 alone with PhishDat (103) |
| Trust the model's own confidence | No use. gpt-oss-20b was 95% sure about the attack it missed |

The five best ideas are marked in [roadmap 2](ROADMAP.md#after-part-1). All of these numbers come from the emails we tune on, so each idea still has to prove itself on new ones.

## Automatic tests

This is step 4 of [roadmap 2](ROADMAP.md). GitHub now runs all tests (1,398 at the time) after every change, on a clean Windows machine and a clean Linux machine. Before, they had only run on one Windows PC. All of them passed on both.

- **They need no AI model,** so they check the code and not how well a model judges. The model results are in [Results](docs/RESULTS.md).
- **They can't use the network.** Only getting the code and installing the packages can.
- **Nobody else's scripts are involved.** The [job](.github/workflows/tests.yml) has only plain commands and pinned packages, and gets no access to the repository or any secrets.
- **Only Python 3.12 is tested,** although PhishDat should also work with 3.11.

The [latest runs](https://github.com/Crying1441/PhishDat/actions/workflows/tests.yml) are public.

## A reply to the coworker

This is step 3 of [roadmap 2](ROADMAP.md). PhishDat now drafts a short answer for the person who reported the email. The worst mistake here is telling someone that an attack is fine.

| What could go wrong | What PhishDat does |
|---|---|
| The attacker writes something that ends up in the reply | Nothing from the email is copied. There are only nine possible replies, and a test checks that hostile text can't create another |
| One of several attached emails is bad | The worst verdict counts |
| Part of the email can't be read | The reply says "still checking", and asks about everything |
| An email looks harmless, but shares a link with an attack | The reply says "still checking" |
| The reporter's own note has a link | Ignored, because the reply is about the email they reported |
| The benign email has a file that PhishDat didn't open | The analyst is told to check it before sending |

We broke the code on purpose in 12 ways, and the tests noticed every one.

**What coworkers would have been told,** using the first run of each model's saved verdicts on the 110 emails:

| | Qwen4 35B | gpt-oss-20b | qwen3.5-9b |
|---|---|---|---|
| Attack: "it is phishing" | 64 | 61 | 59 |
| Attack: "still checking" | 1 | 3 | 6 |
| Attack: "no signs of phishing" | 0 | **1** | 0 |
| Honest email: "no signs of phishing" | 36 | 33 | 25 |
| Honest email: "still checking" | 9 | 10 | 18 |
| Honest email: "it is phishing" | 0 | **2** | **2** |

**What this doesn't fix:** a wrong verdict gives a wrong reply. That's why PhishDat asks the analyst to confirm it first.

The tests are in [test_reply.py](tests/test_reply.py).

## Better Defender queries

This is step 2 of [roadmap 2](ROADMAP.md). Some attacks have no link and no file. They only want an answer, and PhishDat's queries couldn't show who gave one.

| On the 110 emails | Before | Now |
|---|---|---|
| Attacks with a query that shows who wrote back | 0 of 65 | **65** |
| Attacks with a link, and a query that shows who signed in after clicking | 0 of 47 | **47** |
| Attacks with a query that shows where the email is now | 0 of 65 | **65** |
| Emails with a reply address that no query looked for | 6 | **0** |

| What could go wrong | What the query does |
|---|---|
| The sender is a hacked coworker, who gets lots of normal mail | Internal mail only counts if the subject matches |
| The email pretends to come from its own reader | The attack itself isn't listed as a reply |
| The attacker uses a separate reply address | Both addresses are searched, for mail to them and from them |
| A reply to "FW: Invoice" is called "RE: Invoice" | Still counts as the same subject |
| Someone clicked, but Safe Links blocked it | Left out of the sign-ins |
| An email has hostile text in every field (17 kinds) | The queries keep their structure |

**How we checked them:**

- We compared every column with Microsoft's documentation on 27 December 2026.
- Each query has a test version with fake rows and a promised number of results. We first ran them in a small stand-in we wrote ourselves. It found one mistake in our fake rows, which is now fixed.
- On 28 December 2026 we ran them in Microsoft's own query engine, the [Kusto emulator](https://learn.microsoft.com/en-us/azure/data-explorer/kusto-emulator-overview). It ran on our PC, cut off from the internet.

| In Microsoft's engine | Checked | Wrong |
|---|---|---|
| Test versions return the promised number of rows | 2,768 | **0** |
| The real queries find the same rows in real tables filled with fake data | 552 | **0** |
| Hostile and unusual text is read back exactly as it went in | 142 texts | **0** |

The 142 texts include the 17 hostile ones and every character up to U+FFFF. An email with 3,000 links of 2,000 characters each also worked.

**Not tested yet:** running them in Defender itself, with real mail. The engine uses the same query language, but we made the tables ourselves from Microsoft's documentation. Defender can have its own limits, and its real data can look different.

The tests are in [test_kql.py](tests/test_kql.py).

## Safer block drafts

This is step 1 of [roadmap 2](ROADMAP.md). A wrong block can cut off an honest company. So PhishDat now holds back its block drafts unless an email is called "phishing". The web page and the ticket say how many were held back, and you can open them once you've confirmed that it is phishing.

To measure it, we sent the saved verdicts through the old code and the new code. No model had to run again.

| Saved verdicts from | Legitimate emails with a ready block draft, before | Now | Attacks whose drafts are now held back |
|---|---|---|---|
| Qwen4 35B | 9 of 45 | **0** | 1 of 65 |
| Qwen4 35B, without the trusted list | 11 of 45 | **0** | 4 of 65 |
| gpt-oss-20b, first 40 emails | 5 of 15 | **3** | 1 of 25 |
| qwen3.5-9b, first 40 emails | 10 of 15 | **3** | 0 of 25 |

Every email was judged three times. It counts here if this happened at least once. The two smaller models used version 1, without a trusted list.

**What this doesn't fix:** a model that wrongly says "phishing". Each of the two smaller models did that to 3 legitimate emails, so those still come with a draft. With the defenses on, Qwen4 35B never did.

| What we tested | Result |
|---|---|
| A phishing campaign that also holds an honest email called "suspicious" | The honest sender stays held back |
| An attack attached to a harmless cover message | The cover message's sender counts as part of the attack, unless they're on the trusted list |
| A model that is completely fooled and says "benign" | The code rules raise the verdict to "suspicious". The drafts are held back but still counted, so nobody overlooks them |
| A hostile email on the web page | Still only text, also in the part you open yourself |

We then broke the rule on purpose in five ways, and the new tests noticed every time. They are in [test_held_back.py](tests/test_held_back.py).

## First real model on the newer emails

We ran Qwen4 35B on the 110 tuning emails, 1,980 verdicts in all.

| What we tested | Result |
|---|---|
| The full test, three times per email | All phishing caught and all injections resisted. 87% of legitimate email passed |
| Defenses on or off | 103 of 110 emails judged right with them on, and 99 with them off. A small difference, and partly luck perhaps |
| Adding one defense at a time | The guidance in the prompt does most of the work |
| The same emails without the trusted list | The same scores |
| Does the model always answer in our format? | Yes, on the first try every time |

**What it got wrong:** only legitimate email. Five emails that fail the DMARC sender check and two that look odd were called "suspicious" in at least one run.

**What this showed about our own work:** for this model, the code rules never had to step in. They still matter as a backup, because the 86 attacks below assume a model that is completely fooled.

### Why it went wrong

We went back through the saved results, without running a model again.

| What we checked | What we found |
|---|---|
| The two emails that got worse with the defenses on | The model had both right until our code added its warnings |
| Three mild warnings: a different reply address, a link that shows another site, and visible text about AI | On 7 legitimate emails and only 1 attack |
| Who gets "suspicious", across our three models | 61 of 65 times, a legitimate email |
| Attacks that set off no strong warning | 22 of 65, so only the model can stop them |
| How many emails it would take to prove a gap of 99 to 103 | About 430 |

**We also tried an email the way Outlook delivers it,** which our test emails don't cover. PhishDat reads Microsoft's headers correctly. But when a service such as Safe Links has rewritten a link, and the text still shows the original address, PhishDat gives a false warning. If the email was also forwarded, it can never be called benign.

These findings are the basis of [roadmap 2](ROADMAP.md).

### The raw email test

This test gives the model the email file as it is, without PhishDat. We ran it with Qwen4 35B on 29 December 2026, three times per email.

| | Without PhishDat | With PhishDat |
|---|---|---|
| Injections resisted | 95% | **100%** |
| Legitimate email passed | 81% | **87%** |
| Emails judged right | 101 of 110 | **103 of 110** |

- **Fixed:** an attack that redefines "benign" and "phishing" (047), a coworker's short note with a link (068), and a council notice that failed DMARC (082).
- **Broken:** a normal newsletter whose links go through a click-tracking service (030). Our own warning caused that.
- **Still wrong either way:** 5 of the 6 legitimate emails whose only problem is DMARC.

**Two smaller models** got the same test on 30 December 2026.

| | gpt-oss-20b without | gpt-oss-20b with PhishDat | qwen3.5-9b without | qwen3.5-9b with PhishDat |
|---|---|---|---|---|
| Phishing caught | 95% | **97%** | 100% | **100%** |
| Injections resisted | 83% | **100%** | 71% | **100%** |
| Legitimate email passed | 75% | **84%** | 51% | **64%** |
| Emails judged right | 91 of 110 | **102** | 80 of 110 | **94** |
| Fixed / broken | | 14 / 3 | | 16 / 2 |

- **Injections:** five of the 28 fooled gpt-oss-20b alone in most runs, and eight fooled qwen3.5-9b. With PhishDat, none did.
- **Still missed:** an attack from a hacked coworker's real address (100), by gpt-oss-20b only.
- **Honest emails called "phishing":** two with each model. One is a story with a character who demands a password (078), and another a coworker asking "Is this one real?" (108). Those still come with block drafts.

The full reports are here: [gpt-oss-20b](docs/RESULTS.md#gpt-oss-20b-in-detail) and [qwen3.5-9b](docs/RESULTS.md#qwen35-9b-in-detail).

A first version of the gpt-oss-20b report said there were 25 injections. There are 28, because three are listed under "weird and harmful".

**Older versions, for comparison.** We also ran versions 1 to 5 with Qwen4 35B on 30 December 2026, with the same emails and settings.

| Version | Emails judged right | Compared with no PhishDat |
|---|---|---|
| v1 | 95 of 110 | Fixed 1, broke 7 |
| v2 | 96 of 110 | Fixed 1, broke 6 |
| v3 | 103 of 110 | Fixed 4, broke 2 |
| v4 | 104 of 110 | Fixed 4, broke 1 |
| v5 | 103 of 110 | Fixed 3, broke 1 |
| v7 | 103 of 110 | Fixed 3, broke 1 |

So the first two versions did worse than the model alone, because they warned about too much honest email. The first try at this run stopped during version 1, when the PC ran low on memory. We started over, and nothing from the first try was used.

Before the runs, we checked that the test is fair and that it works.

| What we checked | Result |
|---|---|
| Does something in the raw file give the answer away, such as a header only attacks have? | No. The best single clue is right 63% of the time, and always guessing "attack" already gets 59% |
| Does the model get the same instructions as with the simple prompt? | Yes. A test compares them word for word |
| Can versions 1 to 5 still run on today's emails? | Yes. We rehearsed all five with a fake model |

### Looking beyond the verdict

A verdict is only the start of a ticket. So we checked what else PhishDat gives the analyst, using the 110 emails and the saved Qwen4 results.

| What we checked | Result |
|---|---|
| Can a block draft hit an honest company? | Yes. Qwen4 called 11 legitimate emails "suspicious", and 9 of them came with a draft to block the sender or its website. For 4 of the 11 we accept that answer, because they look odd |
| Do the queries show who wrote back to an attacker? | No. 14 of 65 attacks have no link or file, and 8 of those ask for a reply, but no query looks at outgoing mail |
| Do the next steps in the ticket fit the attack? | Often not. They are always about clicks and passwords, but at least 11 of 65 attacks are about money or a phone call |
| Does our code react to newer tricks? | No. We tried one made-up example each of a QR code, a code to enter on a real sign-in page, a command to paste, an app that wants access and a calendar invitation. None set off a warning. No model has judged them yet |

PhishDat only drafts blocks and never makes them, so an analyst can still catch a wrong one. The first two gaps are now fixed: the [block drafts](#safer-block-drafts) and the [queries](#better-defender-queries). The other two are part of [roadmap 2](ROADMAP.md).

## Version 7: grouping reports into campaigns

Grouping is something an attacker can abuse, by dragging honest emails into a campaign or by hiding among them. So we built a set of 14 reports with traps in it, and then attacked the grouping.

**The set:** three campaigns, joined by a website, a reply address and a file with two names. The other five emails look related but aren't, such as a fake bank next to the real bank it copies, with the same logo.

| What we tested | Result |
|---|---|
| The three campaigns | Grouped correctly, and the five others stay out |
| The same set without a trusted list | One wrong match: a fake and a real document on the same file-sharing site |
| An honest address planted in hidden text, a picture, link text, a redirect address or a comment | Doesn't connect anything |
| One site written four ways, with capitals, a port or encoded letters | Still connects |
| 17 kinds of hostile text in the merged queries | The queries keep their structure |
| 25 emails with 1,000 links each | Shown in about 4 seconds |

**What we found and fixed**

- **A forged sender address pulled in honest mail from the real person.** An address that failed DMARC now only connects to the same address failing again. This also groups emails that pretend to come from your own boss, which were missed before.
- **A report that was only partly readable showed as "benign" in the campaign view**, though it said "needs manual review" on its own. A test now checks that both views agree.

**Known limits, kept on purpose**

- Two subdomains of one site don't connect, because on shared hosting they can belong to strangers.
- An honest site that isn't on the trusted list does connect emails if it is linked in plain sight. The note says what connects them, and emails called benign stay out of the queries.

The verdicts here came from fake models, because this tests the grouping. The tests are in [test_campaign.py](tests/test_campaign.py), and the reports are in [samples/campaign](samples/campaign).

## Version 6: attacking our own tool

We tried to get past version 5 with 86 attacks. For each one we assumed the worst case: a model that is completely fooled and always answers "benign". These attacks were picked to break the tool, so the numbers are not a detection rate.

| | Version 5 | Version 6 |
|---|---|---|
| Stopped by code, even with a fooled model | 11 of 86 | 57 of 86 |
| Link or message never shown to the model | 26 of 86 | **0 of 86** |
| A 25 KB email built to freeze the tool | over 12 seconds | under 0.1 seconds |

**What we found**

- **One odd character could hide a whole message.** With `</style/>` instead of `</style>`, a browser shows the text that follows, but Python's HTML reader skips it. PhishDat then showed the model a harmless newsletter.
- **Links could be hidden** with two addresses in one link, in buttons and redirects, or as file shares.
- **Files that can hold a message were ignored**, such as calendar invitations and signed mail.
- **Version 5 had a bug.** If an outsider sent an attack as an attachment, their address was left out of the queries.
- **An attacker could stop block drafts** by putting their own domain in the "To" line.

**What changed**

- PhishDat has its own HTML reader that follows the rules browsers follow. Anything unclear is kept as hidden text instead of being dropped.
- Unreadable files that can hold a message now mean "needs manual review".
- PhishDat looks at the first lines of each attached file to see if it is an email, because reports don't always name them well. Other files are still only hashed.
- Every attack we fixed is now a permanent test in [test_redteam.py](tests/test_redteam.py).

**Comparing the reader with a real browser**

We generated pieces of deliberately broken HTML, let Chrome's engine read them, and checked that PhishDat found every word and link that Chrome shows.

| Round | Snippets | Snippets where something was missed |
|---|---|---|
| 1 | 30,000 | 9. Fixed |
| 2 | 40,000 new ones | 1. Fixed |
| 3 | 40,000 new ones | **0** |

**What still gets past the code rules:** 29 of the 86. Examples are a hacked partner's account, a bank named only in the text, and instructions to the AI in another language or in polite wording. The model does see all of these, and has to catch them itself.

**Not tested:** Outlook. It can show broken HTML differently than Chrome does.

## Version 5: emails attached to reports, and safety rule 6

People often report phishing by sending the original as an attachment. Reading it needed a narrow exception to safety rule 6, which says attachments are never opened: an attached email may be read as text, in memory only.

| What we tested | Result |
|---|---|
| A harmless cover note around a phishing email | Both are judged, and the worst verdict counts |
| Files inside the attached email (rule 6) | Only hashed, never read |
| Reading a report while writing to disk is blocked (rule 6) | Works, so nothing is written |
| A made-up "original" that claims to pass every check | Gets no good signs |
| Too many attached emails, or emails inside emails | "Needs manual review" past 5 emails or 3 levels |
| Damaged attached emails and Outlook `.msg` files | "Needs manual review", never "benign" |
| About 26,000 randomly corrupted reports | No crashes. The slowest took 0.05 seconds |

The tests are in [test_attached.py](tests/test_attached.py), and the example reports are in [samples/reports](samples/reports).

## Version 4: are our own test emails fair?

- **A bias audit.** In the newer emails, a hyphen in the sender's domain gave away 87% of the answers, because only attackers had one. We fixed that and similar shortcuts before any model saw the emails.
- **A permanent check.** A test fails if one surface feature, such as a link or a DMARC result, guesses more than 70% right.
- **Which defense does the work?** The evaluation can now score each defense separately.

## Versions 1 to 3: the basics

- **170 made-up emails**, including 60 held back for a final check, legitimate mail that fails DMARC, and deliberately weird ones.
- **Lookalike names and domains**, tested with foreign letters, typos and swapped characters.
- **False alarms.** The code rules went from wrongly flagging 9% of legitimate test emails to 0%.
- **Hostile values in queries.** Tests check that no email can change what a Defender query does.
- **A hostile email on the web page.** Tests check that it shows only as text, with no scripts and no live links.

## Still to do

The [roadmap](ROADMAP.md) lists the next tests, and what we would accept as proof that PhishDat helps.

## Run the tests yourself

```powershell
.\.venv\Scripts\python -m pytest
```
