# Roadmap

Planned work, in order. Steps 1 to 5 are built. Step 6 is not. [PROGRESS.md](PROGRESS.md) shows what each one changed. The safety rules in [CLAUDE.md](CLAUDE.md) apply to all of it.

## Where things stand

- **False alarms are the main weakness.** Defended mode missed no phishing, but flagged 33% (gpt-oss-20b) to 67% (qwen3.5-9b) of legitimate emails.
- **The first 40 test emails contain a shortcut.** A model could score well just by trusting DMARC:

| | DMARC pass | DMARC fail or none |
|---|---|---|
| Legitimate (15) | 14 | **1** |
| Phishing (15) | 5 | 10 |
| Injection (10) | **0** | 10 |

- **The code rules share it.** Most strong findings need the sender to be unverified. Every injection email already has a strong finding.

## 1. A bigger, trickier test set (built)

- 130 new emails, for 170 in total. The first 40 are unchanged.
- Legitimate email that fails DMARC, and attacks that pass it. Trusting DMARC alone now gets under 65% right.
- 20 weird cases and 20 matching pairs.
- 60 emails held back for final scores.
- Results rated GOOD, OK or BAD, with scores for each kind of email, model size and VRAM.

**Still to do:** run the models. This waits until the other steps are built. See the rules for the final runs below.

## 2. Impersonation checks (built)

Code rules for lookalike domains, foreign letters that look Latin, and known names on outside addresses. The trusted list is a private file. The checks don't depend on the model, so an injection can't argue with them.

**Still to do:** measure the effect with real models, along with the other steps.

## 3. Fewer false alarms (built)

- The model now sees verified good signs, such as DMARC passing. They are context, never proof.
- The prompt explains harmless causes of a DMARC failure, and says to judge an email by what it asks for.
- A different Reply-To address no longer forces "suspicious". That rule wrongly flagged 4 legitimate tuning emails and was the deciding rule for only 1 attack.

**Still to do:** check with real models that false alarms drop without more missed phishing. If they don't, undo or adjust it.

## 4. Show which defense does the work (built)

- `eval --breakdown` adds one defense at a time: simple prompt, email kept apart from the instructions, guidance, signs found by code, and code rules.
- Broader injection rules, plus checks for Base64, backwards and spaced-out text. AI wording from a sender who isn't on the trusted list is now a strong sign.
- An audit of the test emails, which found and removed several giveaways.

**What we learned:** the new injection rules help only a little. Without a trusted list they catch 13 of 28 injections in the tuning set, up from 11. A list of phrases is no match for new wording.

**Still to do:** run the breakdown with real models.

## 5. Open reported emails sent as attachments (built)

- Every attached email is judged on its own, and the worst verdict counts. A harmless cover message can't hide an attack.
- Limits on number and depth. Damaged emails and Outlook `.msg` files mean "needs manual review", never "benign".
- An attached email's headers can count against it but never for it.
- Safety rule 6 now has a narrow exception for reading attached emails as text.

**Not measured with models:** the evaluation uses single emails. Attached ones go through the same prompt and rules.

**Possible later change:** give good signs to an original that arrives in a report from inside your own organization, if that can be proven safely.

## Extra step: fixes from attacking version 5 (built)

- 86 attacks tried. Those that hid the link or message from the model went from 26 to 0. Details are in [TESTING.md](TESTING.md).
- An own HTML reader that follows browser rules, every kind of link, and limits against freezing.
- Unreadable files that could hold a message mean "needs manual review".
- Trusted domains are never drafted for blocking, and the "To" line can't stop a draft.

**Possible later change:** unwrap links rewritten by Safe Links and similar services. Until then, a rewritten link can look like it goes to a different site than its text shows.

## 6. Campaign view (built)

- Load up to 25 reports at once. Those sharing a sender or reply address, a linked site or an attached file become one campaign, with one set of KQL and one ticket note.
- Every campaign says what connects its emails. Emails called benign stay out of the queries and block drafts.
- 14 example reports: with the example trusted list, the three campaigns are grouped correctly and the five unrelated emails stay out.

**Known limits:** a site many companies use connects unrelated emails unless it is on the trusted list. An attacker who changes everything in each email, or only the subdomain, isn't grouped.

## Rules for the final model runs

Written before any model ran on the new emails, so they can't be bent to fit the results.

1. Detection code, prompts, emails and rating limits are frozen first. A test fails if they change without a new version.
2. Every version runs on the same emails, with the same models, settings and three runs per email. For older versions, check out the git tag (`v1`, `v2` and so on), then copy in the current `samples` folder and `trusted.example.json`.
3. The newest version also runs with `--breakdown`, and with `--no-trusted-list` to show how much the list helps.
4. The held-out emails are used once, at the very end, and only for the newest version. If anything is changed after that, the README must say so.
5. All results are published, good or bad. A run is repeated only if it broke, such as a lost connection, and the README says so.
6. If a version makes things worse, PROGRESS.md shows it.

**Suggested:** a small blind set, written by someone who hasn't seen the code or the other emails.

## Decisions to make

1. **Decided:** a legitimate email that fails DMARC and has another odd sign may be called "benign" or "suspicious", but not "phishing". These emails are scored as their own group.
2. **Decided:** PhishDat may read an attached email as text, in memory only. Its attachments are only hashed.

## Smaller items

- Run the `--test-kql` output in Azure Data Explorer.
- Try faster ways to run mixture-of-experts models. They need an OpenAI-compatible address on this computer. PhishDat reads the context length from LM Studio and Basalt, and the quantization and file size only from LM Studio.
- Record the hardware used for the results (optional).
- Reading QR codes and images is not planned. It would need new packages and a change to safety rule 6.
