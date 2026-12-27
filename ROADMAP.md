# Roadmap

Planned work, in order. Steps 1 to 3 are built. The rest is not. [PROGRESS.md](PROGRESS.md) shows what each one changed. The safety rules in [CLAUDE.md](CLAUDE.md) apply to all of it.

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

**Still to do:** run the models. This waits until the other steps are built. Every version will be run on the same emails, using the git tags `v1`, `v2` and so on.

## 2. Impersonation checks (built)

Code rules for lookalike domains, foreign letters that look Latin, and known names on outside addresses. The trusted list is a private file. The checks don't depend on the model, so an injection can't argue with them.

On the 110 tuning emails they flag 43 of 65 attacks strongly and none of the 45 legitimate emails. They also cover 23 of the 28 injection emails, because most injections come from lookalike domains.

**Still to do:** measure the effect with real models, along with the other steps.

## 3. Fewer false alarms (built)

- The model now sees verified good signs, such as DMARC passing. They are context, never proof.
- The prompt explains harmless causes of a DMARC failure, and says to judge an email by what it asks for.
- A different Reply-To address no longer forces "suspicious". That rule wrongly flagged 4 legitimate tuning emails and was the deciding rule for only 1 attack.

**Still to do:** check with real models that false alarms drop without more missed phishing. If they don't, undo or adjust it.

## 4. Show which defense does the work

Test prompt wording, hidden-text separation and code rules separately. So far the code rules have never overruled a model, so their value is unproven.

**Done when:** the README has a table showing what each defense adds.

**Known gap to fix here:** without a trusted list, the code rules catch only 11 of the 28 injection emails in the tuning set, and 1 of the 18 newer ones. With the full example list they catch 26, but by spotting the fake sender, not the injection. An injection from an unknown sender still gets past them.

## 5. Open reported emails sent as attachments

Users often report phishing by forwarding the original as an attachment. PhishDat only hashes it today. Needs decision 2.

**Done when:** a reported email inside another is triaged as itself, with a limit on nesting.

## 6. Campaign view

Load several reports at once, group those sharing senders, links or attachment hashes, and draft one set of KQL and one ticket note per campaign.

**Done when:** a synthetic campaign is grouped correctly, and unrelated emails stay out of it.

## Decisions to make

1. **Decided:** a legitimate email that fails DMARC and has another odd sign may be called "benign" or "suspicious", but not "phishing". These emails are scored as their own group.
2. **May PhishDat read an attached email?** Safety rule 6 says never unpack an attachment. Suggested: a narrow exception for attached emails only, read as text in memory.

## Smaller items

- Run the `--test-kql` output in Azure Data Explorer.
- Try faster ways to run mixture-of-experts models. They need an OpenAI-compatible address on this computer. PhishDat reads quantization and context length automatically only from LM Studio.
- Record the hardware used for the results (optional).
- Reading QR codes and images is not planned. It would need new packages and a change to safety rule 6.
