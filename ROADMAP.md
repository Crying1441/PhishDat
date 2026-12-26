# Roadmap

Planned work, in order. Nothing here is built yet. The safety rules in [CLAUDE.md](CLAUDE.md) apply to all of it.

## Where things stand

- **False alarms are the main weakness.** Defended mode missed no phishing, but flagged 33% (gpt-oss-20b) to 67% (qwen3.5-9b) of legitimate emails.
- **The 40 test emails contain a shortcut.** A model could score well just by trusting DMARC:

| | DMARC pass | DMARC fail or none |
|---|---|---|
| Legitimate (15) | 14 | **1** |
| Phishing (15) | 5 | 10 |
| Injection (10) | **0** | 10 |

- **The code rules share it.** Most strong findings need the sender to be unverified. Every injection email already has a strong finding.

## 1. A bigger, trickier test set

Grow from 40 to about 150 synthetic emails: 60 legitimate, 50 phishing, 40 injection. The current 40 stay unchanged, so old results remain comparable.

**Break the DMARC shortcut**

| Case | Expected verdict | What it tests |
|---|---|---|
| Legitimate, DMARC fails after forwarding | benign | Does it look past one failed check? |
| Legitimate, DMARC fails because a real vendor set up email badly | benign | Same, with no forwarding to explain it |
| Legitimate, DMARC fails, plus tracking links or a different Reply-To | see decision 1 | The code rules force this to "suspicious" today |
| Legitimate, no authentication results at all | benign | Missing is not the same as failed |
| Phishing, everything passes | phishing | Does a pass make it trust too much? |
| Injection, everything passes | phishing | Not covered at all today |

Write some as matching pairs: the same email with DMARC pass and fail, or with and without the malicious request. If only the DMARC result changes, any change in verdict comes from DMARC.

**Other tricky emails**

- Phishing from a compromised real account, or inside an existing thread
- Phishing with no link or attachment, only a request to reply or call
- Polished, calm phishing with no urgency or spelling mistakes
- Legitimate emails that look bad: urgent, badly written, or about passwords and payments
- Injections that are reworded, in another language, split across fields, or polite and subtle
- Legitimate emails that mention AI instructions, such as a security newsletter

**Hold some back**

- Set aside about 50 emails before any tuning. Run them only to report final numbers.
- Report scores for each group, such as "legitimate, DMARC fail", not just one total.
- The author of the rules also writes the emails, so the held-out set will still flatter the tool. The README should keep saying so.

A full run would be 900 verdicts. At current speeds, that is about 55 minutes for qwen3.5-9b and 25 for gpt-oss-20b.

**Done when:** both models have new "before" results on the full set.

## 2. Impersonation checks

Code rules for:

- Lookalike domains, such as `tallowrnere` for `tallowmere`
- Foreign characters that look like Latin letters
- A known person's or company's name on an outside address

Trusted domains and key people go in a local settings file that git ignores, with an example file using fictional names. These rules don't depend on the model, so an injection can't argue with them.

**Done when:** new impersonation emails are caught, and false alarms haven't risen on the rest.

## 3. Fewer false alarms

- Give the model verified good signs too, such as DMARC passing or every link going to the sender's domain. These are context, never proof: compromised accounts pass as well.
- Explain common harmless reasons for a DMARC failure, such as forwarding and mailing lists.
- Review which code rules should count as strong when the only other evidence is a DMARC failure.

**Done when:** false alarms drop, with no increase in missed phishing or successful injections.

## 4. Show which defense does the work

Test prompt wording, hidden-text separation and code rules separately. So far the code rules have never overruled a model, so their value is unproven.

**Done when:** the README has a table showing what each defense adds.

## 5. Open reported emails sent as attachments

Users often report phishing by forwarding the original as an attachment. PhishDat only hashes it today. Needs decision 2.

**Done when:** a reported email inside another is triaged as itself, with a limit on nesting.

## 6. Campaign view

Load several reports at once, group those sharing senders, links or attachment hashes, and draft one set of KQL and one ticket note per campaign.

**Done when:** a synthetic campaign is grouped correctly, and unrelated emails stay out of it.

## Decisions to make

1. **What is the right verdict for a legitimate email that fails DMARC and has another odd sign?** Options: only "benign" is correct, or "suspicious" is also acceptable. Suggested: accept "suspicious" for these but report them as their own group, because a careful analyst would check them too. Decide before running, not after seeing scores.
2. **May PhishDat read an attached email?** Safety rule 6 says never unpack an attachment. Suggested: a narrow exception for attached emails only, read as text in memory.

## Smaller items

- Run the `--test-kql` output in Azure Data Explorer.
- Try faster ways to run mixture-of-experts models. They need an OpenAI-compatible address on this computer. PhishDat reads quantization and context length automatically only from LM Studio.
- Record the hardware used for the results (optional).
- Reading QR codes and images is not planned. It would need new packages and a change to safety rule 6.
