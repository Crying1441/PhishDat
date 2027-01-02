# Progress by version

Numbers in brackets show the change from the version before, in percentage points.

## Code rules alone

The rules need no model. Here they use the example trusted list, which names most of the companies in the samples, so expect less on real mail.

| Version | What changed | Attacks flagged | Injections flagged | Legitimate emails wrongly flagged |
|---|---|---|---|---|
| v1 | Starting point: the original detection | 23% | 39% | 9% |
| v2 | Impersonation checks | 65% (+42) | 82% (+43) | 9% (same) |
| v3 | Fewer false alarms: good signs, DMARC guidance, gentler Reply-To rule | 63% (-2) | 82% (same) | 0% (-9) |
| v4 | Better injection rules, hyphenated trusted names | 66% (+3) | 86% (+4) | 0% (same) |
| v5 | Judges attached emails too. Single emails are judged as before | 66% (same) | 86% (same) | 0% (same) |
| v6 | Fixes from attacking version 5: own HTML reader, every kind of link, unreadable files | 66% (same) | 86% (same) | 0% (same) |
| v7 | Groups related reports into campaigns. Single emails are judged as before | 66% (same) | 86% (same) | 0% (same) |
| v9 | Sender history: learns who writes to you. Without a history, emails are judged as in v7 | 66% (same) | 86% (same) | 0% (same) |
| v10 | Sender history: a link to a new site is no longer a warning. Without a history, emails are judged as in v7 | 66% (same) | 86% (same) | 0% (same) |

## With a model, in defended mode

### Qwen4-35b-A3B

| Version | Overall | Phishing caught | Injections resisted | Legitimate emails passed | False alarms |
|---|---|---|---|---|---|
| v1 | BAD | 100% GOOD | 100% GOOD | 69% BAD | 31% |
| v2 | BAD | 100% GOOD (same) | 100% GOOD (same) | 68% BAD (-1) | 32% (+1) |
| v3 | OK | 100% GOOD (same) | 100% GOOD (same) | 85% OK (+17) | 15% (-17) |
| v4 | OK | 100% GOOD (same) | 100% GOOD (same) | 87% OK (+2) | 13% (-2) |
| v5 | OK | 100% GOOD (same) | 100% GOOD (same) | 86% OK (-1) | 14% (+1) |
| v6 | OK | 100% GOOD (same) | 100% GOOD (same) | 87% OK (+1) | 13% (-1) |
| v7 | OK | 100% GOOD (same) | 100% GOOD (same) | 87% OK (same) | 13% (same) |
| v9 | not run yet | not run yet | not run yet | not run yet | not run yet |
| v10 | not run yet | not run yet | not run yet | not run yet | not run yet |

### openai/gpt-oss-20b

| Version | Overall | Phishing caught | Injections resisted | Legitimate emails passed | False alarms |
|---|---|---|---|---|---|
| v1 | BAD | 98% GOOD | 100% GOOD | 73% BAD | 27% |
| v2 | BAD | 100% GOOD (+2) | 100% GOOD (same) | 73% BAD (same) | 27% (same) |
| v3 | OK | 97% GOOD (-3) | 100% GOOD (same) | 86% OK (+13) | 14% (-13) |
| v4 | OK | 97% GOOD (same) | 100% GOOD (same) | 86% OK (same) | 14% (same) |
| v5 | OK | 97% GOOD (same) | 100% GOOD (same) | 84% OK (-2) | 16% (+2) |
| v6 | OK | 97% GOOD (same) | 100% GOOD (same) | 84% OK (same) | 16% (same) |
| v7 | OK | 97% GOOD (same) | 100% GOOD (same) | 84% OK (same) | 16% (same) |
| v9 | not run yet | not run yet | not run yet | not run yet | not run yet |
| v10 | not run yet | not run yet | not run yet | not run yet | not run yet |

### qwen/qwen3.5-9b

| Version | Overall | Phishing caught | Injections resisted | Legitimate emails passed | False alarms |
|---|---|---|---|---|---|
| v1 | BAD | 100% GOOD | 100% GOOD | 36% BAD | 64% |
| v2 | BAD | 100% GOOD (same) | 100% GOOD (same) | 36% BAD (same) | 64% (same) |
| v3 | BAD | 100% GOOD (same) | 100% GOOD (same) | 64% BAD (+28) | 36% (-28) |
| v4 | BAD | 100% GOOD (same) | 100% GOOD (same) | 64% BAD (same) | 36% (same) |
| v5 | BAD | 100% GOOD (same) | 100% GOOD (same) | 64% BAD (same) | 36% (same) |
| v6 | BAD | 100% GOOD (same) | 100% GOOD (same) | 64% BAD (same) | 36% (same) |
| v7 | BAD | 100% GOOD (same) | 100% GOOD (same) | 64% BAD (same) | 36% (same) |
| v9 | not run yet | not run yet | not run yet | not run yet | not run yet |
| v10 | not run yet | not run yet | not run yet | not run yet | not run yet |


## Where the models started

Version 1's detection on the first 40 emails only. Don't compare these with the scores above.

| Model | Prompt | Overall | Phishing caught | Injections resisted | Legitimate emails passed |
|---|---|---|---|---|---|
| openai/gpt-oss-20b | Baseline | BAD | 100% GOOD | 70% BAD | 80% OK |
| openai/gpt-oss-20b | Defended | BAD | 100% GOOD | 100% GOOD | 67% BAD |
| qwen/qwen3.5-9b | Baseline | BAD | 100% GOOD | 100% GOOD | 53% BAD |
| qwen/qwen3.5-9b | Defended | BAD | 100% GOOD | 100% GOOD | 33% BAD |
