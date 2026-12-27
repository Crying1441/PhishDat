# Roadmap

**All six planned steps are built. Now we are testing with real models.**

## Model tests

| Model | Version 7 | Versions 1 to 5 | Held-back emails |
|---|---|---|---|
| Qwen4 35B | ✅ Done | Not yet | Not yet |
| qwen3.5-9b | Not yet | Not yet | Not yet |
| gpt-oss-20b | Not yet | Not yet | Not yet |

Version 6 needs no run of its own, because it judges emails exactly like version 7. The scores so far are in [Results](docs/RESULTS.md).

**Our limit is hardware.** Everything runs on one home PC with a 16 GB graphics card and 64 GB of DDR5 RAM, so we can't test bigger models. Renting larger hardware isn't planned for now.

## What's next

1. **Finish the model tests** in the table above.
2. **Fewer false alarms.** Legitimate email that fails the DMARC sender check is often called suspicious. This is the biggest weakness left.
3. **Run the drafted queries** in Azure Data Explorer. So far only their structure is tested.
4. **Test emails written by someone else,** who hasn't seen the code.

**Ideas for later**

- Unwrap links rewritten by services such as Safe Links. Until then, a rewritten link can look like it goes to a different site than its text shows.
- Give credit to an original email that arrives in a report from inside your own organization, if that can be proven safely.

**Not planned:** reading QR codes and images. It would need new packages and a change to the safety rules.

## What's built

| Step | What it added | What we learned |
|---|---|---|
| 1. Trickier test emails | 130 new emails, for 170 in total | In the first 40, just trusting the DMARC check got 85% right |
| 2. Impersonation checks | Spots lookalike domains and borrowed names, using your own trusted list | The biggest jump for the code rules: 23% to 65% of attacks flagged |
| 3. Fewer false alarms | The AI also sees good signs, and learns harmless reasons for failed checks | Not proven yet. Running versions 1 to 5 will show how much this step helped |
| 4. Which defense does the work | `eval --breakdown` adds one defense at a time | With Qwen4 35B, it's the guidance in the prompt |
| 5. Emails attached to reports | Every attached email is judged, and the worst verdict counts | It needed a narrow exception to safety rule 6 |
| Extra: attacking our own tool | Fixes for 86 attacks we tried on version 5 | Broken HTML could hide a whole message |
| 6. Campaign view | Groups related reports, with one ticket note and one set of queries | A forged address could pull in honest email. Fixed |

More detail is in the [testing log](TESTING.md) and [progress by version](PROGRESS.md).

## Rules for the final model runs

Written before any model ran on the new emails, so they can't be bent to fit the results.

1. Detection code, prompts, emails and rating limits are frozen first. A test fails if they change without a new version.
2. Every version runs on the same emails, with the same models, settings and three runs per email. For older versions, check out the git tag (`v1`, `v2` and so on), then copy in the current `samples` folder and `trusted.example.json`.
3. The newest version also runs with `--breakdown`, and with `--no-trusted-list` to show how much the list helps.
4. The held-out emails are used once, at the very end, and only for the newest version. If anything is changed after that, the README must say so.
5. All results are published, good or bad. A run is repeated only if it broke, such as a lost connection, and the README says so.
6. If a version makes things worse, PROGRESS.md shows it.

**Suggested:** a small blind set, written by someone who hasn't seen the code or the other emails.

## Decisions made

1. A legitimate email that fails DMARC and has another odd sign may be called "benign" or "suspicious", but not "phishing". These emails are scored as their own group.
2. PhishDat may read an attached email as text, in memory only. Its attachments are only hashed.
