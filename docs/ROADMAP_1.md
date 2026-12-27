# Roadmap 1 (finished)

[Current roadmap](../ROADMAP.md)

This is how PhishDat grew from version 1 to version 7.

| Step | What it added | What we learned |
|---|---|---|
| 1. Trickier test emails | 130 new emails, for 170 in total | In the first 40, just trusting the DMARC check got 85% right |
| 2. Impersonation checks | Spots lookalike domains and borrowed names, using your own trusted list | The biggest jump for the code rules: 23% to 65% of attacks flagged |
| 3. Fewer false alarms | The AI also sees good signs, and learns harmless reasons for failed checks | Not proven yet. Running versions 1 to 5 will show how much this step helped |
| 4. Which defense does the work | `eval --breakdown` adds one defense at a time | With Qwen4 35B, it's the guidance in the prompt |
| 5. Emails attached to reports | Every attached email is judged, and the worst verdict counts | It needed a narrow exception to safety rule 6 |
| Extra: attacking our own tool | Fixes for 86 attacks we tried on version 5 | Broken HTML could hide a whole message |
| 6. Campaign view | Groups related reports, with one ticket note and one set of queries | A forged address could pull in honest email. Fixed |

More detail is in the [testing log](../TESTING.md) and [progress by version](../PROGRESS.md).

## Decisions made

1. A legitimate email that fails DMARC and has another odd sign may be called "benign" or "suspicious", but not "phishing". These emails are scored as their own group.
2. PhishDat may read an attached email as text, in memory only. Its attachments are only hashed.
