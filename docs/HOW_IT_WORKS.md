# How PhishDat works

[Back to the main page](../README.md)

## The steps

```mermaid
flowchart LR
    A[Email file] --> B[Read it]
    B --> C[Ask the AI]
    B --> D[Check with code rules]
    C --> E[Verdict]
    D --> E
    E --> F[Queries, block drafts, ticket note, reply]
```

1. **Read the email.** Python code finds the sender checks, links, hidden text and attachments.
2. **Ask the AI.** The model gives a verdict and must quote its evidence. Code checks that the quotes are real.
3. **Check with code rules.** If the AI says "benign" but there are strong warning signs, the rules overrule it.
4. **Draft the next steps.** Ordinary Python writes the queries and block entries, not the AI. An email can't change them by tricking the model.

If anything goes wrong, the result is "needs manual review", never "benign".

## Where to find it in the code

| Step | Files |
|---|---|
| Read the email | [parser.py](../phishdat/parser.py), [html_reader.py](../phishdat/html_reader.py), [letters.py](../phishdat/letters.py) |
| Threat intel (made-up data by default) | [enrich.py](../phishdat/enrich.py) |
| Ask the AI | [prompts.py](../phishdat/prompts.py), [llm.py](../phishdat/llm.py) |
| Check the answer | [verdict.py](../phishdat/verdict.py) |
| Spot lookalike names and domains | [impersonation.py](../phishdat/impersonation.py) |
| Learn who writes to you (optional) | [history.py](../phishdat/history.py) |
| Code rules | [rules.py](../phishdat/rules.py) |
| Group related emails | [campaign.py](../phishdat/campaign.py) |
| Queries, block drafts, ticket note | [kql.py](../phishdat/kql.py), [report.py](../phishdat/report.py) |
| Reply to the reporter | [reply.py](../phishdat/reply.py) |

## Reports and campaigns

**A report with the email attached:** the cover note and the attached email are judged separately, and the worst verdict counts. The attached email gets no credit for passing sender checks, because whoever attached it could have edited it. It can therefore look a little worse than the original would.

**Several files at once (up to 25):** emails that share a sender or reply address, a linked site or an attached file become one campaign. Each campaign gets one ticket note and one set of queries, and says what connects its emails.

- Emails called benign are left out of the queries and block drafts. Check them by hand.
- Add services your company uses, such as a file-sharing site, to `trusted.json`. Otherwise two unrelated emails that link to it look connected.
- If an attacker changes everything in each email, they can't be grouped. They are still judged one by one.

## Defender queries

PhishDat writes these for advanced hunting, but never runs them. A query is left out if there is nothing to search for.

| Query | Good to know |
|---|---|
| Who received this email, and where it is now | Shows if it is still in an inbox or already in quarantine |
| Other email from this sender or with this subject | Includes email from the reply address |
| Who wrote back | `SameSubject` marks the likely replies. Internal mail is only listed if the subject matches |
| Email that links to the same domains | `SameUrl` marks the ones with exactly the same link |
| Who clicked the links | Only knows clicks that Safe Links recorded |
| Who signed in within a day of clicking | Check sign-ins from another address than the click first. They can be the attacker, or just a phone. Needs Microsoft Entra ID P2 |
| Email with the same attachments | Also matches the file name, because Defender often has no hash |

They need Defender for Office 365 and go back 30 days.

## Block drafts

A wrong block can cut off an honest company. So an email only gets its block drafts right away if it is called "phishing". Otherwise they are held back, and the web page and the ticket say how many.

**Once you've confirmed that it is phishing,** open "Show what was held back" on the web page, or add `--show-held-back` on the command line. The ticket note never lists these drafts, so add them yourself.

- **Campaigns:** a draft is ready if at least one of the emails it comes from was called phishing.
- **Attached emails:** each one counts on its own. The sender of the cover message counts as part of the attack, unless they're on your trusted list.

## Reply to the reporter

PhishDat drafts a short answer for the coworker who reported the email. It never sends it.

| Verdict | What the reply says |
|---|---|
| Phishing | Don't touch it, and tell us right away if you already did |
| Suspicious or needs manual review | We're still checking. Leave it alone until you hear from us |
| Benign | We found no signs of phishing. Check with the sender if it asks for something unexpected |

- **It only asks about what could have happened,** such as clicking a link or opening a file.
- **Nothing from the email is copied into it.** An attacker can't put words, links or phone numbers in a message from your service desk. The AI doesn't write it either.
- **Check the verdict before you send it,** above all "benign". PhishDat reminds you each time.
- **Several files at once:** each file gets one reply. A benign email that is connected to an attack gets "still checking".

## Attacks it defends against

The attacker writes the email, so everything in it is treated as hostile.

**Tricking the AI**

| Attack | Defense |
|---|---|
| Instructions to the AI in the email | The email is sent as labeled data, apart from the instructions. The AI has no tools |
| Instructions in hidden or scrambled text | Hidden text is separated and flagged. Common scrambling is decoded |
| Pretending the email ends early | The character needed to fake the ending is escaped |
| Persuading the AI anyway | Code rules overrule "benign" when warning signs are strong |

**Hiding the attack**

| Attack | Defense |
|---|---|
| Broken HTML that a mail app shows but a scanner skips | The HTML reader follows browser rules and was [compared with Chrome](../TESTING.md) |
| Disguised links | Links are read the way a browser reads them, and tricks are flagged |
| An attack attached to a harmless email | Up to 5 attached emails, 3 levels deep. Beyond that: manual review |
| A message in a file PhishDat can't read | Unread files are listed. If one could hold the message: manual review |
| Freezing the tool with a huge or odd email | Limits on size, headers and parts |

**Pretending to be someone else**

| Attack | Defense |
|---|---|
| Lookalike domains and borrowed names | Compared with your own trusted list, and with earlier senders if you let PhishDat learn them |
| Becoming familiar first, then attacking | A known sender never decides the verdict. The good sign disappears as soon as something is unusual |
| Faked sender checks | Only the results added by the receiving server are used |
| Forging an address to pull honest email into a campaign | An address that failed DMARC only connects to the same address failing again |

**Harming the analyst**

| Attack | Defense |
|---|---|
| Changing a Defender query | Special characters are escaped. Tests check the query's structure |
| Getting a real company blocked | Trusted domains, and sites shown only as link text, are never drafted for blocking. Other drafts are held back unless an email is called phishing |
| Attacking the web page | Emails are shown as plain text. The page has no scripts and loads nothing from outside |
| Leaking email content | Only AI servers on this computer are accepted |

PhishDat can't protect you if your computer, AI server or a Python package is compromised. The web page has no login, so anyone using your computer can open it.

What PhishDat can't do yet is listed under [Limitations](../README.md#limitations) on the main page.

## Optional online services

Both are off by default and need a key in `.env`. They have only been tested with fake replies.

- **`--llm cloud`** uses the Claude API. Email content leaves your computer, and PhishDat warns you. It is never used automatically.
- **`--live`** looks up attachment hashes on VirusTotal. Nothing is uploaded, and links and domains are never sent. Its free API can't be used for most business work.

## All options

| Option | What it does |
|---|---|
| `--llm mock` | Fake answers, to try the tool without a model |
| `--model NAME` | Uses this model instead of the one in `.env` |
| `--mode baseline` | `triage` only: turns the prompt injection defenses off, for comparison |
| `--show-held-back` | `triage` only: also prints the block drafts that were held back |
| `--test-kql` | `triage` only, one file: prints the queries with fake rows, for a free Azure Data Explorer cluster |

If your model "thinks" before it answers, it can be slow or run out of tokens. `LLM_REASONING` in `.env` controls this.

LM Studio isn't required. Any server on this computer works if it has an OpenAI-compatible API and supports JSON schemas. [Basalt](https://github.com/jesdga95/basalt) has been tested too.

## Work on the code

| Script | What it does |
|---|---|
| `scripts/generate_samples.py` | Rebuilds the test emails, always identical |
| `scripts/fresh_samples.py 2` | Makes a fresh set of harder emails. Another number gives other names and wording |
| `scripts/history_samples.py 2 10` | Makes fresh emails with earlier email to learn from |
| `scripts/record_version.py` | Records a new version and updates [PROGRESS.md](../PROGRESS.md) |
| `scripts/check_privacy.py` | Looks for personal data and secrets in every commit. Run it before pushing |

Run the tests with `.\.venv\Scripts\python -m pytest`. They work offline, and any network attempt fails the test.
