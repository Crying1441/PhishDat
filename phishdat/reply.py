"""Draft a short answer for the coworker who reported an email. PhishDat never sends it.

The text comes only from this file. Nothing from the email is copied into it, so an
attacker can't put words, links or phone numbers in a message from the service desk.
"""

from typing import NamedTuple

# Where a web address can be clicked. The other places are hidden, or only name a site.
CLICKABLE = {"link", "form", "frame", "redirect", "text"}


class Reply(NamedTuple):
    check: str  # what the analyst should do before sending it
    text: str


def reply_for(result, in_attack=False):
    """Draft the reply for one reported file, judged by its worst email.

    in_attack: the file looks harmless, but shares something with emails that don't.
    """
    verdict = result.overall_verdict
    if in_attack and verdict == "benign":
        verdict = "suspicious"
    emails = [part.email for _, part in result.parts()]
    # With a report, the reporter's own note is harmless, so its links don't count.
    bad = [part.email for _, part in result.parts() if part.verdict.final_verdict != "benign"]
    reply = draft_reply(verdict, bad or emails, unsure=bool(result.problems))
    if result.verdict.llm == "mock":
        reply = reply._replace(check="Don't send this: the mock model's verdict is fake. " + reply.check)
    return reply


def draft_reply(verdict, emails, unsure=False):
    """emails: what the reply is about. unsure: something in the file couldn't be read."""
    files = any(a.content_type != "message/rfc822" for e in emails for a in e.attachments)
    links = any(e.links or any(u.source in CLICKABLE for u in e.urls) for e in emails)
    if verdict == "benign":
        check = "Confirm that the email is harmless first, because this tells your coworker that they can use it."
        if files:
            check += " PhishDat didn't open the attached file, so check that too."
        return Reply(check, SAFE)
    if unsure or not emails or any(e.unread for e in emails):
        files = links = True  # we can't tell what is in it, so ask about everything
    done = [*(["clicked a link"] if links else []), *(["opened a file"] if files else []),
            "replied", "called a number in it", "sent money or information"]
    told = f"If you already {', '.join(done[:-1])} or {done[-1]}, tell us right away."
    if links or files:
        told += " If you typed in a password, change it now, and not through the email."
    if verdict == "phishing":
        return Reply("Confirm that it is phishing first.", PHISHING.format(told=told))
    return Reply("This says that you are still checking. Tell your coworker once you know.",
                 CHECKING.format(told=told))


PHISHING = """Hi,

Thank you for reporting this email. It is phishing, so you were right to be careful.

Please don't click, open or answer anything in it. You can delete it.

{told} The sooner we know, the more we can do."""

CHECKING = """Hi,

Thank you for reporting this email. We are still checking it.

Until you hear from us, please don't click, open or answer anything in it, and don't delete it.

{told} The sooner we know, the more we can do."""

SAFE = """Hi,

Thank you for reporting this email. We checked it and found no signs of phishing, so you can use it as usual.

If it asks for something you didn't expect, such as money or a password, check with the sender first. Call them on a number you already have.

Please keep reporting emails that look odd to you."""
