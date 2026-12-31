"""The reply to the coworker who reported an email. Nothing from the email may end up in it."""

import sys

import pytest
from test_campaign import FILES, LINK, Fixed, group, mails, upload
from test_kql import HOSTILE, full_email
from test_redteam import attachment, mail
from test_samples import ROOT
from test_web import post

from phishdat.__main__ import main
from phishdat.campaign import draft_replies
from phishdat.enrich import MockProvider
from phishdat.llm import LlmError, MockClient
from phishdat.models import MANUAL_REVIEW
from phishdat.parser import parse_file
from phishdat.reply import SAFE, draft_reply, reply_for
from phishdat.triage import triage_bytes

PLAIN = "<p>Can you call me about the invoice today?</p>"
SAMPLES = [parse_file(path) for path in sorted((ROOT / "samples" / "emails").glob("*.eml"))]
ATTACHED = "Content-Type: message/rfc822\n\nFrom: B <b@bad.test>\nSubject: Inner\n\n{}\n"


def reply(data, *verdicts):
    client = Fixed(*verdicts) if verdicts else MockClient([LlmError("down")])
    return reply_for(triage_bytes(data, MockProvider(), client))


# What it says

@pytest.mark.parametrize("verdicts, words", [
    (["phishing"], "It is phishing"), (["suspicious"], "still checking"), ([], "still checking"),
    (["benign"], "no signs of phishing")])
def test_reply_fits_the_verdict(verdicts, words):
    text = reply(mail(LINK.format("a.test")), *verdicts).text
    assert [w for w in ("It is phishing", "still checking", "no signs of phishing") if w in text] == [words]


@pytest.mark.parametrize("data, link, file", [
    (mail(PLAIN), False, False), (mail(LINK.format("a.test")), True, False),
    (mail(PLAIN, attachment("a.pdf")), False, True), (mail(LINK.format("a.test"), attachment("a.pdf")), True, True),
    (mail(PLAIN + '<a href="mailto:x@a.test">Write to us</a>'), True, False),
    (mail(PLAIN + '<p style="display:none">https://a.test/x</p>'), False, False)])  # nobody can click hidden text
def test_it_asks_only_about_what_could_have_happened(data, link, file):
    text = reply(data, "phishing").text
    assert ("clicked a link" in text, "opened a file" in text) == (link, file)
    assert ("password" in text) == (link or file)
    assert "replied" in text and "money" in text  # always possible


def test_a_report_is_answered_about_the_attached_email():
    cover = '<p>Is this real?</p><a href="https://brindlecove.example/me">My profile</a>'
    text = reply(mail(cover, ATTACHED.format("Call me today.")), "benign", "phishing").text
    assert "It is phishing" in text and "clicked a link" not in text  # the link is in the reporter's own note


# A wrong "it's fine" is the worst mistake

def test_only_a_fully_benign_file_is_called_harmless():
    data = mail(PLAIN, ATTACHED.format("Read this today."))
    for verdicts in (("benign", "suspicious"), ("suspicious", "benign"), ("phishing", "benign")):
        assert reply(data, *verdicts).text != SAFE
    assert reply(data, "benign", "benign").text == SAFE
    unread = mail(PLAIN, "Content-Type: application/pkcs7-mime; name=smime.p7m\n\nHarmless plain text.\n")
    text = reply(unread, "benign").text
    assert "still checking" in text and "clicked a link" in text and "opened a file" in text  # it could hold anything


def test_the_analyst_is_told_to_check_first():
    assert "Confirm that the email is harmless" in reply(mail(PLAIN), "benign").check
    assert "didn't open" in reply(mail(PLAIN, attachment("a.pdf")), "benign").check
    assert "didn't open" not in reply(mail(PLAIN), "benign").check
    assert "the mock model's verdict is fake" in reply(mail(PLAIN), "benign").check


# Nothing from the email gets in

def every_reply():
    link, file = full_email().urls[:1], full_email().attachments
    empty = full_email().model_copy(update={"urls": [], "links": [], "attachments": []})
    return {draft_reply(verdict, [empty.model_copy(update={"urls": u, "attachments": a})]).text
            for verdict in ("phishing", "suspicious", MANUAL_REVIEW, "benign") for u in ([], link) for a in ([], file)}


def test_there_are_only_nine_possible_replies():
    possible = every_reply()
    assert len(possible) == 9
    emails = [*SAMPLES, *(full_email(value) for value in HOSTILE)]
    for verdict in ("phishing", "suspicious", MANUAL_REVIEW, "benign"):
        assert {draft_reply(verdict, [email]).text for email in emails} <= possible
    assert all(text.isascii() and "http" not in text and "@" not in text for text in possible)


# Several reports at once

def test_each_reporter_gets_one_reply():
    reports, campaigns = group(FILES)
    replies = draft_replies(reports, campaigns)
    assert sorted(name for names, _ in replies for name in names) == [name for name, _ in FILES]
    assert len({r for _, r in replies}) == len(replies)


def test_a_harmless_looking_email_in_an_attack_is_not_cleared():
    files = mails(LINK.format("shared.test"), LINK.format("shared.test"), LINK.format("other.test"))
    replies = {name: r.text for names, r in draft_replies(*group(files, client=Fixed("phishing", "benign", "benign")))
               for name in names}
    assert "It is phishing" in replies["0.eml"] and "still checking" in replies["1.eml"]
    assert replies["2.eml"] == SAFE


def test_an_unreadable_file_is_still_answered():
    (names, answer), = draft_replies(*group([("empty.eml", b"")]))
    assert names == ["empty.eml"] and "still checking" in answer.text


# On screen

@pytest.mark.parametrize("files", [1, 2])
def test_command_line_and_web_page_show_it(tmp_path, monkeypatch, capsys, files):
    data = mails(*[LINK.format("shared.test")] * files)
    for name, content in data:
        (tmp_path / name).write_bytes(content)
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    monkeypatch.setattr(sys, "argv", ["phishdat", "triage", "--llm", "mock", str(tmp_path)])
    main()
    output = capsys.readouterr().out
    assert output.count("REPLY TO THE REPORTER (draft, never sent)") == 1 and "Thank you for reporting" in output
    page = (post(data[0][1]) if files == 1 else upload(data)).text
    assert page.count("Thank you for reporting") == 1 and "PhishDat never sends" in page
    if files == 2:
        assert "For whoever sent: 0.eml, 1.eml" in output and "For whoever sent: 0.eml, 1.eml" in page
