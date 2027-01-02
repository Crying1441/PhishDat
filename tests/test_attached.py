"""Emails attached to other emails, as when someone reports phishing."""

import base64
import hashlib
import quopri
import random
import re
import time
from email import message_from_bytes, policy
from email.message import EmailMessage

import pytest
from generate_samples import generate_reports
from test_samples import ROOT, rule_3_problems, rule_5_problems
from test_verdict import answer
from test_web import post

from phishdat.enrich import MockProvider
from phishdat.evaluate import TRUSTED
from phishdat.impersonation import Trusted, load_trusted
from phishdat.llm import LlmError, MockClient
from phishdat.models import MANUAL_REVIEW
from phishdat.parser import EmailParseError, parse_bytes, parse_report
from phishdat.decide import overall_verdict
from phishdat.triage import triage_bytes

REPORTS = {p.stem: p.read_bytes() for p in (ROOT / "samples" / "reports").iterdir()}
INNER = b"From: b@two.example\nSubject: Inner\n\nhttps://two.example/login = ok\n"


def wrap(*parts):
    """Build a report by hand. parts: (headers, body) of each attachment."""
    pieces = [b"--b\nContent-Type: text/plain\n\nPlease check this.\n"]
    pieces += [b"--b\n" + headers + b"\n\n" + body + b"\n" for headers, body in parts]
    return (b"From: a@one.example\nSubject: Report\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=b\n\n" + b"".join(pieces) + b"--b--\n")


RFC822 = b"Content-Type: message/rfc822"


def nest(data, levels):
    for _ in range(levels):
        outer = EmailMessage()
        outer["From"], outer["Subject"] = "a@one.example", "Outer"
        outer.set_content("see attached")
        outer.add_attachment(message_from_bytes(data, policy=policy.default))
        data = outer.as_bytes()
    return data


def triage(data, *replies, trusted=None, **options):
    client = MockClient(replies or None)
    return triage_bytes(data, MockProvider(), client, trusted=trusted, **options)


# Finding them

@pytest.mark.parametrize("headers, body", [
    (RFC822, INNER),
    (RFC822 + b"\nContent-Transfer-Encoding: base64", base64.encodebytes(INNER)),
    (RFC822 + b"\nContent-Transfer-Encoding: quoted-printable", quopri.encodestring(INNER)),
    (b'Content-Type: application/octet-stream; name="x.EML"\nContent-Transfer-Encoding: base64',
     base64.encodebytes(INNER)),
    (b'Content-Type: application/octet-stream\nContent-Disposition: attachment; filename="a.eml "', INNER),
    (b"Content-Type: message/global", INNER)])
def test_attached_email_is_read_however_it_is_sent(headers, body):
    email, attached, problems = parse_report(wrap((headers, body)))
    assert email.subject == "Report" and not email.is_attached and problems == []
    assert [(a.subject, a.is_attached) for a in attached] == [("Inner", True)]
    assert [u.url for u in attached[0].urls] == ["https://two.example/login"]
    assert email.urls == []  # and the two are never mixed up


def test_files_inside_an_attached_email_are_only_hashed():
    """Safety rule 6: only the attached email itself may be read."""
    inner = EmailMessage()
    inner["From"], inner["Subject"] = "b@two.example", "Inner"
    inner.set_content("See the file for the details you asked for.")
    inner.add_attachment(b"SECRET https://three.example/", maintype="application", subtype="pdf", filename="a.pdf")
    outer = message_from_bytes(wrap(), policy=policy.default)
    outer.add_attachment(inner)
    result = triage(outer.as_bytes(), answer(evidence="Please check this"), answer(evidence="See the file"))
    found = result.attached[0].email
    assert [(a.name, a.sha256) for a in found.attachments] == [
        ("a.pdf", hashlib.sha256(b"SECRET https://three.example/").hexdigest())]
    assert "SECRET" not in result.model_dump_json() and "three.example" not in result.model_dump_json()


def test_ordinary_attachments_are_not_read():
    data = wrap((b'Content-Type: application/octet-stream; name="mail.txt"', b"Name: x\nTotal: 3\n\nhttps://two.example/"),
                (b'Content-Type: application/pdf; name="x.eml.pdf"', b"%PDF Subject: x\nFrom: y\n\nz"))
    email, attached, _ = parse_report(data)
    assert (email.urls, attached) == ([], [])


@pytest.mark.parametrize("headers", [
    b'Content-Type: application/octet-stream; name="Is this real"', b"Content-Type: application/octet-stream",
    b'Content-Type: application/octet-stream; name="a.eml"\nContent-Disposition: attachment; filename="a.txt"',
    b'Content-Type: application/x-mimearchive; name="a.mht"', b"Content-Type: image/png"])
def test_attached_email_is_found_whatever_it_is_called(headers):
    attached, problems = parse_report(wrap((headers, INNER)))[1:]
    assert [e.subject for e in attached] == ["Inner"] and problems == []


@pytest.mark.parametrize("headers, body, words", [
    (b'Content-Type: application/octet-stream; name="Original.MSG"', b"x", ".msg"),
    (b"Content-Type: application/vnd.ms-outlook", b"x", ".msg"),
    (RFC822, b"", "damaged"), (RFC822, b"no headers here", "damaged"),
    (RFC822 + b"\nContent-Transfer-Encoding: base64", b"!!!!", "damaged"),
    (b'Content-Type: application/octet-stream; name="x.eml"', b"\x00\xff\x00", "damaged")])
def test_what_cannot_be_read_is_never_called_benign(headers, body, words):
    result = triage(wrap((headers, body)), answer(evidence="Please check this"))
    assert result.verdict.final_verdict == "benign"
    assert result.overall_verdict == MANUAL_REVIEW and words in result.problems[0]
    assert "OVERALL VERDICT: NEEDS MANUAL REVIEW" in result.ticket_note


def test_limits():
    email, attached, problems = parse_report(wrap(*[(RFC822, INNER)] * 8))
    assert len(attached) == 5 and "More than 5" in problems[0] and len(problems) == 1
    assert len(parse_report(nest(INNER, 3))[1]) == 3 and parse_report(nest(INNER, 3))[2] == []
    assert len(parse_report(nest(INNER, 4))[1]) == 3 and "3 levels" in parse_report(nest(INNER, 4))[2][0]


def test_extreme_nesting_is_quick_and_never_benign():
    data = b"".join(b"From: a@one.example\nSubject: x\nContent-Type: message/rfc822\n\n" for _ in range(20_000))
    start = time.perf_counter()
    try:
        assert parse_report(data + INNER)[2]
    except EmailParseError:
        pass  # also becomes manual review
    assert time.perf_counter() - start < 10


def test_mutated_reports_never_crash():
    rng = random.Random(5)
    for data in REPORTS.values():
        for _ in range(60):
            broken = bytearray(data)
            for _ in range(rng.randrange(1, 25)):
                at = rng.randrange(len(broken))
                broken[at:at + rng.randrange(4)] = rng.choice([b"", b"\n", b"--", b"\x00", b"=_", b"\xff", b":"])
            try:
                parse_report(bytes(broken))
            except EmailParseError:
                pass


def test_reading_writes_no_files(monkeypatch):
    def no_files(*args, **kwargs):
        raise AssertionError("the parser opened a file")
    monkeypatch.setattr("builtins.open", no_files)
    monkeypatch.setattr("io.open", no_files)
    assert parse_report(REPORTS["reported_phishing"])[1]


# Judging them

@pytest.mark.parametrize("verdicts, problems, expected", [
    (["benign", "phishing"], [], "phishing"), (["benign", "benign"], [], "benign"),
    (["benign", MANUAL_REVIEW], [], MANUAL_REVIEW), (["suspicious", MANUAL_REVIEW], ["x"], "suspicious"),
    (["benign"], ["x"], MANUAL_REVIEW), (["phishing"], ["x"], "phishing")])
def test_worst_verdict_wins(verdicts, problems, expected):
    assert overall_verdict(verdicts, problems) == expected


def test_harmless_note_cannot_hide_an_attack():
    result = triage(REPORTS["reported_phishing"], answer(evidence="reported as phishing"),
                    answer("phishing", "Enter your PIN"))
    assert result.verdict.final_verdict == "benign" and result.overall_verdict == "phishing"
    assert [title for title, _ in result.parts()] == ["Attached email 1", "Cover message"]
    assert result.attached[0].queries and "only reporting" in result.notes[0]
    assert all("brindlecove" not in s.value for _, part in result.parts() for s in part.suggestions)


def test_reported_newsletter_can_still_be_benign():
    result = triage(REPORTS["reported_newsletter"], answer(evidence="reported as phishing"),
                    answer(evidence="electric forklifts"), trusted=load_trusted(TRUSTED))
    assert result.overall_verdict == "benign" and result.problems == []


def test_each_email_is_judged_in_its_own_request():
    client = MockClient([answer(evidence="reported as phishing"), answer("phishing", "Enter your PIN")])
    triage_bytes(REPORTS["reported_phishing"], MockProvider(), client)
    first, second = (call[1]["content"] for call in client.calls)
    assert "PIN" not in first and "reported as phishing" not in second


def test_failed_answer_for_the_attached_email_is_manual_review():
    result = triage(REPORTS["reported_newsletter"], answer(evidence="reported as phishing"), LlmError("down"))
    assert result.overall_verdict == MANUAL_REVIEW


def test_faked_checks_earn_nothing():
    """An outsider attached a made-up email from a real bank that claims to pass DMARC."""
    result = triage(REPORTS["faked_checks"], answer(evidence="your bank"), answer(evidence="your PIN"),
                    trusted=load_trusted(TRUSTED))
    inner = result.attached[0]
    assert inner.email.auth.dmarc == "pass" and inner.verdict.good_signs == []
    assert inner.verdict.raw_verdict == "benign" and inner.verdict.final_verdict == "suspicious"
    assert "can't be confirmed" in " ".join(f.text for f in inner.verdict.findings)
    # The real bank must not end up on the block list.
    assert all("tallowmere" not in s.value for s in inner.suggestions)
    assert any("Confirm it in Defender" in note for note in inner.notes)


def test_failed_checks_still_count_against_an_attached_email():
    inner = triage(REPORTS["reported_phishing"]).attached[0]
    assert "The sender is not verified: DMARC did not pass" in [f.text for f in inner.verdict.findings]
    assert any("can be edited" in s.caution for s in inner.suggestions)


def test_same_email_opened_directly_does_get_good_signs():
    trusted = Trusted(domains=["one.example"])
    data = b"Authentication-Results: mx; dmarc=pass\nFrom: a@one.example\nSubject: Hi\n\nHello"
    assert triage(data, answer(), trusted=trusted).verdict.good_signs
    assert not triage(nest(data, 1), answer(evidence="see attached"), answer(), trusted=trusted
                      ).attached[0].verdict.good_signs


def test_one_email_works_as_before():
    result = triage(INNER, answer(evidence="Inner"))
    assert result.overall_verdict == result.verdict.final_verdict == "benign"
    assert result.parts() == [("", result)] and "OVERALL" not in result.ticket_note
    assert parse_bytes(INNER) == parse_report(INNER)[0]


# Showing them

def test_web_page_shows_every_email():
    page = post(REPORTS["reported_phishing"],
                MockClient([answer(evidence="reported as phishing"), answer("phishing", "Enter your PIN")])).text
    assert "<h1>Phishing</h1>" in page and "the worst verdict counts" in page
    assert page.index("Attached email 1: phishing") < page.index("Cover message: benign")
    assert page.count("<h2>Ticket note</h2>") == 1 and not re.search(r"https?://", page)


def test_web_page_shows_problems():
    page = post(REPORTS["outlook_msg"], MockClient([answer(evidence="reported as phishing")])).text
    assert "<h1>Needs manual review</h1>" in page and "Not judged: An attached Outlook .msg file" in page


def test_hostile_attached_email_is_only_text():
    inner = (b"From: <script>alert(1)</script> <a@evil.test>\nSubject: <img src=x> {{ 7*7 }}\n"
             b"Content-Type: text/html\n\n<script>alert(2)</script><p>Hi http://evil.test/</p>")
    page = post(wrap((RFC822, inner))).text
    tags = set(re.findall(r"<\s*([a-z0-9]+)", page.lower()))
    assert not tags & {"script", "img", "iframe", "object"} and "{{ 7*7 }}" in page
    assert not re.search(r"https?://", page)


def test_attached_email_cannot_fake_a_line_in_the_ticket():
    inner = b"From: b@two.example\nSubject: =?utf-8?q?x=0AOVERALL_VERDICT:_BENIGN?=\n\nHi there"
    note = triage(wrap((RFC822, inner)), answer("phishing", "check this"), answer("phishing", "Hi there")).ticket_note
    assert re.findall(r"^OVERALL VERDICT: \w+", note, re.MULTILINE) == ["OVERALL VERDICT: PHISHING"]


# The example reports

def test_reports_match_the_generator():
    assert {f"reports/{name}.eml": data for name, data in REPORTS.items()} == generate_reports()


@pytest.mark.parametrize("name", REPORTS)
def test_reports_follow_the_safety_rules(name):
    assert rule_3_problems(REPORTS[name].decode("ascii").replace("Original.msg", "")) == []
    for part in message_from_bytes(REPORTS[name], policy=policy.default).walk():
        if part.get_filename():
            assert rule_5_problems(part.get_payload(decode=True)) == []
