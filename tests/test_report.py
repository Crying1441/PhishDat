import sys

import pytest
from test_parser import html, raw, sample

from phishdat.__main__ import main
from phishdat.enrich import MockProvider, enrich
from phishdat.impersonation import Trusted
from phishdat.kql import build_queries
from phishdat.models import Attachment, Enrichment, Indicator
from phishdat.report import display, suggest_blocks


def suggest(email, enrichment=None):
    if enrichment is None:
        enrichment = enrich(email, MockProvider())
    suggestions, notes = suggest_blocks(email, enrichment)
    return {s.entry_type: s.value for s in suggestions}, " ".join(notes)


def test_everything_is_pending_approval():
    suggestions, _ = suggest_blocks(sample("supplier bank detail change"), [])
    assert suggestions
    assert {s.status for s in suggestions} == {"pending analyst approval"}


def test_unverified_sender_is_paired_with_its_network():
    email = sample("supplier bank detail change")  # forges a real supplier's address
    found, _ = suggest(email)
    network = email.sender_ip.rpartition(".")[0] + ".0/24"
    assert found["Spoofed sender"] == f"ostrel.example, {network}"
    assert "Email address" not in found


def test_verified_sender_is_blocked_by_address():
    found, _ = suggest(sample("executive gift card request"))
    assert found == {"Email address": "corin.hathersage.ceo@quickpost.test"}


def test_unverified_sender_without_ip():
    found, notes = suggest(raw())
    assert found == {} and "may be forged" in notes


def test_trusted_domains_are_never_suggested():
    email = raw("Authentication-Results: mx; dmarc=pass\n", "https://portal.one.example/ and https://notone.example/")
    suggestions, notes = suggest_blocks(email, [], Trusted(domains=["one.example"]))
    assert [s.value for s in suggestions] == ["notone.example"]
    assert "compromise" in " ".join(notes) and "portal.one.example: it is on your trusted list" in " ".join(notes)


def test_to_address_adds_a_warning_but_cannot_stop_a_draft():
    # The sender writes the To line, so it could name the sender's own domain.
    email = raw("To: b@one.example\nAuthentication-Results: mx; dmarc=pass\n", "https://one.example/ https://two.example/")
    suggestions, _ = suggest_blocks(email, [])
    warned = {s.value: "If it is your own, don't block it" in s.caution for s in suggestions}
    assert warned == {"a@one.example": True, "one.example": True, "two.example": False}


def test_site_inside_another_link_is_not_suggested_or_hunted():
    email = html('<a href="https://two.example/go?to=https%3A%2F%2Fbank.example%2F">x</a>')
    found, notes = suggest(email)
    assert found["URL"] == "two.example" and "bank.example: it appears only inside another link" in notes
    assert all("bank.example" not in q.kql.replace("https%3A%2F%2Fbank.example", "") for q in build_queries(email)[0])


@pytest.mark.parametrize("url, entry", [
    ("https://user:pw@two.example:8443/a?b=c", "two.example"),
    ("http://192.0.2.5/x", "192.0.2.5"),
    ("https://b\u00fccher.example/", "xn--bcher-kva.example"),
    ("https://intranet/", None),
    ("http://[2001:db8::1]/", None),
    ("https://two.example*x/", None),
])
def test_url_entries_use_the_block_list_format(url, entry):
    found, notes = suggest(html(f'<a href="{url}">x</a>'))
    assert found.get("URL") == entry
    assert ("doesn't accept" in notes) == (entry is None)


def test_impersonated_site_is_not_suggested_or_hunted():
    email = sample("bank link text mismatch")
    found, notes = suggest(email)
    assert found["URL"] == "tallowmere-secure.example"
    assert "www.tallowmere.example" in notes
    queries, _ = build_queries(email)
    assert all("www.tallowmere.example" not in q.test_kql for q in queries)


def test_image_hosts_are_not_suggested():
    assert suggest(html('<img src="https://logo.example/a.png">'))[0] == {}


def test_empty_files_and_attached_emails_are_not_suggested():
    files = [Attachment(name="a", content_type="text/plain", size=0, sha256="0" * 64),
             Attachment(name="b", content_type="message/rfc822", size=5, sha256="1" * 64)]
    found, notes = suggest(raw().model_copy(update={"attachments": files}))
    assert "File" not in found
    assert "empty" in notes and "attached email" in notes


@pytest.mark.parametrize("ip, suggested", [("192.0.2.7", False), ("2001:db8::7", True)])
def test_only_ipv6_can_be_an_ip_entry(ip, suggested):
    email = raw().model_copy(update={"sender_ip": ip})
    hit = Enrichment(indicator=Indicator(type="ip", value=ip), verdict="malicious", detail="", source="mock")
    found, notes = suggest(email, [hit])
    assert ("IP address" in found) == suggested
    assert ("connection filter" in notes) != suggested


def test_display_is_safe_to_print():
    assert display("HTTPS://a.example http://b.example") == "hxxpS://a.example hxxp://b.example"
    assert display("a\x1b[2J\u202eb\nc") == "a\\u{1b}[2J\\u{202e}b\\u{a}c"


def test_command_line(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["phishdat", "triage", "--llm", "mock", "samples/emails/sample_001.eml"])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    main()
    output = capsys.readouterr().out
    assert "pending analyst approval" in output and "[mock]" in output
    assert "MOCK LLM" in output
    assert "http" not in output


def test_test_kql_needs_no_llm(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["phishdat", "triage", "--test-kql", "samples/emails/sample_001.eml"])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    main()
    assert "datatable" in capsys.readouterr().out
