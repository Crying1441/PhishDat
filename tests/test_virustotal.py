"""The optional VirusTotal lookup, tested with fake replies."""

import sys

import pytest
import requests
from test_parser import SAMPLES, sample

from phishdat import __main__ as cli
from phishdat.config import SetupError
from phishdat.enrich import MockProvider, enrich
from phishdat.models import Indicator
from phishdat.virustotal import VirusTotalProvider

HASH = "ab" * 32


class FakeSession:
    """Has only a get method, so any attempt to submit something fails."""

    def __init__(self, status=200, malicious=0, suspicious=0, body=None, error=None):
        self.headers, self.calls, self.error = {}, [], error
        self.reply = requests.Response()
        self.reply.status_code = status
        self.reply.json = lambda: body if body is not None else {"data": {"attributes": {
            "last_analysis_stats": {"malicious": malicious, "suspicious": suspicious,
                                    "harmless": 0, "undetected": 60}}}}

    def get(self, url, **options):
        self.calls.append((url, options))
        if self.error:
            raise self.error
        return self.reply


def look_up(session, kind="file", value=HASH):
    return VirusTotalProvider("key", session).lookup(Indicator(type=kind, value=value))


@pytest.mark.parametrize("malicious, suspicious, verdict", [
    (0, 0, "unknown"), (1, 0, "suspicious"), (0, 1, "suspicious"), (3, 0, "malicious")])
def test_verdicts(malicious, suspicious, verdict):
    session = FakeSession(malicious=malicious, suspicious=suspicious)
    assert look_up(session).verdict == verdict
    url, options = session.calls[0]
    assert url == f"https://www.virustotal.com/api/v3/files/{HASH}"
    assert options["allow_redirects"] is False and session.trust_env is False


def test_only_hashes_ever_leave():
    session = FakeSession()
    email = sample("supplier bank detail change").model_copy(
        update={"urls": sample("tax refund").urls})
    results = enrich(email, VirusTotalProvider("key", session))
    assert {r.indicator.type for r in results} == {"domain", "ip", "url", "file"}
    assert [url.rpartition("/")[2] for url, _ in session.calls] == [email.attachments[0].sha256]
    session = FakeSession()
    assert "Not looked up" in look_up(session, value="../urls").detail and session.calls == []


@pytest.mark.parametrize("session", [
    FakeSession(404), FakeSession(429), FakeSession(500), FakeSession(302), FakeSession(body={}),
    FakeSession(body=[]), FakeSession(error=requests.ConnectionError("x"))])
def test_failures_are_unknown_never_clean(session):
    assert look_up(session).verdict == "unknown"


def test_key_problems():
    with pytest.raises(SetupError):
        VirusTotalProvider("")
    with pytest.raises(SetupError):
        look_up(FakeSession(401))


def test_live_flag_is_required(monkeypatch, capsys):
    class Args:
        live = False
    monkeypatch.setattr("phishdat.config.read_values", lambda: {"VT_API_KEY": "s3cret"})
    assert isinstance(cli.make_provider(Args), MockProvider)
    Args.live = True
    assert isinstance(cli.make_provider(Args), VirusTotalProvider)
    assert "s3cret" not in capsys.readouterr().err
    monkeypatch.setattr("phishdat.config.read_values", lambda: {})
    monkeypatch.setattr(sys, "argv", ["phishdat", "triage", "--llm", "mock", "--live",
                                      str(next((SAMPLES / "emails").iterdir()))])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    with pytest.raises(SystemExit, match="VT_API_KEY"):
        cli.main()
