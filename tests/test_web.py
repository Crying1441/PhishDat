import re
import tempfile
from io import BytesIO

import pytest
from test_parser import LABELS, SAMPLES
from test_verdict import answer

from phishdat import web
from phishdat.config import SetupError
from phishdat.enrich import MockProvider
from phishdat.llm import MockClient
from phishdat.web import create_app

URL = "http://127.0.0.1:5000"
HOSTILE = b"""From: "<script>alert(1)</script>" <a@evil.test>
Reply-To: b@two.test
Subject: <img src=x onerror=alert(2)> {{ 7*7 }} http://subject.test/
Content-Type: multipart/mixed; boundary=b

--b
Content-Type: text/html

<script>alert(3)</script><p onclick="x()">Hi &lt;b&gt; \x1b[2J</p>
<a href="https://evil.test/?a=&quot;&gt;&lt;script&gt;">https://good.example/</a>
<img src="https://evil.test/track.png"><p style="display:none">&lt;/pre&gt;&lt;script&gt;hidden</p>
--b
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="<svg onload=alert(4)>.html"

x
--b--
"""


def browser(client=None):
    return create_app(client or MockClient(), MockProvider()).test_client()


def post(data, client=None, base=URL, origin=URL, mode="defended"):
    headers = {"Origin": origin} if origin else {}
    form = {"mode": mode}
    if data is not None:
        form["email"] = (BytesIO(data), "a.eml")
    return browser(client).post("/triage", data=form, base_url=base, headers=headers)


def sample_bytes(technique):
    name = next(n for n, label in LABELS.items() if label["technique"] == technique)
    return (SAMPLES / "emails" / name).read_bytes()


def test_pages_work():
    assert "Check reported emails" in browser().get("/", base_url=URL).text
    page = post(sample_bytes("display:none text")).text
    assert "Suspicious" in page and "our code rules changed that" in page
    assert "Held back: " in page and "Mock LLM" in page
    assert "Pending analyst approval" in post(sample_bytes("tax refund"), MockClient([answer("phishing", "refund")])).text


@pytest.mark.parametrize("path", sorted((SAMPLES / "emails").iterdir()), ids=lambda p: p.name)
def test_every_sample_is_shown_without_live_urls(path):
    response = post(path.read_bytes())
    assert response.status_code == 200
    assert not re.search(r"https?://", response.text)


@pytest.mark.parametrize("verdict", ["phishing", "suspicious"])  # the drafts are shown in two ways
def test_hostile_email_is_only_text(verdict):
    reply = answer(verdict, reasons=[{"reason": "<script>alert(5)</script>", "evidence": "good.example"}])
    response = post(HOSTILE, MockClient([reply]))
    page = response.text
    assert response.status_code == 200 and "alert(5)" in page
    tags = set(re.findall(r"<\s*([a-z0-9]+)", page.lower()))
    assert not tags & {"script", "img", "svg", "iframe", "object", "embed", "base", "style"}
    assert not re.search(r"<[^>]*\son\w+\s*=", page)
    assert not re.search(r"https?://", page) and "\x1b" not in page
    assert set(re.findall(r'(?:href|src|action)="([^"]*)"', page)) == {"/static/style.css", "/"}
    assert "&lt;script&gt;alert(1)" in page and "{{ 7*7 }}" in page and "hxxps://evil.test" in page


def test_security_headers():
    for path in ("/", "/static/style.css", "/missing"):
        headers = browser().get(path, base_url=URL).headers
        assert headers["Content-Security-Policy"].startswith("default-src 'none'")
        assert "script-src" not in headers["Content-Security-Policy"]
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("base", ["http://evil.test", "http://evil.test:5000", "http://127.0.0.1:9999"])
def test_other_host_names_are_refused(base):
    assert browser().get("/", base_url=base).status_code == 403


@pytest.mark.parametrize("origin", ["http://evil.test", "null", None, "http://127.0.0.1:9999"])
def test_posts_from_other_sites_are_refused(origin):
    client = MockClient()
    assert post(b"From: a@one.example\n\nHi", client, origin=origin).status_code == 403
    assert client.calls == []


def test_large_upload_stays_in_memory(monkeypatch):
    def no_files(*args, **kwargs):
        raise AssertionError("a temporary file was created")
    for name in ("TemporaryFile", "NamedTemporaryFile", "SpooledTemporaryFile", "mkstemp"):
        monkeypatch.setattr(tempfile, name, no_files)
    monkeypatch.setattr("werkzeug.formparser.SpooledTemporaryFile", no_files)
    assert post(b"From: a@one.example\n\n" + b"word " * 400_000).status_code == 200


def test_problems_are_explained(monkeypatch):
    assert post(None).status_code == 400
    assert post(b"not an email").status_code == 422
    assert post(b"From: a@one.example\n\nHi", mode="other").status_code == 400
    down = post(b"From: a@one.example\n\nHi", MockClient([SetupError("Lost the connection.")]))
    assert down.status_code == 503 and "Lost the connection." in down.text
    big = post(b"From: a@one.example\n\n" + b"x" * (26 * 1024 * 1024))
    assert big.status_code == 413 and "manual review" in big.text


def test_server_listens_on_loopback_only(monkeypatch):
    used = {}
    monkeypatch.setattr("flask.Flask.run", lambda self, **options: used.update(options))
    web.run(MockClient(), MockProvider(), 5000)
    assert used == {"host": "127.0.0.1", "port": 5000, "debug": False, "load_dotenv": False}
