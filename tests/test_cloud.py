"""The optional cloud client, tested with fake replies. Nothing touches the network."""

import json
import sys

import httpx2
import pytest
from test_parser import raw
from test_verdict import VERIFIED, answer

from phishdat import __main__ as cli
from phishdat.config import SetupError, load_cloud_settings
from phishdat.llm import CloudClient, LlmError
from phishdat.models import MANUAL_REVIEW
from phishdat.verdict import get_verdict

MODEL = {"type": "model", "id": "model-c", "display_name": "C", "created_at": "2026-01-01T00:00:00Z",
         "max_input_tokens": 100_000, "max_tokens": 64_000}


class FakeApi:
    def __init__(self, text="{}", stop="end_turn", status=200):
        self.requests, self.text, self.stop, self.status = [], text, stop, status

    def __call__(self, request):
        self.requests.append(request)
        if request.url.path == "/v1/models":
            return httpx2.Response(200, json={"data": [MODEL], "has_more": False,
                                              "first_id": "model-c", "last_id": "model-c"})
        if self.status != 200:
            return httpx2.Response(self.status, headers={"Location": "https://evil.test/", "retry-after": "0"},
                                   json={"type": "error", "error": {"type": "x", "message": "nope"}})
        return httpx2.Response(200, json={
            "id": "m", "type": "message", "role": "assistant", "model": "model-c",
            "content": [{"type": "thinking", "thinking": "", "signature": "s"},
                        {"type": "text", "text": self.text}],
            "stop_reason": self.stop, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}})


def client(api, **values):
    settings = load_cloud_settings({"ANTHROPIC_API_KEY": "test-key", "CLOUD_MODEL": "model-c", **values})
    return CloudClient(settings, transport=httpx2.MockTransport(api))


def test_request_contents(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://evil.test")
    api = FakeApi(answer(asks_for=["nothing"], speaks_to_ai=False, only_quoted=False))
    verdict = get_verdict(raw(VERIFIED), [], client(api, CLOUD_EFFORT="low"))
    assert (verdict.final_verdict, verdict.llm) == ("benign", "cloud")
    body = json.loads(api.requests[-1].content)
    assert "You are a phishing analyst" in body["system"]
    assert [m["role"] for m in body["messages"]] == ["user"]
    assert body["output_config"]["format"]["type"] == "json_schema"
    assert body["output_config"]["effort"] == "low"
    assert "temperature" not in body and "tools" not in body
    assert {r.url.host for r in api.requests} == {"api.anthropic.com"}


def test_context_length_comes_from_the_api():
    assert client(FakeApi()).context_length == 100_000


@pytest.mark.parametrize("stop, attempts", [
    ("refusal", 1), ("max_tokens", 2), ("schema_enforcement_failed", 2)])
def test_unusable_answers_need_manual_review(stop, attempts):
    verdict = get_verdict(raw(VERIFIED), [], client(FakeApi(answer(), stop=stop)))
    assert (verdict.final_verdict, verdict.attempts) == (MANUAL_REVIEW, attempts)


def test_http_errors():
    with pytest.raises(LlmError):
        client(FakeApi(status=400)).complete([{"role": "user", "content": "x"}], {"type": "object"})
    with pytest.raises(SetupError):
        client(FakeApi(status=401)).complete([{"role": "user", "content": "x"}], {"type": "object"})
    api = FakeApi(status=302)
    with pytest.raises(LlmError):
        client(api).complete([{"role": "user", "content": "x"}], {"type": "object"})
    assert {r.url.host for r in api.requests} == {"api.anthropic.com"}


def test_key_is_required_and_never_shown():
    with pytest.raises(SetupError):
        load_cloud_settings({})
    assert "s3cret" not in repr(load_cloud_settings({"ANTHROPIC_API_KEY": "s3cret"}))


def test_no_model_set_lists_the_choices():
    with pytest.raises(SetupError, match="CLOUD_MODEL with one of:\n  model-c"):
        client(FakeApi(), CLOUD_MODEL="")


def test_cloud_is_used_only_when_asked_and_warns_first(monkeypatch, capsys):
    used = []
    monkeypatch.setattr("phishdat.config.read_values",
                        lambda: {"ANTHROPIC_API_KEY": "s3cret", "LLM_MODEL": "m"})
    monkeypatch.setattr(cli, "CloudClient", lambda *a: used.append("cloud") or "cloud client")

    def local_is_down(*args):
        raise SetupError("No LLM server answered")
    monkeypatch.setattr(cli, "LocalClient", local_is_down)
    monkeypatch.setattr(sys, "argv", ["phishdat", "triage", "samples/emails/sample_001.eml"])
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    with pytest.raises(SystemExit, match="No LLM server"):  # no fallback to the cloud
        cli.main()
    assert used == []

    class Args:
        llm, model = "cloud", None
    assert cli.make_client(Args) == "cloud client"
    warning = capsys.readouterr().err
    assert "leaves this computer" in warning and "s3cret" not in warning
