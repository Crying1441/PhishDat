"""The local client, tested with fake server replies. Nothing touches the network."""

import json

import httpx2
import pytest

from phishdat.config import SetupError, load_settings
from phishdat.llm import LlmCutOff, LlmError, LocalClient

MODELS = [
    {"id": "model-a", "type": "llm", "state": "loaded", "quantization": "Q4", "loaded_context_length": 8192},
    {"id": "model-b", "type": "llm", "state": "not-loaded", "quantization": "Q8"},
    {"id": "embedder", "type": "embeddings"},
]


class FakeServer:
    def __init__(self, status=200, content="{}", finish="stop", details=True, listed=None):
        self.requests = []
        self.listed = listed or {}  # extra fields in the model list, as Basalt adds
        self.status, self.content, self.finish, self.details = status, content, finish, details

    def __call__(self, request):
        self.requests.append(request)
        path = request.url.path
        if path == "/v1/models":
            return httpx2.Response(200, json={"object": "list", "data": [
                {"id": m["id"], "object": "model", "created": 0, "owned_by": "x", **self.listed}
                for m in MODELS]})
        if path == "/api/v0/models":
            return httpx2.Response(200, json={"data": MODELS}) if self.details else httpx2.Response(404)
        if path == "/api/v1/models" and self.details:
            return httpx2.Response(200, json={"models": [
                {"key": "model-a", "size_bytes": 6_548_927_711, "params_string": "9B"}]})
        if self.status != 200:
            return httpx2.Response(self.status, json={"error": {"message": "nope"}},
                                   headers={"Location": "http://evil.test/"})
        return httpx2.Response(200, json={
            "id": "1", "object": "chat.completion", "created": 0, "model": "model-a",
            "choices": [{"index": 0, "finish_reason": self.finish,
                         "message": {"role": "assistant", "content": self.content}}]})


def client(server, choose_model=None, **values):
    settings = load_settings({"LLM_MODEL": "model-a", **values})
    return LocalClient(settings, choose_model, httpx2.MockTransport(server))


def ask(server, **values):
    return client(server, **values).complete([{"role": "user", "content": "hi"}], {"type": "object"})


def test_request_contents():
    server = FakeServer(content='{"a": 1}')
    assert ask(server, LLM_REASONING="none") == '{"a": 1}'
    body = json.loads(server.requests[-1].content)
    assert body["temperature"] == 0
    assert body["response_format"]["type"] == "json_schema"
    assert body["reasoning_effort"] == "none"
    assert "tools" not in body and "functions" not in body
    assert {r.url.host for r in server.requests} == {"127.0.0.1"}


def test_reasoning_is_only_sent_when_set():
    server = FakeServer()
    ask(server)
    assert "reasoning_effort" not in json.loads(server.requests[-1].content)


def test_model_details_come_from_the_server():
    found = client(FakeServer())
    assert (found.model, found.quantization, found.context_length) == ("model-a", "Q4", 8192)


def test_no_model_set():
    offered = []

    def choose(models):
        offered.extend(models)
        return "model-a"
    assert client(FakeServer(), choose, LLM_MODEL="").model == "model-a"
    assert offered == ["model-a", "model-b"]  # no embedding models
    with pytest.raises(SetupError, match="model-b"):
        client(FakeServer(), LLM_MODEL="")


def test_unknown_or_unloaded_model():
    with pytest.raises(SetupError, match="no model named nope"):
        client(FakeServer(), LLM_MODEL="nope")
    with pytest.raises(SetupError, match="Load the model"):
        client(FakeServer(), LLM_MODEL="model-b")
    assert client(FakeServer(details=False), LLM_CONTEXT="4000").context_length == 4000


def test_context_length_from_the_model_list():
    basalt = FakeServer(details=False, listed={"context_length": 131072, "status": {"value": "unloaded"}})
    assert client(basalt).context_length == 131072
    assert client(basalt, LLM_CONTEXT="4000").context_length == 4000  # your own setting wins
    assert client(FakeServer(listed={"context_length": 131072})).context_length == 8192  # so does the loaded length


@pytest.mark.parametrize("value", [None, "131072", {}, 0])
def test_odd_context_length_is_not_used(value):
    with pytest.raises(SetupError, match="LLM_CONTEXT"):
        client(FakeServer(details=False, listed={"context_length": value}))


@pytest.mark.parametrize("status", [302, 400, 401, 500])
def test_http_errors_and_redirects(status):
    server = FakeServer(status=status)
    with pytest.raises(LlmError):
        ask(server)
    assert len(server.requests) == 4  # no retry, and the redirect was not followed
    assert {r.url.host for r in server.requests} == {"127.0.0.1"}


def test_cut_off_answer():
    with pytest.raises(LlmCutOff):
        ask(FakeServer(finish="length", content='{"verdict": "benign"}'))


def test_server_not_running():
    def refuse(request):
        raise httpx2.ConnectError("refused")
    with pytest.raises(SetupError, match="No LLM server"):
        client(refuse)


def test_proxy_settings_are_ignored(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:8080")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.test:8080")
    assert client(FakeServer()).http.trust_env is False


def test_model_size_is_optional():
    known, unknown = client(FakeServer()), client(FakeServer(details=False), LLM_CONTEXT="4000")
    assert (known.size_gb, known.parameters) == (6.5, "9B")
    assert (unknown.size_gb, unknown.parameters) == (0, "")
