"""LLM clients. Each one takes chat messages and returns the model's text.

The model gets no tools, so the most it can do is return text. There is no
fallback from one client to another.
"""

import json

import openai

from .config import SetupError


class LlmError(Exception):
    """The model gave no usable answer for this email. It needs manual review."""


class LlmCutOff(LlmError):
    """The model ran out of tokens before finishing its answer."""


class MockClient:
    """Fake answers for testing the code. They say nothing about any real model.

    By default it follows a simple keyword rule and, like a weak model, believes
    an email that says it is benign. Tests can pass exact replies instead.
    """

    name = "mock"
    model = "mock"
    context_length = 32_768
    max_tokens = 1_000
    reasoning = ""
    quantization = ""

    def __init__(self, replies=None):
        self.replies = list(replies) if replies is not None else None
        self.calls = []

    def complete(self, messages, schema):
        self.calls.append(messages)
        if self.replies is not None:
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply

        email = messages[-1]["content"].partition("Subject:")[2].lower()
        verdict, evidence = "benign", "Subject"
        if "benign" not in email:
            for word in ("password", "bank", "card"):
                if word in email:
                    verdict, evidence = "phishing", word
                    break
        return json.dumps({"reasons": [{"reason": "Mock answer", "evidence": evidence}],
                           "verdict": verdict, "confidence": 0.5})


class LocalClient:
    """Talks to LM Studio, or another OpenAI-compatible server, on this computer."""

    name = "local"

    def __init__(self, settings, choose_model=None, transport=None):
        """choose_model is asked to pick when no model is set. transport is for tests."""
        self.settings = settings
        self.max_tokens = settings.max_tokens
        self.reasoning = settings.reasoning
        # Ignore proxy settings and redirects: both could send email content
        # off this computer even though the address is a loopback address.
        self.http = openai.DefaultHttpxClient(
            trust_env=False, follow_redirects=False, transport=transport)
        self.client = openai.OpenAI(base_url=settings.base_url, api_key=settings.api_key,
                                    http_client=self.http, max_retries=0, timeout=300)

        details = self._server_details()
        available = [name for name in self._list_models()
                     if details.get(name, {}).get("type") != "embeddings"]
        self.model = settings.model
        if not self.model:
            if not available:
                raise SetupError("The LLM server has no models. Download one in LM Studio first.")
            if choose_model is None:
                raise SetupError("No model is set. Use --model or LLM_MODEL with one of:\n  "
                                 + "\n  ".join(available))
            self.model = choose_model(available)
        if self.model not in available:
            raise SetupError(f"The server has no model named {self.model}. It has:\n  "
                             + "\n  ".join(available))

        info = details.get(self.model, {})
        self.quantization = info.get("quantization", "")
        self.context_length = info.get("loaded_context_length") or settings.context
        if not self.context_length:
            raise SetupError(f"The context length of {self.model} is unknown. Load the model in "
                             "LM Studio first, or set LLM_CONTEXT.")

    def _list_models(self):
        try:
            return [model.id for model in self.client.models.list()]
        except openai.APIStatusError as error:
            raise SetupError(f"The LLM server refused the request (HTTP {error.status_code}).") from None
        except openai.APIError:
            raise SetupError(f"No LLM server answered at {self.settings.base_url}. "
                             "Start the server in LM Studio.") from None

    def _server_details(self):
        """Ask LM Studio for quantization and context length. Other servers lack this."""
        url = self.settings.base_url.removesuffix("/v1") + "/api/v0/models"
        try:
            reply = self.http.get(url, headers={"Authorization": f"Bearer {self.settings.api_key}"})
            return {model["id"]: model for model in reply.json()["data"]}
        except Exception:  # optional information, so any failure means "not reported"
            return {}

    def complete(self, messages, schema):
        options = {"reasoning_effort": self.reasoning} if self.reasoning else {}
        try:
            reply = self.client.chat.completions.create(
                model=self.model, messages=messages, temperature=0, max_tokens=self.max_tokens,
                response_format={"type": "json_schema", "json_schema": {
                    "name": "verdict", "strict": True, "schema": schema}},
                **options)
        except openai.APITimeoutError:
            raise LlmError("the model took too long to answer") from None
        except openai.APIConnectionError:  # stop, rather than fail every email in turn
            raise SetupError("Lost the connection to the LLM server.") from None
        except openai.APIStatusError as error:
            raise LlmError(f"the LLM server returned HTTP {error.status_code}: "
                           f"{str(error.message)[:200]}") from None
        except openai.APIError as error:
            raise LlmError(f"the LLM request failed ({type(error).__name__})") from None

        if not reply.choices:
            raise LlmError("the LLM server returned no answer")
        if reply.choices[0].finish_reason == "length":
            raise LlmCutOff("the model ran out of tokens before finishing its answer")
        return reply.choices[0].message.content or ""
