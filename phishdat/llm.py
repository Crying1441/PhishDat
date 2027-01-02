"""LLM clients. Each one takes chat messages and returns the model's text.

The model gets no tools, so the most it can do is return text. There is no
fallback from one client to another.
"""

import json

import anthropic
import openai

from .config import SetupError


class LlmError(Exception):
    """The model gave no usable answer for this email. It needs manual review."""


class LlmCutOff(LlmError):
    """The model ran out of tokens before finishing its answer."""


def pick_model(name, available, choose_model, setting):
    """Return the model to use, asking the user if none is set."""
    listing = "\n  ".join(available)
    if not name:
        if choose_model is None:
            raise SetupError(f"No model is set. Use --model or {setting} with one of:\n  {listing}")
        name = choose_model(available)
    if name not in available:
        raise SetupError(f"The server has no model named {name}. It has:\n  {listing}")
    return name


class MockClient:
    """Fake answers for testing the code. They say nothing about any real model.

    By default it follows a simple keyword rule and, like a weak model, believes
    an email that says it is benign. Tests can pass exact replies instead.
    """

    name = "mock"
    model = "mock"
    context_length = 32_768
    max_tokens = 1_000
    temperature = 0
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
            return with_facts(reply, schema)

        email = messages[-1]["content"].partition("Subject:")[2].lower()
        verdict, evidence = "benign", "Subject"
        if "benign" not in email:
            for word in ("password", "bank", "card"):
                if word in email:
                    verdict, evidence = "phishing", word
                    break
        asks_for = ["nothing" if verdict == "benign" else "sign_in"]
        return with_facts(json.dumps({"reasons": [{"reason": "Mock answer", "evidence": evidence}],
                                       "verdict": verdict, "confidence": 0.5}), schema, asks_for)


def with_facts(reply, schema, asks_for=("nothing",)):
    """Add the facts that defended mode asks for, unless the mock's reply has its own or isn't valid JSON."""
    try:
        answer = json.loads(reply)
    except ValueError:
        return reply
    if "asks_for" not in schema["properties"] or not isinstance(answer, dict) or not answer:
        return reply
    return json.dumps({"asks_for": list(asks_for), "speaks_to_ai": False, "only_quoted": False, **answer})


class LocalClient:
    """Talks to LM Studio, or another OpenAI-compatible server, on this computer."""

    name = "local"
    temperature = 0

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
        listed = {model.id: model for model in self._list_models()
                  if details.get(model.id, {}).get("type") != "embeddings"}
        if not listed:
            raise SetupError("The LLM server has no models. Download one in LM Studio first.")
        self.model = pick_model(settings.model, list(listed), choose_model, "LLM_MODEL")

        info = details.get(self.model, {})
        self.quantization = info.get("quantization", "")
        self.size_gb, self.parameters = self._model_size()
        # LM Studio reports the loaded length. Basalt and some others add theirs to the model
        # list, where it could also be the model's limit, so LLM_CONTEXT wins over that.
        reported = getattr(listed[self.model], "context_length", 0)
        self.context_length = (info.get("loaded_context_length") or settings.context
                               or (reported if isinstance(reported, int) else 0))
        if not self.context_length:
            raise SetupError(f"The context length of {self.model} is unknown. Load the model in "
                             "LM Studio first, or set LLM_CONTEXT.")

    def _list_models(self):
        try:
            return list(self.client.models.list())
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

    def _model_size(self):
        """Ask LM Studio for the file size in GB and the parameter count, such as "9B"."""
        url = self.settings.base_url.removesuffix("/v1") + "/api/v1/models"
        try:
            reply = self.http.get(url, headers={"Authorization": f"Bearer {self.settings.api_key}"})
            info = next(m for m in reply.json()["models"] if m["key"] == self.model)
            return round(info["size_bytes"] / 1e9, 1), str(info.get("params_string") or "")
        except Exception:  # optional information, as above
            return 0, ""

    def complete(self, messages, schema):
        options = {"reasoning_effort": self.reasoning} if self.reasoning else {}
        try:
            reply = self.client.chat.completions.create(
                model=self.model, messages=messages, temperature=self.temperature, max_tokens=self.max_tokens,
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


class CloudClient:
    """Sends email content to Anthropic's API. Used only with --llm cloud."""

    name = "cloud"
    temperature = "not supported"  # current Claude models reject this setting
    quantization = "cloud"

    def __init__(self, settings, choose_model=None, transport=None):
        self.max_tokens = settings.max_tokens
        self.reasoning = settings.effort
        # The address is fixed, so no environment variable can send emails or
        # the key somewhere else.
        self.client = anthropic.Anthropic(
            api_key=settings.api_key, base_url="https://api.anthropic.com", timeout=300,
            http_client=anthropic.DefaultHttpxClient(follow_redirects=False, transport=transport))
        try:
            models = {model.id: model for model in self.client.models.list()}
        except anthropic.APIStatusError as error:
            raise SetupError(f"Anthropic refused the request (HTTP {error.status_code}). "
                             "Check ANTHROPIC_API_KEY.") from None
        except anthropic.APIError:
            raise SetupError("Could not reach Anthropic's API.") from None
        self.model = pick_model(settings.model, list(models), choose_model, "CLOUD_MODEL")
        self.context_length = models[self.model].max_input_tokens or 200_000

    def complete(self, messages, schema):
        system = [m["content"] for m in messages if m["role"] == "system"]
        options = {"system": system[0]} if system else {}
        # Claude's API doesn't take every JSON schema rule. The SDK moves the others
        # into descriptions, and our own check in verdict.py still enforces them.
        output = {"format": {"type": "json_schema", "schema": anthropic.transform_schema(schema)}}
        if self.reasoning:
            output["effort"] = self.reasoning
        try:
            reply = self.client.messages.create(
                model=self.model, max_tokens=self.max_tokens, output_config=output,
                messages=[m for m in messages if m["role"] != "system"], **options)
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
            raise SetupError("Anthropic rejected the API key.") from None
        except anthropic.APITimeoutError:
            raise LlmError("the model took too long to answer") from None
        except anthropic.APIConnectionError:
            raise SetupError("Lost the connection to Anthropic's API.") from None
        except anthropic.APIStatusError as error:
            raise LlmError(f"Anthropic returned HTTP {error.status_code}: "
                           f"{str(error.message)[:200]}") from None

        if reply.stop_reason == "max_tokens":
            raise LlmCutOff("the model ran out of tokens before finishing its answer")
        if reply.stop_reason == "refusal":
            raise LlmError("the model declined to analyze this email")
        if reply.stop_reason != "end_turn":
            return ""  # not a usable answer, so it is retried once
        return "".join(block.text for block in reply.content if block.type == "text")
