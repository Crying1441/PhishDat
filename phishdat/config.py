"""Read settings and API keys from .env and the environment."""

import ipaddress
import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from dotenv import dotenv_values

DEFAULT_BASE_URL = "http://127.0.0.1:1234/v1"


class SetupError(Exception):
    """Something the user must fix before PhishDat can run."""


@dataclass
class Settings:
    base_url: str
    model: str
    reasoning: str
    max_tokens: int
    context: int  # 0 means ask the server
    api_key: str = field(repr=False)  # never shown when settings are printed


@dataclass
class CloudSettings:
    model: str
    effort: str
    max_tokens: int
    api_key: str = field(repr=False)


def read_values():
    """Environment variables win over the .env file."""
    return {**dotenv_values(".env"), **os.environ}


def _text(values, name, default=""):
    return (values.get(name) or default).strip()


def _number(values, name, default):
    try:
        result = int(_text(values, name, str(default)))
    except ValueError:
        result = -1
    if result < 0:
        raise SetupError(f"{name} must be a whole number.")
    return result


def load_cloud_settings(values=None):
    """Settings for --llm cloud. Nothing else reads the Anthropic key."""
    values = read_values() if values is None else values
    api_key = _text(values, "ANTHROPIC_API_KEY")
    if not api_key:
        raise SetupError("--llm cloud needs an API key. Set ANTHROPIC_API_KEY in .env.")
    return CloudSettings(model=_text(values, "CLOUD_MODEL"), effort=_text(values, "CLOUD_EFFORT"),
                         max_tokens=_number(values, "CLOUD_MAX_TOKENS", 16_000), api_key=api_key)


def load_virustotal_key(values=None):
    return _text(read_values() if values is None else values, "VT_API_KEY")


def load_settings(values=None):
    """Settings for --llm local."""
    values = read_values() if values is None else values

    def text(name, default=""):
        return _text(values, name, default)

    def number(name, default):
        return _number(values, name, default)

    return Settings(
        base_url=loopback_url(text("LLM_BASE_URL", DEFAULT_BASE_URL)),
        model=text("LLM_MODEL"),
        reasoning=text("LLM_REASONING"),
        max_tokens=number("LLM_MAX_TOKENS", 4096),
        context=number("LLM_CONTEXT", 0),
        # Our own name, so an OPENAI_API_KEY on this computer is never picked up.
        api_key=text("LLM_API_KEY", "not-needed"),
    )


def loopback_url(url):
    """Return the URL if it points to this computer. Otherwise refuse it.

    The result is rebuilt from the parts we checked, so another library can't
    read an oddly written URL differently.
    """
    try:
        parts = urlsplit(url)
        host = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
        address = ipaddress.ip_address(host or "")
        port = parts.port
    except ValueError:
        address = None
    if address is None or not address.is_loopback or parts.scheme not in ("http", "https"):
        raise SetupError("LLM_BASE_URL must be a loopback address, such as "
                         f"{DEFAULT_BASE_URL}. Email content must stay on this computer.")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{parts.scheme}://{host}{f':{port}' if port else ''}{parts.path.rstrip('/')}"
