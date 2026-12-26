import subprocess
from pathlib import Path

import pytest

from phishdat.config import SetupError, load_settings, loopback_url

ROOT = Path(__file__).parent.parent


@pytest.mark.parametrize("url, result", [
    ("http://127.0.0.1:1234/v1", "http://127.0.0.1:1234/v1"),
    ("http://localhost:1234/v1/", "http://127.0.0.1:1234/v1"),
    ("http://127.8.9.1:80/v1", "http://127.8.9.1:80/v1"),
    ("http://[::1]:1234/v1", "http://[::1]:1234/v1"),
    ("http://user:pw@127.0.0.1:1234/v1", "http://127.0.0.1:1234/v1"),
])
def test_loopback_is_accepted(url, result):
    assert loopback_url(url) == result


@pytest.mark.parametrize("url", [
    "http://192.0.2.1:1234/v1", "http://0.0.0.0:1234/v1", "http://10.0.0.5/v1",
    "https://api.cloud.example/v1", "http://localhost.evil.test/v1", "http://127.0.0.1.evil.test/v1",
    "http://127.0.0.1@evil.test/v1", "http://127.0.0.1:1234@evil.test/v1", "http://127.0.0.1\\@evil.test/v1",
    "http://[2001:db8::1]/v1", "http://2130706433/v1", "ftp://127.0.0.1/", "file:///etc/passwd",
    "127.0.0.1:1234", "http://", "", "http://127.0.0.1:notaport/v1", "http://[broken",
])
def test_other_hosts_are_rejected(url):
    with pytest.raises(SetupError):
        loopback_url(url)


def test_oddly_written_url_is_rebuilt():
    # Libraries may disagree on which host this names, so only ours is kept.
    assert loopback_url("http://evil.test\\@127.0.0.1:1234/v1") == "http://127.0.0.1:1234/v1"


def test_defaults_and_values():
    settings = load_settings({})
    assert settings.base_url == "http://127.0.0.1:1234/v1"
    assert settings.model == "" and settings.max_tokens == 4096
    assert load_settings({"LLM_MODEL": " m ", "LLM_CONTEXT": "8000"}).context == 8000
    for bad in ("abc", "-5"):
        with pytest.raises(SetupError):
            load_settings({"LLM_MAX_TOKENS": bad})


def test_keys_are_not_shown_or_borrowed():
    assert "s3cret" not in repr(load_settings({"LLM_API_KEY": "s3cret"}))
    assert load_settings({"OPENAI_API_KEY": "s3cret"}).api_key == "not-needed"


def test_env_example_has_no_model_or_key_and_env_is_ignored():
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    assert "LLM_MODEL=" in lines and "LLM_API_KEY=" in lines
    assert ".env" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    tracked = subprocess.run(["git", "ls-files", ".env"], cwd=ROOT, capture_output=True, text=True)
    assert tracked.stdout == ""
