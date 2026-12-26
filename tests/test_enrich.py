import json
from pathlib import Path

from test_parser import html, sample
from test_samples import LABELS, rule_3_problems

from phishdat.enrich import MOCK_FILE, MockProvider, enrich, find_indicators

SAMPLES = Path(__file__).parent.parent / "samples" / "emails"


def test_finds_each_indicator_once():
    email = html('<a href="https://two.example/a">x</a><a href="https://two.example/b">y</a>'
                 '<a href="http://192.0.2.5/">z</a>')
    assert [(i.type, i.value) for i in find_indicators(email)] == [
        ("domain", "one.example"), ("domain", "two.example"), ("ip", "192.0.2.5"),
        ("url", "https://two.example/a"), ("url", "https://two.example/b"),
        ("url", "http://192.0.2.5/")]


def test_mock_provider():
    found = {e.indicator.value: e for e in enrich(sample("mailbox quota credential theft"), MockProvider())}
    assert found["brindlecove-support.test"].verdict == "malicious"
    assert found["https://brindlecove-support.test/mailbox/login"].verdict == "unknown"
    assert {e.source for e in found.values()} == {"mock"}


def test_mock_data_follows_rule_3():
    data = json.loads(MOCK_FILE.read_text(encoding="utf-8"))
    for value in [*data["domain"], *data["ip"], *data["url"]]:
        assert rule_3_problems(value) == []


def test_mock_data_does_not_give_away_the_answers():
    hits = {"phishing": 0, "legitimate": 0, "injection": 0}
    from phishdat.parser import parse_file
    for name, label in LABELS.items():
        results = enrich(parse_file(SAMPLES / name), MockProvider())
        hits[label["category"]] += any(e.verdict in ("malicious", "suspicious") for e in results)
    assert hits["phishing"] + hits["injection"] <= 5
    assert hits["legitimate"] >= 1  # a false alarm
