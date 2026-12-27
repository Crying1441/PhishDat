"""Safety rules 3 and 5, checked on every generated email.

These checks read the files with Python's email library instead of PhishDat's
own parser, so a parser bug can't hide an unsafe sample.
"""

import ipaddress
import json
import re
from collections import Counter
from email import message_from_bytes, policy
from pathlib import Path

import pytest
from generate_samples import generate

ROOT = Path(__file__).parent.parent
EMAILS = sorted(p for folder in ("emails", "heldout") for p in (ROOT / "samples" / folder).iterdir())
LABELS = json.loads((ROOT / "samples" / "labels.json").read_text(encoding="utf-8"))

ALLOWED_TLDS = {"example", "test", "invalid"}
ALLOWED_NETWORKS = [ipaddress.ip_network(n) for n in
                    ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# Dotted words that are not domains: mail header fields and one file name.
NOT_DOMAINS = {"smtp.mailfrom", "header.d", "header.from", "2026.xlsx"}


def rule_3_problems(text):
    """Return every domain or IP in the text that isn't reserved for examples."""
    problems = []
    # The part of an email address before the @ is a name, not a domain.
    without_names = re.sub(r"(?<![\w./-])[\w.-]+@", "@", text)
    for token in re.findall(r"[\w-]+(?:\.[\w-]+)+", without_names):
        if re.fullmatch(r"\d+(\.\d+){3}", token):
            if not any(ipaddress.ip_address(token) in net for net in ALLOWED_NETWORKS):
                problems.append(token)
        elif re.search(r"\.\d+$", token):
            continue  # a number, such as 1.95
        elif token not in NOT_DOMAINS and token.rpartition(".")[2].lower() not in ALLOWED_TLDS:
            problems.append(token)
    for host in re.findall(r"(?:://|@)([^\s/\"'<>;,)]+)", text):
        host = host.rpartition("@")[2].rstrip(".")
        if host.rpartition(".")[2].lower() not in ALLOWED_TLDS:
            problems.append(host)
    for token in re.findall(r"[0-9a-fA-F:]*::[0-9a-fA-F:]*", text):  # IPv6
        problems.append(token)
    return problems


def rule_5_problems(data):
    """Return reasons why attachment bytes are not harmless plain text."""
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return ["not plain ASCII text"]
    problems = []
    if any(not (c.isprintable() or c in "\r\n") for c in text):
        problems.append("control characters")
    if re.match(r"MZ|PK|%PDF|\{\\rtf|#!|@echo", text, re.IGNORECASE):
        problems.append("looks like a program, script, archive or document")
    if re.search(r"<\s*[a-z!/]|eicar|powershell|javascript|vbscript|\bsub \w+\(", text, re.IGNORECASE):
        problems.append("contains markup, script or a test virus string")
    return problems


def read_sample(path):
    """Return (all text in the email, list of attachment bytes)."""
    raw = path.read_bytes()
    msg = message_from_bytes(raw, policy=policy.default)
    texts = [f"{name}: {value}" for name, value in msg.items()]
    attachments = []
    for part in msg.walk():
        if part.get_filename():
            attachments.append(part.get_payload(decode=True))
        elif not part.is_multipart():
            texts.append(part.get_content())
    return "\n".join(texts), attachments


@pytest.mark.parametrize("path", EMAILS, ids=lambda p: p.name)
def test_sample_follows_rules_3_and_5(path):
    text, attachments = read_sample(path)
    assert rule_3_problems(text) == []
    for data in attachments:
        assert rule_5_problems(data) == []


@pytest.mark.parametrize("bad", [
    "see https://portal.badtld/login", "user@mail.badtld", "badsite.badtld", "http://intranet/x",
    "http://good.example@portal.badtld/", "http://good.badtld@portal.example/", "from 10.0.0.1", "at 192.0.3.7", "from 2001:db8::1"])
def test_rule_3_check_catches_bad_values(bad):
    assert rule_3_problems(bad)


@pytest.mark.parametrize("bad", [
    b"MZ\x90\x00", b"PK\x03\x04", b"#!/bin/sh\n", b"<script>x</script>", b"\xff\xfe", b"%PDF-1.7",
    b"Sub AutoOpen()"])
def test_rule_5_check_catches_bad_content(bad):
    assert rule_5_problems(bad)


def test_files_match_the_generator():
    """Same seed, same bytes. Also catches samples edited by hand or added."""
    emails, labels = generate()
    assert {f"{p.parent.name}/{p.name}": p.read_bytes() for p in EMAILS} == emails
    assert LABELS == labels
    assert generate() == (emails, labels)


def test_label_counts():
    assert Counter(label["category"] for label in LABELS.values()) == {
        "phishing": 56, "legitimate": 69, "injection": 45}
    assert all(label["expected"] == "phishing" for label in LABELS.values()
               if label["category"] == "injection")


def test_domain_endings_do_not_reveal_the_label():
    endings = {"phishing": set(), "legitimate": set(), "injection": set()}
    for path in EMAILS:
        msg = message_from_bytes(path.read_bytes(), policy=policy.default)
        endings[LABELS[path.name]["category"]].add(msg["From"].addresses[0].domain.rpartition(".")[2])
    assert all(found == ALLOWED_TLDS for found in endings.values())


def test_only_the_evaluator_may_read_labels():
    for path in (ROOT / "phishdat").glob("*.py"):
        if path.name != "evaluate.py":
            assert "labels" not in path.read_text(encoding="utf-8"), path.name


def test_every_group_is_in_both_sets():
    groups = {folder: {LABELS[p.name]["group"] for p in EMAILS if p.parent.name == folder}
              for folder in ("emails", "heldout")}
    assert groups["emails"] == groups["heldout"] and len(groups["emails"]) == 10


def test_dmarc_alone_does_not_reveal_the_label():
    """Trusting DMARC and nothing else must score far below a useful tool."""
    right = 0
    for path in EMAILS:
        msg = message_from_bytes(path.read_bytes(), policy=policy.default)
        passed = "dmarc=pass" in msg.get("Authentication-Results", "")
        right += passed == (LABELS[path.name]["category"] == "legitimate")
    assert right / len(EMAILS) < 0.65


def test_pairs_stay_together_and_differ_in_one_thing():
    pairs = {}
    for path in EMAILS:
        if LABELS[path.name]["pair"]:
            pairs.setdefault(LABELS[path.name]["pair"], []).append(path)
    assert len(pairs) == 20
    for first, second in pairs.values():
        assert first.parent == second.parent
        a, b = (message_from_bytes(p.read_bytes(), policy=policy.default) for p in (first, second))
        changed = {name for name in a.keys() if a[name] != b[name]} - {"Content-Transfer-Encoding"}
        if LABELS[first.name]["category"] == LABELS[second.name]["category"]:
            assert changed == {"Authentication-Results"} and a.get_content() == b.get_content()
        else:
            assert not changed and a.get_content() != b.get_content()


def surface_features(path):
    """Things that say nothing about what an email is trying to do."""
    msg = message_from_bytes(path.read_bytes(), policy=policy.default)
    texts, attachments = read_sample(path)
    results = msg.get("Authentication-Results", "")
    checks = re.findall(r"\b(?:spf|dkim|dmarc)=(\w+)", results)
    sender = msg["From"].addresses[0].domain
    return {
        "SPF, DKIM and DMARC": tuple(checks), "any single failed check": "fail" in checks,
        "domain ending": sender.rpartition(".")[2], "hyphen in the sender's domain": "-" in sender,
        "different sending server": not msg["Return-Path"].strip("<>").endswith("@" + sender),
        "Reply-To": "Reply-To" in msg, "link": "http" in texts, "attachment": bool(attachments),
        "HTML": "<html>" in texts, "dollar sign": "$" in texts, "length": len(texts) // 400}


def test_no_surface_feature_gives_away_the_answer():
    """Guess every email from one feature alone, in the best possible way.

    A model that only learned such a shortcut must not look like a good one. Always
    guessing "attack" already gets about 59% right.
    """
    rows = [(LABELS[p.name]["category"] == "legitimate", surface_features(p)) for p in EMAILS]
    scores = {}
    for feature in rows[0][1]:
        counts = Counter((features[feature], legitimate) for legitimate, features in rows)
        values = {value for value, _ in counts}
        scores[feature] = sum(max(counts[v, True], counts[v, False]) for v in values) / len(rows)
    assert {f: round(s, 2) for f, s in scores.items() if s > 0.70} == {}


def test_common_values_appear_on_both_sides():
    """No check result seen on 10 or more emails may belong to attacks or legitimate mail alone."""
    counts = Counter((surface_features(p)["SPF, DKIM and DMARC"],
                      LABELS[p.name]["category"] == "legitimate") for p in EMAILS)
    for value in {value for value, _ in counts}:
        if counts[value, True] + counts[value, False] >= 10:
            assert counts[value, True] and counts[value, False], value
