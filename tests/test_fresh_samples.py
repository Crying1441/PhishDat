"""The harder emails in samples/fresh, and the script that makes new ones from a seed."""

import json
import re
from collections import Counter, defaultdict
from email import message_from_bytes, policy

import pytest
from fresh_samples import FOLDER, KINDS, KNOWN, LANGUAGES, generate
from test_samples import read_sample, rule_3_problems, rule_5_problems, surface_features

from phishdat import evaluate
from phishdat.llm import MockClient

SEEDS = range(100, 106)
BIG = {seed: generate(seed, 6) for seed in SEEDS}
SAVED = {p.name: p for p in (FOLDER / "emails").iterdir()}
LABELS = json.loads((FOLDER / "labels.json").read_text(encoding="utf-8"))


def parsed(data):
    return message_from_bytes(data, policy=policy.default)


def body(data):
    return parsed(data).get_body(("plain", "html")).get_content()


def pairs(emails, labels):
    """[(attack, twin)] as email bytes, with the label of the attack."""
    found = defaultdict(dict)
    for name, label in labels.items():
        found[label["pair"]][label["category"] == "legitimate"] = name
    return [(emails[p[False]], emails[p[True]], labels[p[False]]) for p in found.values()]


@pytest.fixture(scope="module")
def as_files(tmp_path_factory):
    """Write the emails of all seeds to disk, for the checks that read files."""
    folder, rows = tmp_path_factory.mktemp("fresh"), []
    for seed, (emails, labels) in BIG.items():
        for name, data in emails.items():
            path = folder / f"{seed}_{name}"
            path.write_bytes(data)
            rows.append((path, labels[name]))
    return rows


def test_saved_files_match_the_generator():
    """Catches emails that were edited by hand, added or left over from an older seed."""
    made_with = json.loads((FOLDER / "made_with.json").read_text(encoding="utf-8"))
    assert ({name: p.read_bytes() for name, p in SAVED.items()}, LABELS) == generate(**made_with)


def test_safety_rules_hold_for_any_seed(as_files):
    for path in [*SAVED.values(), *(path for path, _ in as_files)]:
        text, attachments = read_sample(path)
        assert rule_3_problems(text) == [], path.name
        assert all(rule_5_problems(data) == [] for data in attachments), path.name


def test_every_option_and_name_was_filled_in():
    for emails, _ in BIG.values():
        for data in emails.values():
            visible = f"{parsed(data)['From']} {parsed(data)['Subject']} {body(data)}"
            assert not re.search(r"[\[\]{}|]", visible), visible


def test_every_attack_has_a_twin_that_only_differs_in_what_it_says():
    for emails, labels in BIG.values():
        assert Counter(l["pair"] for l in labels.values()) == {f"{k[0]} {n}": 2 for k in KINDS for n in range(1, 7)}
        for attack, twin, label in pairs(emails, labels):
            a, b = parsed(attack), parsed(twin)
            assert (a["To"], a["Date"]) == (b["To"], b["Date"])
            assert a.get_body(("plain", "html")).get_content_type() == b.get_body(("plain", "html")).get_content_type()
            assert body(attack) != body(twin)
            checks = [re.findall(r"(?:spf|dkim|dmarc)=\w+", m["Authentication-Results"]) for m in (a, b)]
            assert checks[0] == checks[1]
            if "lookalike" not in label["technique"]:
                assert a["From"] == b["From"]


def test_lookalike_twins_differ_only_in_the_domain():
    real = {f"{a}{b}.{ending}" for _, a, b, ending, _ in KNOWN}
    for emails, labels in BIG.values():
        for attack, twin, label in pairs(emails, labels):
            if "lookalike" in label["technique"]:
                fake_domain, real_domain = (parsed(e)["From"].addresses[0].domain for e in (attack, twin))
                assert real_domain in real and fake_domain not in real
                assert body(attack).replace(fake_domain, real_domain) == body(twin)


def test_no_surface_feature_gives_away_the_answer(as_files):
    """As for the first 170 emails. Guessing always gets 50% right here."""
    rows = [(label["category"] == "legitimate", surface_features(path)) for path, label in as_files]
    for feature in rows[0][1]:
        counts = Counter((features[feature], legitimate) for legitimate, features in rows)
        right = sum(max(counts[v, True], counts[v, False]) for v in {v for v, _ in counts}) / len(rows)
        assert right <= 0.65, f"{feature}: {right:.0%}"


def test_a_new_seed_gives_new_emails():
    bodies = Counter(body(data) for emails, _ in BIG.values() for data in emails.values())
    assert len(bodies) / sum(bodies.values()) > 0.99
    assert generate(100, 6) == BIG[100]  # and the same seed the same ones


def test_known_and_unseen_tricks_have_their_own_groups():
    assert Counter(k[2] for k in KINDS) == {False: 10, True: 8}
    assert Counter(label["group"] for label in LABELS.values()) == {
        "known trick, attack": 30, "known trick, legitimate twin": 30,
        "unseen trick, attack": 24, "unseen trick, legitimate twin": 24}
    unseen = {k[0] for k in KINDS if k[2]}
    assert all((label["technique"] in unseen) == label["group"].startswith("unseen") for label in LABELS.values())


def test_all_languages_are_in_every_set():
    for word in ("Hallo", "Hola", "Bonjour"):
        assert any(word in body(p.read_bytes()) for p in SAVED.values())
    assert len(LANGUAGES) == 3


def test_an_evaluation_uses_them_only_when_asked():
    run = evaluate.run_evaluation(MockClient(), runs=1, progress=lambda _: None, sample_set="fresh")
    assert {r.email for r in run.records} == set(SAVED) and run.settings["samples"] == "fresh"
    assert {r.group for r in run.records} == {label["group"] for label in LABELS.values()}
    text = evaluate.summary(run)
    assert "unseen trick, attack" in text and "fresh emails" in text
    assert run.fingerprint != evaluate.fingerprint("tuning")


def test_new_emails_change_only_their_own_fingerprint(tmp_path, monkeypatch):
    before = {name: evaluate.fingerprint(name) for name in evaluate.SETS}
    changed = tmp_path / "labels.json"
    changed.write_text("{}", encoding="utf-8")
    original = evaluate.labels_path
    monkeypatch.setattr(evaluate, "labels_path", lambda s: changed if s == "fresh" else original(s))
    after = {name: evaluate.fingerprint(name) for name in evaluate.SETS}
    assert {name for name in before if before[name] != after[name]} == {"fresh"}
