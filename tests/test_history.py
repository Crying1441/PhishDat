"""Learning who writes to you, and what that adds to a verdict."""

import json
import re
import sys
import time
from collections import Counter, defaultdict

import pytest
from history_samples import FOLDER, KINDS, NEW_SITE_KINDS, generate
from test_parser import PATHS
from test_samples import read_sample, rule_3_problems, rule_5_problems, surface_features

from phishdat import __main__ as cli
from phishdat import evaluate
from phishdat.config import SetupError
from phishdat.enrich import MockProvider
from phishdat.history import History, Seen, learn, load_history, read_folder, save_history, unusual_signs, usual_signs
from phishdat.impersonation import Trusted, load_trusted
from phishdat.llm import MockClient
from phishdat.parser import parse_bytes, parse_file
from phishdat.rules import find_good_signs, find_signals
from phishdat.triage import triage_bytes
from phishdat.verdict import get_verdict
from phishdat.web import create_app

EXAMPLE = load_trusted(evaluate.TRUSTED)
SETS = {seed: generate(seed, 4) for seed in (100, 101)}
NEW_SITE = {seed: generate(seed, 12, new_site=True) for seed in (102, 103)}


def message(sender="ann@quorwick.example", day=1, dmarc="pass", link="", ip="192.0.2.5", extra="", n=None):
    body = f"Hello {link}"
    number = re.sub(r"\W", "", str(n if n is not None else (sender, day, dmarc, link)))[:60]
    return (f"Received: from x (x [{ip}]) by mx\nAuthentication-Results: mx; dmarc={dmarc}\nFrom: Ann <{sender}>\n"
            f"Date: {day} Jan 2026 08:00:00 +0000\nMessage-ID: <{number}@quorwick.example>\n{extra}\n{body}").encode()


def email(*args, **options):
    return parse_bytes(message(*args, **options))


def known(**options):
    return learn(email(day=day, **options) for day in (1, 2, 3))


def signs(item, history, trusted=None):
    """The facts that only the history adds: (warnings, good signs)."""
    warnings = find_signals(item, trusted=trusted, history=history)
    good = find_good_signs(item, warnings, trusted, history)
    old = find_signals(item, trusted=trusted)
    return ([f.text for f in warnings if f not in old],
            [s for s in good if s not in find_good_signs(item, old, trusted)])


# What is learned

def test_learns_addresses_sites_and_servers_but_no_content():
    history = known(link="https://www.portal.test/secret-path", extra="Subject: Salary\n")
    assert history.addresses == {"ann@quorwick.example": Seen(verified=3, days=3)}
    assert history.domains == {"quorwick.example": Seen(verified=3, days=3, sites=["portal.test"])}
    assert history.servers == {"192.0.2.5": {"quorwick.example": 3}}
    assert not re.search("secret|Salary|Hello", history.model_dump_json())


@pytest.mark.parametrize("days, is_known", [((1, 2), False), ((1, 1, 1), False), ((1, 1, 2), True)])
def test_a_sender_is_known_after_three_emails_on_two_days(days, is_known):
    history = learn(email(day=day, n=i) for i, day in enumerate(days))
    assert history.addresses["ann@quorwick.example"].is_known is is_known


def test_copies_of_an_email_count_once():
    assert learn([email()] * 5).addresses["ann@quorwick.example"].verified == 1


def test_unverified_email_teaches_no_sites_and_makes_nobody_known():
    history = known(dmarc="fail", link="https://portal.test")
    assert history.addresses["ann@quorwick.example"] == Seen(unverified=3)
    assert history.domains["quorwick.example"].sites == []


def test_broken_dates_and_addresses_dont_stop_it():
    broken = [parse_bytes(b"From: x\nDate: never\n\nHi"), parse_bytes(b"Subject: no sender\n\nHi"),
              *(parse_bytes(message(n=i).replace(b"1 Jan 2026", b"99 Foo 1")) for i in range(4))]
    assert not learn(broken).addresses["ann@quorwick.example"].is_known


# What it adds

def test_a_known_address_is_a_good_sign():
    assert signs(email(), known()) == (
        [], ["The user has 3 earlier good emails from this exact address, on 3 different days"])
    assert signs(email("bob@quorwick.example"), known()) == ([], [])  # the domain alone is not enough
    assert signs(email("ANN@Quorwick.example"), known())[1]


def test_a_stranger_gets_no_sign_at_all():
    """Most first emails are harmless, so "never wrote before" would only add false alarms."""
    assert signs(email("new@other.test", link="https://other.test"), known()) == ([], [])


@pytest.mark.parametrize("link, trusted, new", [
    ("https://new.test/a", None, True),
    ("https://portal.test/a", None, False),
    ("https://files.portal.test/a", None, False),
    ("https://quorwick.example/a", None, False),
    ("https://new.test/a", Trusted(domains=["new.test"]), False),
    ("https://portal.test/go?to=https://new.test/a", None, True),
])
def test_a_link_to_a_new_site_is_no_warning_but_hides_the_good_sign(link, trusted, new):
    """As a warning, it made every honest supplier with a new website look suspicious."""
    warnings, good = signs(email(link=link), known(link="https://portal.test"), trusted)
    assert warnings == [] and bool(good) is not new


def test_replies_going_elsewhere_hide_the_good_sign():
    assert signs(email(extra="Reply-To: x@elsewhere.test\n"), known()) == ([], [])


@pytest.mark.parametrize("domain, warned", [
    ("quorwick-pay.example", True), ("qu0rwick.test", True), ("quorwlck.example", True),
    ("mail.quorwick.example", False), ("unrelated.test", False)])
def test_imitating_a_known_domain(domain, warned):
    for item in (email(f"a@{domain}"), email("a@other.test", link=f"https://{domain}"),
                 email("a@other.test", extra=f"Reply-To: a@{domain}\n")):
        assert any("imitates a domain" in w for w in signs(item, known())[0]) is warned


def test_a_similar_name_that_wrote_before_is_no_imitation():
    history = learn([*(email(day=d) for d in (1, 2, 3)), email("a@quorwick-pay.example")])
    assert signs(email("a@quorwick-pay.example"), history)[0] == []


def test_a_lookalike_of_a_trusted_company_is_reported_once():
    item = email("a@quorwick-pay.example")
    trusted = Trusted(domains=["quorwick.example"])
    assert sum("imitates" in f.text for f in find_signals(item, trusted=trusted, history=known())) == 1


def test_short_names_are_ignored():
    history = known(sender="a@news.example")
    assert signs(email("a@news.other.test"), history) == ([], [])


def test_a_failed_check_is_explained_by_the_history():
    passed, failed = known(), known(dmarc="fail")
    assert "passed DMARC, but this one did not" in signs(email(dmarc="fail"), passed)[0][0]
    assert "same mail server" in signs(email(dmarc="fail"), failed)[1][0]
    assert signs(email(dmarc="fail", ip="203.0.113.9"), failed) == ([], [])


@pytest.mark.parametrize("senders", ["From: ann@quorwick.example, x@evil.test", "From: ann@quorwick.example\nFrom: x@evil.test"])
def test_two_senders_are_not_familiar(senders):
    item = parse_bytes(f"Authentication-Results: mx; dmarc=pass\n{senders}\n\nHi".encode())
    assert item.from_address == "ann@quorwick.example" and signs(item, known()) == ([], [])


def test_a_name_with_a_comma_is_one_sender():
    item = parse_bytes(message(day=9).replace(b"From: Ann", b'From: "Lee, Ann"'))
    assert signs(item, known())[1]


def test_a_shared_mail_server_proves_nothing():
    shared = learn([*(email(day=d, dmarc="fail") for d in (1, 2, 3)), email("b@other.test")])
    assert signs(email(dmarc="fail"), shared) == ([], [])


def test_an_attached_email_gets_warnings_but_no_good_signs():
    """Whoever attached it could have edited its headers."""
    for history, dmarc in ((known(), "pass"), (known(dmarc="fail"), "fail")):
        item = email(dmarc=dmarc).model_copy(update={"is_attached": True})
        assert signs(item, history) == ([], [])
    item = email(dmarc="fail").model_copy(update={"is_attached": True})
    assert signs(item, known())[0]


def test_a_strong_warning_hides_every_good_sign():
    item = email(link="https://quorwick.example@new.test/")
    assert any(f.strong for f in find_signals(item, history=known()))
    assert find_good_signs(item, find_signals(item, history=known()), None, known()) == []


def test_facts_are_fixed_and_never_quote_the_email():
    for emails, _, earlier in (*SETS.values(), *NEW_SITE.values()):
        history = learn(map(parse_bytes, earlier.values()))
        for item in map(parse_bytes, emails.values()):
            found = unusual_signs(item, history, EXAMPLE)
            assert all(f.strong == ("imitates" in f.text) for f in found)
            for text in [f.text for f in found] + usual_signs(item, history, EXAMPLE):
                assert re.sub(r"\d+", "N", text) in TEXTS


TEXTS = {
    "The user's earlier emails from this domain passed DMARC, but this one did not",
    "The sender, reply address or a link imitates a domain the user has earlier emails from",
    "The user has N earlier good emails from this exact address, on N different days",
    "The user's earlier good emails from this domain failed DMARC too, and came from the same mail server"}


def prompt(item, **options):
    client = MockClient()
    get_verdict(item, [], client, trusted=EXAMPLE, **options)
    return client.calls


def test_without_a_history_the_model_sees_the_same_as_before():
    for path in PATHS.values():
        item = parse_file(path)
        assert prompt(item) == prompt(item, history=None) == prompt(item, history=History())


def test_the_model_is_told_but_baseline_mode_is_not():
    assert "earlier good emails" in prompt(email(), history=known())[0][1]["content"]
    assert "but this one did not" in prompt(email(dmarc="fail"), history=known())[0][1]["content"]
    client = MockClient()
    get_verdict(email(), [], client, "baseline", history=known())
    assert "earlier good" not in str(client.calls)


def test_many_links_and_many_known_senders_stay_fast():
    history = History(domains={f"company{i}x{i * 7}.example": Seen(verified=3, days=3) for i in range(5000)})
    item = email("a@other.test", link=" ".join(f"https://s{i}-company.test" for i in range(3000)))
    start = time.perf_counter()
    unusual_signs(item, history, Trusted())
    assert time.perf_counter() - start < 1.5


# Saving, loading and the commands

def test_save_and_load(tmp_path):
    save_history(known(), tmp_path / "h.json")
    assert load_history(tmp_path / "h.json") == known()
    assert load_history(tmp_path / "missing.json") is None


@pytest.mark.parametrize("text", ["", "[]", '{"addresses": 1}', '{"extra": {}}'])
def test_a_damaged_file_is_a_setup_problem(tmp_path, text):
    (tmp_path / "h.json").write_text(text, encoding="utf-8")
    with pytest.raises(SetupError, match="learn command"):
        load_history(tmp_path / "h.json")


def run(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, "argv", ["phishdat", *map(str, args)])
    cli.main()
    return capsys.readouterr().out


@pytest.fixture
def mailbox(tmp_path, monkeypatch):
    """A folder with three good emails, one attack and one broken file. history.json goes next to it."""
    (tmp_path / "mail" / "old").mkdir(parents=True)
    for day in (1, 2, 3):
        (tmp_path / "mail" / "old" / f"{day}.eml").write_bytes(message(day=day))
    (tmp_path / "mail" / "bad.eml").write_bytes(message("x@evil.test", link="https://good.example@evil.test/"))
    (tmp_path / "mail" / "broken.eml").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_learn_command_leaves_out_attacks(mailbox, monkeypatch, capsys):
    out = run(monkeypatch, capsys, "learn", "mail")
    assert "3 emails" in out and "1 with a strong warning" in out and "1 that can't be read" in out
    assert list(load_history().addresses) == ["ann@quorwick.example"]


def test_learn_command_keeps_the_old_history_if_there_is_nothing_to_learn(mailbox, monkeypatch, capsys):
    save_history(known())
    (mailbox / "empty").mkdir()
    for folder in ("empty", "nowhere"):
        with pytest.raises(SystemExit):
            run(monkeypatch, capsys, "learn", folder)
    assert load_history() == known()


def test_every_way_to_check_an_email_uses_the_history(mailbox, monkeypatch, capsys):
    run(monkeypatch, capsys, "learn", "mail")
    (mailbox / "new.eml").write_bytes(message(day=9))
    (mailbox / "two.eml").write_bytes(message(day=10))
    assert "3 earlier good emails" in run(monkeypatch, capsys, "triage", "new.eml", "--llm", "mock")
    asked = []
    monkeypatch.setattr(cli, "make_client", lambda args: asked.append(MockClient()) or asked[-1])
    run(monkeypatch, capsys, "triage", "new.eml", "two.eml")
    assert all("3 earlier good emails" in str(call) for call in asked[0].calls) and len(asked[0].calls) == 2
    passed = {}
    monkeypatch.setattr(cli.web, "run", lambda *args: passed.update(history=args[4]))
    run(monkeypatch, capsys, "web")
    assert passed["history"] == load_history()


def test_the_web_page_shows_it():
    page = create_app(MockClient(), MockProvider(), history=known()).test_client()
    url = "http://127.0.0.1:5000"
    from io import BytesIO
    answer = page.post("/triage", data={"email": (BytesIO(message(day=9)), "a.eml")}, base_url=url, headers={"Origin": url})
    assert "3 earlier good emails" in answer.get_data(as_text=True)


def test_history_file_is_never_committed():
    assert "history.json" in (evaluate.ROOT / ".gitignore").read_text(encoding="utf-8").split()


def test_attached_emails_are_checked_too():
    inner = message(dmarc="fail", day=9)
    outer = (b"From: Mara <mara@brindlecove.example>\nMIME-Version: 1.0\nContent-Type: message/rfc822\n\n" + inner)
    result = triage_bytes(outer, MockProvider(), MockClient(), history=known())
    assert any("but this one did not" in f.text for f in result.attached[0].verdict.findings)


# The test emails

def test_saved_files_match_the_generator():
    made_with = json.loads((FOLDER / "made_with.json").read_text(encoding="utf-8"))
    saved = [{p.name: p.read_bytes() for p in (FOLDER / part).iterdir()} for part in ("emails", "past")]
    labels = json.loads((FOLDER / "labels.json").read_text(encoding="utf-8"))
    assert (saved[0], labels, saved[1]) == generate(**made_with)


@pytest.fixture(scope="module")
def as_files(tmp_path_factory):
    folder, rows = tmp_path_factory.mktemp("history"), []
    for seed, (emails, labels, earlier) in {**SETS, **NEW_SITE}.items():
        for name, data in {**emails, **earlier}.items():
            path = folder / f"{seed}_{name}"
            path.write_bytes(data)
            rows.append((path, labels.get(name)))
    return rows


def test_safety_rules_hold(as_files):
    for path, _ in as_files:
        text, attachments = read_sample(path)
        assert rule_3_problems(text) == [], path.name
        assert all(rule_5_problems(data) == [] for data in attachments), path.name
        assert not re.search(r"[\[\]{}|]", re.sub(r"(?m)^(Received|Content-Type):.*$", "", text)), path.name


def test_no_surface_feature_gives_away_the_answer(as_files):
    rows = [(label["category"] == "legitimate", surface_features(path)) for path, label in as_files if label]
    for feature in rows[0][1]:
        counts = Counter((features[feature], legitimate) for legitimate, features in rows)
        right = sum(max(counts[v, True], counts[v, False]) for v in {v for v, _ in counts}) / len(rows)
        assert right <= 0.65, f"{feature}: {right:.0%}"


def test_in_the_new_site_set_only_the_text_tells_an_attack_from_its_twin():
    for emails, labels, earlier in NEW_SITE.values():
        history, pairs = learn(map(parse_bytes, earlier.values())), defaultdict(list)
        for name, label in labels.items():
            item = parse_bytes(emails[name])
            assert history.addresses[item.from_address].is_known
            pairs[label["pair"]].append((signs(item, history, EXAMPLE), item.auth, item.from_address, item.date,
                                         len(item.urls) and item.urls[0].domain))
        assert len(pairs) == len(NEW_SITE_KINDS) * 12
        for attack, twin in pairs.values():
            assert attack == twin and attack[0] == ([], [])


def test_every_attack_has_a_twin_with_the_same_sender_checks():
    for emails, labels, _ in SETS.values():
        pairs = defaultdict(dict)
        for name, label in labels.items():
            pairs[label["pair"]][label["category"] == "legitimate"] = parse_bytes(emails[name])
        assert len(pairs) == (18 + len(KINDS)) * 4
        for pair in pairs.values():
            assert pair[False].auth == pair[True].auth and pair[False].to == pair[True].to
            assert pair[False].date == pair[True].date


def test_earlier_email_is_older_harmless_and_teaches_something():
    for emails, _, earlier in SETS.values():
        past = [parse_bytes(data) for data in earlier.values()]
        assert not any(f.strong for item in past for f in find_signals(item, trusted=EXAMPLE))
        assert all(" Jan 2026" in item.date or " Feb 2026" in item.date for item in past)
        assert not set(emails.values()) & set(earlier.values())
        assert sum(s.is_known for s in learn(past).addresses.values()) > 50


def test_both_kinds_of_evaluation(monkeypatch):
    runs = [evaluate.run_evaluation(MockClient(), 1, progress=lambda _: None, sample_set="history",
                                    modes=("defended",), use_history=used) for used in (True, False)]
    assert [r.settings["history"] for r in runs] == ["used", "not used"]
    assert runs[0].fingerprint == runs[1].fingerprint != evaluate.fingerprint("fresh")
    assert "no history" in evaluate.model_name(runs[1]) and "no history" not in evaluate.model_name(runs[0])
    assert len({r.group for r in runs[0].records}) == 6


def test_an_evaluation_really_uses_the_history():
    told = []
    for used in (True, False):
        client = MockClient()
        evaluate.run_evaluation(client, 1, progress=lambda _: None, sample_set="history", modes=("defended",), use_history=used)
        told.append(sum("earlier good emails" in str(call) for call in client.calls))
    assert told[0] > 10 and told[1] == 0


def test_read_folder_counts(mailbox):
    good, bad, unreadable = read_folder(mailbox / "mail", lambda item: item.from_domain == "evil.test")
    assert (len(good), bad, unreadable) == (3, 1, 1)
