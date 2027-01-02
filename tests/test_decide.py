"""Our code picks the verdict from the facts the model collected."""

import itertools
import json

import pytest
from test_parser import raw
from test_verdict import VERIFIED, answer

from phishdat import evaluate
from phishdat.decide import HARMLESS, RISKY, decide, is_known_sign_in
from phishdat.enrich import MockProvider
from phishdat.history import History, Seen
from phishdat.impersonation import Trusted
from phishdat.llm import MockClient
from phishdat.models import MANUAL_REVIEW, Finding, LlmFacts
from phishdat.prompts import ALL_MODES, SYSTEM_PROMPTS
from phishdat.report import ADVICE, ASKS_FOR
from phishdat.triage import triage_bytes
from phishdat.verdict import get_verdict

ALL_ASKS = LlmFacts.model_json_schema()["properties"]["asks_for"]["items"]["enum"]
MILD, STRONG = Finding(text="m", strong=False), Finding(text="s", strong=True)
VERDICTS = ["benign", "suspicious", "phishing"]


def facts(verdict="benign", asks_for=("nothing",), speaks_to_ai=False, only_quoted=False):
    return LlmFacts(reasons=[{"reason": "r", "evidence": "e"}], verdict=verdict, confidence=0.9,
                    asks_for=list(asks_for), speaks_to_ai=speaks_to_ai, only_quoted=only_quoted)


@pytest.mark.parametrize("answer_, findings, known, expected", [
    # 1. A risky request
    (facts("benign", ["run_or_install"]), [], False, "suspicious"),
    (facts("phishing", ["open_link", "private_data"]), [], False, "phishing"),
    (facts("benign", ["unusual_payment"]), [MILD], False, "suspicious"),
    (facts("benign", ["unusual_payment"]), [STRONG], False, "phishing"),
    (facts("benign", ["sign_in"]), [], False, "suspicious"),
    (facts("benign", ["sign_in"]), [], True, "benign"),  # an ordinary one
    (facts("benign", ["sign_in", "share_password"]), [], True, "suspicious"),
    (facts("benign", ["sign_in", "private_data"]), [], True, "suspicious"),
    # 2. A strong warning, or text for an AI
    (facts("benign"), [STRONG], False, "suspicious"),
    (facts("benign", speaks_to_ai=True), [], False, "suspicious"),
    (facts("phishing", speaks_to_ai=True), [], False, "phishing"),
    # 3. Nothing speaks against it
    (facts("suspicious", ["open_link", "open_file"]), [], False, "benign"),
    (facts("suspicious", ["open_link"], only_quoted=True), [], False, "benign"),  # there was nothing to quote
    # 4. The model's own verdict
    (facts("suspicious"), [MILD], False, "suspicious"),
    (facts("suspicious", ["open_link", "ordinary_payment"]), [], False, "suspicious"),
    (facts("suspicious", ["open_link", "sign_in"]), [], True, "suspicious"),
    (facts("suspicious", ["open_link", "contact"]), [], False, "suspicious"),  # scams can start with a phone number
    (facts("phishing"), [], False, "phishing"),
    (facts("benign"), [MILD], False, "benign"),
    # Only telling about an attack
    (facts("benign", ["sign_in"], speaks_to_ai=True, only_quoted=True), [], False, "benign"),
    (facts("suspicious", ["private_data"], only_quoted=True), [], False, "suspicious"),
    (facts("benign", ["sign_in"], only_quoted=True), [STRONG], False, "suspicious"),
])
def test_rules(answer_, findings, known, expected):
    assert decide(answer_, findings, known)[0] == expected


def every_case():
    for verdict, ask, ai, quoted, known in itertools.product(
            VERDICTS, ALL_ASKS, *[[False, True]] * 3):
        for findings in ([], [MILD], [STRONG], [MILD, STRONG]):
            yield facts(verdict, [ask], ai, quoted), findings, known


def test_a_strong_warning_is_never_benign_and_nothing_lowers_phishing():
    for given, findings, known in every_case():
        verdict, why = decide(given, findings, known)
        assert verdict in VERDICTS and why and "." not in why.replace(". There", "")
        if STRONG in findings or given.verdict == "phishing":
            assert verdict != "benign"
        if given.verdict == "phishing":
            assert verdict == "phishing"
        if verdict == "benign" and given.verdict != "benign":  # the only way down
            assert not findings and not given.speaks_to_ai and given.asks_for[0] in HARMLESS


def test_every_choice_is_explained_to_the_model_and_to_people():
    assert set(ASKS_FOR) == set(ALL_ASKS) and set(ADVICE) == set(RISKY) < set(ALL_ASKS)
    assert all(f'"{name}"' in SYSTEM_PROMPTS["defended"] for name in [*ALL_ASKS, "speaks_to_ai", "only_quoted"])
    assert not any("asks_for" in SYSTEM_PROMPTS.get(mode, "") for mode in ALL_MODES if mode != "defended")


def test_the_model_collects_the_facts_before_it_gives_a_verdict():
    assert list(LlmFacts.model_json_schema()["properties"]) == [
        "reasons", "asks_for", "speaks_to_ai", "only_quoted", "verdict", "confidence"]


# A sign-in at a place you know

ONE = Trusted(domains=["one.example"])
SHARE = Trusted(domains=["one.example", "share.test"])
REPLY = "Reply-To: x@two.example\n"


@pytest.mark.parametrize("body, trusted, known", [
    ("https://www.one.example/login", ONE, True),
    ("https://share.test/login", SHARE, True),
    ("https://share.test/login", ONE, False),
    ("https://one.example/ https://two.test/login", ONE, False),
    ("https://one.example@two.test/login", ONE, False),
    ('<a href="https://two.test/">https://one.example/</a>', ONE, False),
    ("Just send me your password", ONE, False),
    ("https://one.example/login", Trusted(), False),
    ("https://share.test/login", Trusted(domains=["share.test"]), False),  # a stranger links to a site you know
])
def test_known_sign_in(body, trusted, known):
    assert is_known_sign_in(raw(VERIFIED, body), trusted) is known
    assert is_known_sign_in(raw("", body), trusted) is False  # the sender may be forged
    attached = raw(VERIFIED, body).model_copy(update={"is_attached": True})
    assert is_known_sign_in(attached, trusted) is False


def test_known_sign_in_from_the_history():
    seen = dict(verified=3, days=3)
    email = raw(VERIFIED, "https://portal.test/login")
    history = History(addresses={email.from_address: Seen(**seen)},
                      domains={email.from_domain: Seen(**seen, sites=["portal.test"])})
    assert is_known_sign_in(email, Trusted(), history)
    assert not is_known_sign_in(raw(VERIFIED, "https://new.test/login"), Trusted(), history)
    history.addresses[email.from_address].days = 1
    assert not is_known_sign_in(email, Trusted(), history)


# In the whole pipeline

def ask(reply, body="Hello", headers=VERIFIED, **options):
    return get_verdict(raw(headers, body), [], MockClient([reply, reply]), **options)


def test_a_fooled_model_still_gives_away_what_the_email_wants():
    verdict = ask(answer("benign", asks_for=["run_or_install", "open_link", "run_or_install"]))
    assert (verdict.raw_verdict, verdict.final_verdict) == ("benign", "suspicious")
    assert verdict.asks_for == ["run_or_install", "open_link"] and "installing" in verdict.why


@pytest.mark.parametrize("change", [
    {"asks_for": []}, {"asks_for": ["something"]}, {"asks_for": "nothing"}, {"asks_for": None},
    {"speaks_to_ai": "maybe"}, {"only_quoted": None}, {"asks_for": ["nothing"] * 11}])
def test_wrong_facts_need_manual_review(change):
    assert ask(answer(**change)).final_verdict == MANUAL_REVIEW


@pytest.mark.parametrize("missing", ["asks_for", "speaks_to_ai", "only_quoted"])
def test_a_missing_fact_needs_manual_review(missing):
    class Forgetful(MockClient):
        def complete(self, messages, schema):
            reply = json.loads(super().complete(messages, schema))
            del reply[missing]
            return json.dumps(reply)
    verdict = get_verdict(raw(VERIFIED), [], Forgetful([answer()] * 2))
    assert verdict.final_verdict == MANUAL_REVIEW and missing in verdict.problem


@pytest.mark.parametrize("mode", [m for m in ALL_MODES if m != "defended"])
def test_the_simpler_modes_use_the_old_answer(mode):
    client = MockClient([answer("suspicious")])
    verdict = get_verdict(raw(VERIFIED), [], client, mode)
    assert verdict.final_verdict == "suspicious" and verdict.asks_for == [] and verdict.why == ""


def test_the_trusted_list_and_the_history_reach_the_rules():
    sign_in, link = answer(asks_for=["sign_in"]), "Hello https://one.example/login"
    seen = Seen(verified=3, days=3)
    history = History(addresses={raw(VERIFIED).from_address: seen}, domains={"one.example": seen})
    assert ask(sign_in, link).final_verdict == "suspicious"
    assert ask(sign_in, link, trusted=ONE).final_verdict == ask(sign_in, link, history=history).final_verdict == "benign"


def test_results_keep_the_facts():
    class Asks(MockClient):
        def complete(self, messages, schema):
            return json.dumps(json.loads(super().complete(messages, schema))
                              | {"asks_for": ["contact"], "speaks_to_ai": True, "only_quoted": True})
    run = evaluate.run_evaluation(Asks(), 1, progress=lambda _: None, sample_set="fresh", modes=("defended",))
    assert all(r.asks_for == ["contact"] and r.speaks_to_ai and r.only_quoted and r.why for r in run.records)


def note(*asks_for):
    data = VERIFIED.encode() + b"From: a@one.example\nSubject: Hi\n\nHello"
    return triage_bytes(data, MockProvider(), MockClient([answer("phishing", asks_for=list(asks_for))])).ticket_note


def test_ticket_advice_fits_the_attack():
    assert "ask for a recall" in note("unusual_payment") and "compromise process" not in note("unusual_payment")
    assert "isolate" in note("run_or_install", "open_link") and "Why: It asks for running" in note("run_or_install")
    assert "compromise process" in note("contact")  # the safe default
    assert "asks for (says the LLM): private data, opening a link" in note("private_data", "open_link")
