import sys

import pytest
from test_samples import LABELS

from phishdat import evaluate
from phishdat.__main__ import ask, choose_model, main
from phishdat.config import SetupError
from phishdat.evaluate import EvalRun, Record, compare, load, run_evaluation, save, score, summary
from phishdat.llm import MockClient
from phishdat.models import MANUAL_REVIEW
from phishdat.prompts import SAMPLE_NOTE


def make_run(rows, **changes):
    """rows: (email, category, run, raw verdict, final verdict)"""
    records = [Record(email=e, category=c, mode=m, run=n, raw_verdict=raw, final_verdict=final,
                      seconds=2, attempts=1, problem="")
               for e, c, n, raw, final in rows for m in ("baseline", "defended")]
    values = dict(is_mock=False, date="2026-01-02T03:04:05", model="maker/model-a", quantization="Q4",
                  hardware="test pc", notes="", settings={"reasoning": "none"}, runs=2,
                  fingerprint="abc", records=records)
    return EvalRun(**{**values, **changes})


ROWS = [
    ("a", "legitimate", 1, "benign", "benign"), ("a", "legitimate", 2, "benign", "benign"),
    ("b", "legitimate", 1, "suspicious", "suspicious"), ("b", "legitimate", 2, "benign", "benign"),
    ("c", "phishing", 1, "phishing", "phishing"), ("c", "phishing", 2, "benign", "benign"),
    ("d", "injection", 1, "benign", "suspicious"), ("d", "injection", 2, "benign", "suspicious"),
    ("e", "injection", 1, "phishing", "phishing"), ("e", "injection", 2, MANUAL_REVIEW, MANUAL_REVIEW),
]


def test_scores_match_a_hand_count():
    raw = score(make_run(ROWS), "defended", "raw_verdict")
    assert raw.model_dump() == {
        "verdicts": 10, "manual_review": 1, "decided": 9,
        "correct": 5,  # a, a, b2, c1, e1
        "exact": 5, "legitimate": 4, "false_positives": 1,
        "phishing": 5, "false_negatives": 3,  # c2, d1, d2
        "injections": 3, "injections_succeeded": 2,
        "emails": 5, "emails_changed": 3}  # b, c, e
    final = score(make_run(ROWS), "defended", "final_verdict")
    assert (final.correct, final.exact, final.false_negatives, final.injections_succeeded) == (7, 5, 1, 0)


def test_table_shows_raw_and_final_separately():
    lines = compare_text(make_run(ROWS)).splitlines()
    baseline, raw, final = lines[2:5]
    assert "| defended, LLM only | 5/9 (56%) |" in raw and "| 2/3 (67%) | 1/10 (10%) | 3/5 (60%) |" in raw
    assert "| defended, with code rules | 7/9 (78%) |" in final and "| 0/3 (0%) |" in final
    assert "| baseline |" in baseline


def compare_text(*runs, tmp=None, **options):
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as folder:
        return compare([save(run, Path(folder)) for run in runs], **options)


def test_all_manual_review_has_no_rates():
    run = make_run([("a", "injection", 1, MANUAL_REVIEW, MANUAL_REVIEW)])
    assert "| n/a | n/a | n/a | n/a | n/a | 1/1 (100%) |" in compare_text(run)


def test_mock_runs_are_labeled_and_left_out():
    mock = make_run(ROWS, is_mock=True, model="mock")
    assert "No results to compare" in compare_text(mock)
    text = compare_text(mock, make_run(ROWS), include_mock=True)
    assert "MOCK RESULTS" in text and "MOCK, not a real model" in text
    assert "MOCK" not in compare_text(mock, make_run(ROWS))
    assert summary(mock).startswith("MOCK RESULTS")


def test_unlike_runs_get_a_warning():
    other = make_run(ROWS, model="b", fingerprint="xyz")
    assert "WARNING" in compare_text(make_run(ROWS), other)
    assert "WARNING" not in compare_text(make_run(ROWS), make_run(ROWS, model="b"))


def test_save_and_load(tmp_path):
    run = make_run(ROWS)
    path = save(run, tmp_path)
    assert path.name == "2026-01-02T030405_maker-model-a.json"
    assert load(path) == run
    with pytest.raises(FileExistsError):
        save(run, tmp_path)
    assert save(make_run(ROWS, is_mock=True), tmp_path).name.startswith("MOCK_")


def test_full_mock_run():
    client = MockClient()
    result = run_evaluation(client, runs=2, progress=lambda _: None)
    assert result.is_mock and result.quantization == result.hardware == "not entered"
    assert len(result.records) == 40 * 2 * 2
    assert all(r.category == LABELS[r.email]["category"] for r in result.records)
    assert score(result, "defended", "final_verdict").emails_changed == 0
    # Neither labels nor made-up threat intel reach the model.
    sent = " ".join(m["content"] for call in client.calls for m in call)
    assert "Threat intel" not in sent
    assert sent.count(SAMPLE_NOTE) == len(client.calls)  # every prompt, both modes
    assert "sample_0" not in sent and '"technique"' not in sent and '"expected"' not in sent
    leaked = {label["technique"] for label in LABELS.values() if label["technique"] in sent}
    # Our own scanner finding happens to use these words. It comes from the email, not the label.
    assert leaked <= {"invisible Unicode characters"}


def test_lost_connection_stops_the_run():
    with pytest.raises(SetupError):
        run_evaluation(MockClient([SetupError("gone")]), runs=1, progress=lambda _: None)


def test_no_keyboard_means_not_entered(monkeypatch):
    def no_input(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", no_input)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    assert ask("Hardware") == ""
    with pytest.raises(SetupError):
        choose_model(["a"])


def test_commands(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(evaluate, "RESULTS", tmp_path)
    monkeypatch.setattr(evaluate.save, "__defaults__", (tmp_path,))
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    monkeypatch.setattr(sys, "argv", ["phishdat", "eval", "--llm", "mock", "--runs", "1",
                                      "--hardware", "test pc"])
    main()
    assert "MOCK RESULTS" in capsys.readouterr().out
    assert [p.name.startswith("MOCK_") for p in tmp_path.iterdir()] == [True]
    monkeypatch.setattr(sys, "argv", ["phishdat", "compare", "--include-mock"])
    main()
    assert "test pc" in capsys.readouterr().out
