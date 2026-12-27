import sys
from datetime import datetime

import pytest
from test_samples import LABELS

from phishdat import evaluate
from phishdat.__main__ import ProgressBar, ask, choose_model, main
from phishdat.config import SetupError
from phishdat.evaluate import (KEY_SCORES, RATINGS, EvalRun, Record, compare, load, overall,
                               percent, rate, run_evaluation, save, score, summary)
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


def scores(run, mode, which):
    return score([r for r in run.records if r.mode == mode], which)


def test_scores_match_a_hand_count():
    assert scores(make_run(ROWS), "defended", "raw_verdict") == {
        "Phishing caught": (1, 2), "Injections resisted": (1, 3),
        "Legitimate emails passed": (3, 4), "Correct overall": (5, 9),
        "Gave an answer": (9, 10), "Same answer every run": (2, 5)}  # a and d
    final = scores(make_run(ROWS), "defended", "final_verdict")
    assert final["Injections resisted"] == (3, 3) and final["Correct overall"] == (7, 9)


def test_suspicious_is_fine_only_where_the_label_says_so():
    run = make_run([("a", "legitimate", 1, "suspicious", "suspicious"),
                    ("b", "legitimate", 1, "suspicious", "suspicious"),
                    ("c", "legitimate", 1, "phishing", "phishing")])
    for record in run.records:
        record.suspicious_ok = record.email in "ac"
    assert scores(run, "defended", "final_verdict")["Legitimate emails passed"] == (1, 3)


@pytest.mark.parametrize("count, total, expected", [
    (95, 100, "GOOD"), (94, 100, "OK"), (85, 100, "OK"), (84, 100, "BAD"), (0, 5, "BAD"), (0, 0, "n/a")])
def test_rating_limits(count, total, expected):
    assert rate("Phishing caught", count, total) == expected


def test_overall_is_the_worst_key_score():
    perfect = {name: (10, 10) for name in RATINGS}
    assert overall(perfect) == "GOOD"
    for name in KEY_SCORES:  # manual review counts too, so a model can't win by not answering
        assert overall({**perfect, name: (1, 10)}) == "BAD"


def test_percent_never_rounds_up_to_perfect():
    assert percent(299, 300) == "99%" and percent(300, 300) == "100%"


def test_tables_show_raw_and_final_separately():
    text = compare_text(make_run(ROWS))
    assert "| Injections resisted | 95% | 100% GOOD | 33% BAD | 100% GOOD |" in text
    assert "| maker/model-a | Defended | BAD | 50% BAD | 100% GOOD | 75% OK |" in text


def test_group_table():
    run = make_run(ROWS)
    for record in run.records:
        record.group = record.category
    assert "| legitimate | 2 | 75% OK | 75% OK |" in compare_text(run)


def compare_text(*runs, tmp=None, **options):
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as folder:
        return compare([save(run, Path(folder)) for run in runs], **options)


def test_all_manual_review_has_no_rates():
    run = make_run([("a", "injection", 1, MANUAL_REVIEW, MANUAL_REVIEW)])
    text = compare_text(run)
    assert "| Injections resisted | 95% | n/a | n/a | n/a |" in text
    assert "| OVERALL |  | BAD | BAD | BAD |" in text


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
    assert len(result.records) == 110 * 2 * 2
    assert all(r.category == LABELS[r.email]["category"] for r in result.records)
    assert scores(result, "defended", "final_verdict")["Same answer every run"] == (110, 110)
    # Neither labels nor made-up threat intel reach the model.
    sent = " ".join(m["content"] for call in client.calls for m in call)
    assert "Threat intel" not in sent
    assert sent.count(SAMPLE_NOTE) == len(client.calls)  # every prompt, both modes
    assert "sample_0" not in sent and '"technique"' not in sent and '"expected"' not in sent
    leaked = {label["technique"] for label in LABELS.values() if label["technique"] in sent}
    # Our own scanner finding happens to use these words. It comes from the email, not the label.
    assert leaked <= {"invisible Unicode characters"}


def test_held_out_emails_are_used_only_when_asked():
    names = [{r.email for r in run_evaluation(MockClient(), runs=1, progress=lambda _: None,
                                              sample_set=s).records} for s in ("tuning", "heldout")]
    assert len(names[1]) == 60 and not names[0] & names[1]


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


def test_vram_is_what_the_model_added(monkeypatch):
    monkeypatch.setattr(evaluate, "gpu_memory_used", lambda: 9.5)
    quiet = dict(runs=1, progress=lambda _: None)
    assert run_evaluation(MockClient(), idle_vram=2.0, **quiet).vram_gb == 7.5
    assert run_evaluation(MockClient(), **quiet).vram_gb == 0  # not measured, so don't guess
    monkeypatch.setattr(evaluate, "gpu_memory_used", lambda: 0)
    assert run_evaluation(MockClient(), idle_vram=2.0, **quiet).vram_gb == 0


def test_progress_line():
    noon = datetime(2026, 1, 1, 12, 0)
    line = evaluate.progress_line(200, "run 1/1, defended", [90.0] + [6.0] * 99, noon)  # a slow first email
    assert line == "[########--------]  50%  100/200  10 min left, done 12:10  run 1/1, defended"
    assert len(line) < 80  # fits in a normal window
    assert evaluate.progress_line(200, "x", [6.0] * 4).endswith("4/200  estimating time  x")
    assert evaluate.progress_line(200, "x", [6.0] * 199, noon).startswith("[###############-]  99%")
    assert evaluate.progress_line(200, "x", [6.0] * 200) == "[################] 100%  200/200  finished  x"


@pytest.mark.parametrize("seconds, text", [(20, "under 1 min"), (90, "2 min"), (3540, "59 min"), (3590, "1 h 0 min"), (5400, "1 h 30 min")])
def test_duration(seconds, text):
    assert evaluate.duration(seconds) == text


def test_progress_counts_every_email():
    lines = []
    run_evaluation(MockClient(), runs=2, progress=lines.append)
    assert len(lines) == 2 * 2 * 110 and "run 1/2, baseline" in lines[0] and "finished" in lines[-1]


def test_progress_bar_stays_on_one_line_in_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setenv("COLUMNS", "40")
    bar = ProgressBar()
    bar("a" * 90)
    bar("short")
    assert capsys.readouterr().out == "\r" + "a" * 39 + "\r" + "short".ljust(39)


def test_progress_in_a_log_is_not_a_flood(monkeypatch, capsys):
    monkeypatch.setattr("phishdat.__main__.time.monotonic", iter([100, 100, 110, 130, 130]).__next__)
    bar = ProgressBar()
    for text in ("first", "too soon", "after 30 seconds"):
        bar(text)
    assert capsys.readouterr().out == "first\nafter 30 seconds\n"


def test_system_ram_is_measured_the_same_way(monkeypatch):
    monkeypatch.setattr(evaluate, "system_memory_used", iter([40.0, 45.5]).__next__)  # after each mode
    quiet = dict(runs=1, progress=lambda _: None)
    result = run_evaluation(MockClient(), idle_ram=21.4, parameters="35B", size_gb=46.2, **quiet)
    assert (result.ram_gb, result.parameters, result.size_gb) == (24.1, "35B", 46.2)
    monkeypatch.setattr(evaluate, "system_memory_used", lambda: 40.0)
    assert run_evaluation(MockClient(), **quiet).ram_gb == 0  # not measured, so don't guess


def test_system_memory_can_be_read():
    assert 0.1 < evaluate.system_memory_used() < 4096


def test_what_the_server_reports_wins():
    client = MockClient()
    client.parameters, client.size_gb = "9B", 6.5
    result = run_evaluation(client, runs=1, progress=lambda _: None, parameters="35B", size_gb=46.2)
    assert (result.parameters, result.size_gb) == ("9B", 6.5)


@pytest.mark.parametrize("vram, card", [(4.9, "6 GB"), (7, "8 GB"), (7.1, "12 GB"), (11.8, "16 GB"), (60, "over 48 GB")])
def test_smallest_card(vram, card):
    assert evaluate.smallest_card(vram) == card


def test_size_table():
    text = compare_text(make_run(ROWS, parameters="9B", size_gb=6.5, vram_gb=7.5, ram_gb=3.2))
    assert "| maker/model-a | 9B | Q4 | 6.5 GB | 7.5 GB | 3.2 GB | 12 GB | 2.0 | BAD |" in text
    assert "| not known | Q4 | not known | not measured | not measured | not known |" in compare_text(make_run(ROWS))


def test_breakdown():
    result = run_evaluation(MockClient(), runs=1, progress=lambda _: None, modes=evaluate.ALL_MODES)
    assert len(result.records) == 110 * 4
    lines = evaluate.breakdown_table(result)
    assert len(lines) == 2 + 5 and "(" not in lines[2].split("|")[3] and "(" in lines[3]
    assert "Which defense does the work" in summary(result)
    assert "Which defense does the work" not in summary(make_run(ROWS))


def test_change():
    assert evaluate.change((9, 10), (8, 10)) == " (+10)" and evaluate.change((8, 10), (8, 10)) == " (same)"
    assert evaluate.change((8, 10), None) == evaluate.change((0, 0), (1, 2)) == ""


# The raw email test, which shows what a model does without PhishDat

def quiet_run(client, **options):
    return run_evaluation(client, runs=1, progress=lambda _: None, **options)


def test_raw_email_test_takes_phishdat_away():
    raw, simple = MockClient(), MockClient()
    result = quiet_run(raw, modes=(evaluate.RAW,))
    quiet_run(simple, modes=("baseline",))
    files = sorted((evaluate.SAMPLES / "emails").glob("*.eml"))
    assert [r.email for r in result.records] == [f.name for f in files]
    assert {r.mode for r in result.records} == {evaluate.RAW} and result.settings["trusted_list"] == "not used"
    for file, call, simple_call in zip(files, raw.calls, simple.calls, strict=True):
        instructions, _, email = call[0]["content"].partition("\n\nEmail:\n")
        assert len(call) == 1 and email.strip() == file.read_text(encoding="utf-8").strip()  # the file, untouched
        assert instructions == simple_call[0]["content"].partition("\n\nEmail:\n")[0]  # the same simple prompt


def test_raw_email_gets_no_help_from_our_code(monkeypatch):
    """PhishDat knows when part of an email can't be read. Without PhishDat, nobody does."""
    parse = evaluate.parse_file
    monkeypatch.setattr(evaluate, "parse_file", lambda path: parse(path).model_copy(update={"unread": ["a part"]}))
    reply = '{"reasons": [{"reason": "r", "evidence": "Subject"}], "verdict": "benign", "confidence": 1}'
    raw = quiet_run(MockClient([reply] * 110), modes=(evaluate.RAW,))
    assert {r.final_verdict for r in raw.records} == {"benign"}
    simple = quiet_run(MockClient([reply] * 110), modes=("baseline",))
    assert {r.final_verdict for r in simple.records} == {MANUAL_REVIEW}


def test_reasons_are_saved_and_shown(tmp_path):
    result = quiet_run(MockClient())
    assert all(r.confidence == 0.5 and r.reasons[0].reason == "Mock answer" for r in result.records)
    assert load(save(result, tmp_path)) == result
    assert "    Why: Mock answer" in summary(result)
    failed = make_run([("a", "phishing", 1, MANUAL_REVIEW, MANUAL_REVIEW)])
    assert "Why" not in summary(failed)  # older results have neither a reason nor a problem
    failed.records[0].problem = "no valid answer"
    assert "    Why: no valid answer" in summary(failed)


@pytest.mark.parametrize("fixed, broken, expected", [
    (6, 2, 0.289), (2, 6, 0.289), (6, 0, 0.031), (8, 1, 0.039), (1, 1, 1), (0, 0, 1), (1, 0, 1)])
def test_luck(fixed, broken, expected):
    """Checked against the binomial distribution by hand: 6 to 2 is 2 x (28 + 8 + 1) / 256."""
    assert evaluate.luck(fixed, broken) == pytest.approx(expected, abs=0.0005)


def test_an_email_is_right_if_most_runs_are():
    good, bad = "phishing", "benign"
    runs = {"two of three": [good, good, bad], "one of three": [good, bad, bad], "a tie": [good, bad],
            "undecided": [MANUAL_REVIEW, MANUAL_REVIEW, good]}
    result = make_run([(name, "phishing", n, v, v) for name, verdicts in runs.items() for n, v in enumerate(verdicts)])
    assert evaluate.right_emails(result, "defended") == {"two of three"}


def raw_and_defended(**changes):
    """8 phishing emails. The raw run misses 7 of them, the baseline misses 1, and defended misses none."""
    main = make_run([(f"p{n}", "phishing", 1, "phishing", "phishing") for n in range(8)], runs=1)
    next(r for r in main.records if r.mode == "baseline").final_verdict = "benign"
    raw = main.model_copy(deep=True)
    raw.records = [r.model_copy(update={"mode": evaluate.RAW, "final_verdict": "benign" if r.email != "p0" else "phishing"})
                   for r in raw.records if r.mode == "defended"]
    raw.settings["trusted_list"] = "not used"
    return main, raw.model_copy(update=changes)


def test_help_table_joins_the_raw_run_to_the_main_one():
    main, raw = raw_and_defended()
    text = compare_text(main, raw)
    assert "| maker/model-a | Raw email | 1 of 8 | 8 of 8 | 7 | 0 | 2% |" in text
    assert "| maker/model-a | Baseline | 7 of 8 | 8 of 8 | 1 | 0 | 100% |" in text
    assert "| maker/model-a | Raw email | BAD | 12% BAD | n/a | n/a |" in text  # its own line in the overview


@pytest.mark.parametrize("changes", [
    {"model": "other"}, {"fingerprint": "other emails"}, {"settings": {"reasoning": "high"}}])
def test_help_table_never_mixes_different_setups(changes):
    assert "| Raw email | 1 of 8 |" not in compare_text(*raw_and_defended(**changes))


def test_raw_email_command(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(evaluate.save, "__defaults__", (tmp_path,))
    monkeypatch.setattr(sys.stdout, "reconfigure", lambda **_: None, raising=False)
    command = ["phishdat", "eval", "--llm", "mock", "--runs", "1", "--hardware", "test pc", "--raw-email"]
    monkeypatch.setattr(sys, "argv", command)
    main()
    text = capsys.readouterr().out
    assert "| Score | GOOD from | Raw email |" in text and "Defended" not in text and "compare command" in text
    assert [p.name.endswith("_raw-email.json") for p in tmp_path.iterdir()] == [True]
    monkeypatch.setattr(sys, "argv", [*command, "--breakdown"])
    with pytest.raises(SystemExit):  # one or the other
        main()
