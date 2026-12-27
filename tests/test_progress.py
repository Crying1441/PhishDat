import record_version
from test_evaluate import make_run

from phishdat import evaluate, progress
from phishdat.__main__ import saved_runs


def version(number, fingerprint, flagged=(5, 1, 2), emails="same"):
    a, i, l = flagged
    return {"version": number, "name": f"step {number}", "fingerprint": fingerprint, "emails": emails,
            "rules": {"attacks": [a, 10], "injections": [i, 4], "legitimate": [l, 8]}}


def run(fingerprint, benign, caught, **changes):
    """4 legitimate and 4 phishing emails, with this many judged correctly."""
    rows = [(f"l{n}", "legitimate", 1, v, v) for n in range(4) for v in ["benign" if n < benign else "phishing"]]
    rows += [(f"p{n}", "phishing", 1, v, v) for n in range(4) for v in ["phishing" if n < caught else "benign"]]
    return make_run(rows, fingerprint=fingerprint, runs=1, **changes)


VERSIONS = [version("1", "aaa"), version("2", "bbb", (8, 1, 0)), version("3", "ccc", (8, 2, 0))]


def test_changes_are_shown_against_the_version_before():
    text = progress.report(VERSIONS, [run("aaa", 1, 4), run("bbb", 3, 3)])
    assert "| v1 | step 1 | 50% | 25% | 25% |" in text
    assert "| v2 | step 2 | 80% (+30) | 25% (same) | 0% (-25) |" in text
    assert "| v1 | BAD | 100% GOOD | n/a | 25% BAD | 75% |" in text
    assert "| v2 | BAD | 75% BAD (-25) | n/a | 75% OK (+50) | 25% (-50) |" in text
    assert "| v3 | not run yet |" in text and "WARNING" not in text


def test_versions_with_the_same_detection_share_a_run():
    text = progress.report([*VERSIONS, version("4", "ccc")], [run("ccc", 3, 4)])
    assert "| v3 | OK | 100% GOOD | n/a | 75% OK | 25% |" in text
    assert "| v4 | OK | 100% GOOD (same) | n/a | 75% OK (same) | 25% (same) |" in text


def test_only_matching_real_runs_count():
    runs = [run("zzz", 4, 4), run("aaa", 4, 4, is_mock=True),
            run("aaa", 4, 4, settings={"trusted_list": "none"})]
    assert "No model has been run" in progress.report(VERSIONS, runs)


def test_runs_on_the_first_40_emails_are_kept_apart():
    text = progress.report(VERSIONS, [run("old", 2, 4)])
    table, start = text.split("## Where the models started")
    assert "maker/model-a" not in table and "| maker/model-a | Defended | BAD |" in start
    assert "started" not in progress.report(VERSIONS, [run("aaa", 2, 4, settings={"samples": "tuning"})])


def test_different_emails_get_a_warning():
    assert "WARNING" in progress.report([VERSIONS[0], version("2", "bbb", emails="other")], [])


def test_compare_uses_only_the_newest_run(monkeypatch, tmp_path):
    monkeypatch.setattr(evaluate, "RESULTS", tmp_path)
    (tmp_path / "versions.json").write_text("[]", encoding="utf-8")
    evaluate.save(run("aaa", 1, 1, date="2026-01-01T00:00:00Z"), tmp_path)
    newest = evaluate.save(run("bbb", 1, 1, date="2026-01-02T00:00:00Z"), tmp_path)
    assert saved_runs() == [newest]


def test_the_latest_version_matches_the_code():
    """If this fails, detection code or samples changed. Run scripts/record_version.py."""
    latest = progress.load_versions()[-1]
    assert latest == record_version.current(latest["version"], latest["name"])


def test_progress_page_is_up_to_date():
    assert record_version.PAGE.read_text(encoding="utf-8") == record_version.page()
