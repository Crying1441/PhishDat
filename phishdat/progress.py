"""Show how detection changes from one version of PhishDat to the next.

results/versions.json lists every version. Each saved model run is matched to a
version by its fingerprint, which covers the detection code and the test emails.
"""

import json

from . import evaluate
from .evaluate import KEY_SCORES, cell, display_lines, overall, overview, percent, row, score

VERSIONS = evaluate.RESULTS / "versions.json"
RULE_COLUMNS = {"attacks": "Attacks flagged", "injections": "Injections flagged",
                "legitimate": "Legitimate emails wrongly flagged"}


def load_versions(path=VERSIONS):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def change(new, old):
    """Describe a change in percentage points, or "" for the first version."""
    if old is None or not old[1] or not new[1]:
        return ""
    points = round(100 * new[0] / new[1]) - round(100 * old[0] / old[1])
    return f" ({points:+d})" if points else " (same)"


def rules_table(versions):
    """What the code rules catch alone. This needs no model, so every version has it."""
    lines = [row(["Version", "What changed", *RULE_COLUMNS.values()]), "|" + "---|" * 5]
    previous = {}
    for v in versions:
        cells = [f"{percent(*v['rules'][k])}{change(v['rules'][k], previous.get(k))}" for k in RULE_COLUMNS]
        lines.append(row([f"v{v['version']}", v["name"], *cells]))
        previous = v["rules"]
    return lines


def model_table(versions, runs):
    """The defended scores of one model, one line per version. runs maps version to EvalRun."""
    lines = [row(["Version", "Overall", *KEY_SCORES[:3], "False alarms"]), "|" + "---|" * 6]
    previous = {}
    for v in versions:
        run = runs.get(v["version"])
        if run is None:
            lines.append(row([f"v{v['version']}", *["not run yet"] * 5]))
            continue
        scores = score([r for r in run.records if r.mode == "defended"], "final_verdict")
        passed, total = scores["Legitimate emails passed"]
        scores["False alarms"] = (total - passed, total)
        cells = [f"{cell(k, *scores[k])}{change(scores[k], previous.get(k))}"
                 for k in KEY_SCORES[:3]]
        alarms = scores["False alarms"]
        lines.append(row([f"v{v['version']}", overall(scores), *cells,
                          f"{percent(*alarms)}{change(alarms, previous.get('False alarms'))}"]))
        previous = scores
    return lines


def report(versions, results):
    """Build the whole progress page in Markdown."""
    if not versions:
        return "No versions are recorded yet."
    by_fingerprint = {v["fingerprint"]: v["version"] for v in versions}
    models = {}
    for run in sorted(results, key=lambda r: r.date):  # a later run replaces an earlier one
        version = by_fingerprint.get(run.fingerprint)
        if version and not run.is_mock and run.settings.get("trusted_list") != "none":
            models.setdefault(run.model, {})[version] = run

    lines = ["# Progress by version", "",
             "Numbers in brackets show the change from the version before, in percentage points.", "",
             "## Code rules alone", "",
             "The rules need no model. Here they use the example trusted list, which names every "
             "company in the samples, so expect less on real mail.", "", *rules_table(versions), "",
             "## With a model, in defended mode", ""]
    if len({v["emails"] for v in versions}) > 1:
        lines += ["WARNING: these versions were recorded with different test emails, so they can't "
                  "be compared fairly.", ""]
    if not models:
        lines += ["No model has been run on these versions yet."]
    for model, runs in sorted(models.items()):
        lines += [f"### {model}", "", *model_table(versions, runs), ""]
    # Runs from before the test set grew don't record which samples they used.
    first = {r.model: r for r in sorted(results, key=lambda r: r.date)
             if "samples" not in r.settings and not r.is_mock}
    if first:
        lines += ["", "## Where the models started", "",
                  "Version 1's detection on the first 40 emails only. Don't compare "
                  "these with the scores above.", "", *overview([first[m] for m in sorted(first)])]
    return display_lines(lines).rstrip()
