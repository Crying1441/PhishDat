"""Record the current detection code as a version and update PROGRESS.md.

    python scripts/record_version.py 3 "Fewer false alarms"
    python scripts/record_version.py            (only updates PROGRESS.md)

Recording the same version number again replaces it. Only tuning emails are used.
"""

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishdat import evaluate, progress  # noqa: E402
from phishdat.impersonation import load_trusted  # noqa: E402
from phishdat.parser import parse_file  # noqa: E402
from phishdat.rules import find_signals  # noqa: E402

EMAILS = evaluate.SAMPLES / "emails"
PAGE = ROOT / "PROGRESS.md"


def rule_scores():
    """Count how many emails of each kind get a strong finding: [flagged, total]."""
    labels = json.loads((evaluate.SAMPLES / "labels.json").read_text(encoding="utf-8"))
    trusted = load_trusted(evaluate.TRUSTED)
    counts = {"attacks": [0, 0], "injections": [0, 0], "legitimate": [0, 0]}
    for path in sorted(EMAILS.glob("*.eml")):
        category = labels[path.name]["category"]
        flagged = any(f.strong for f in find_signals(parse_file(path), trusted=trusted))
        kinds = ["legitimate"] if category == "legitimate" else ["attacks"]
        kinds += ["injections"] if category == "injection" else []
        for kind in kinds:
            counts[kind][0] += flagged
            counts[kind][1] += 1
    return counts


def emails_id():
    digest = hashlib.sha256()
    for path in sorted(EMAILS.glob("*.eml")):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:12]


def current(version, name):
    return {"version": version, "name": name, "fingerprint": evaluate.fingerprint("tuning"),
            "emails": emails_id(), "rules": rule_scores()}


def page():
    runs = [evaluate.load(p) for p in sorted(evaluate.RESULTS.glob("2*.json"))]
    return progress.report(progress.load_versions(), runs) + "\n"


def main():
    if len(sys.argv) == 3:
        versions = [v for v in progress.load_versions() if v["version"] != sys.argv[1]]
        versions = sorted([*versions, current(*sys.argv[1:])], key=lambda v: int(v["version"]))
        progress.VERSIONS.write_text(json.dumps(versions, indent=1) + "\n", encoding="utf-8", newline="\n")
    PAGE.write_text(page(), encoding="utf-8", newline="\n")
    print(page())


if __name__ == "__main__":
    main()
