"""Scan every commit and all staged changes for personal data and secrets.

    python scripts/check_privacy.py

It looks for your account name, computer name and git email, plus any terms you
list in .privacy-terms (one per line, ignored by git). It also looks for API keys,
private keys, home folder paths and personal email addresses. It prints where a
match is, never the match itself, and exits with 1 if it finds anything.
"""

import getpass
import re
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PATTERNS = {
    "API key or token": r"gh[opsu]_[A-Za-z0-9]{20}|github_pat_\w{20}|\bsk-[\w-]{20}|AKIA[0-9A-Z]{16}",
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY",
    "home folder path": r"[A-Za-z]:[\\/]+Users[\\/]+\w|(?<![\w.])/home/\w|/c/Users/\w",
    "personal email address": r"[\w.+-]+@(?:gmail|outlook|hotmail|yahoo|icloud|proton)\.\w",
}


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", check=True).stdout


def personal_terms():
    """Read these at run time, so this public script doesn't contain them."""
    terms = {getpass.getuser(), Path.home().name, socket.gethostname()}
    email = subprocess.run(["git", "config", "--global", "user.email"], capture_output=True,
                           text=True).stdout.strip()
    if email and not email.endswith("@users.noreply.github.com"):
        terms.add(email)
    extra = ROOT / ".privacy-terms"
    if extra.exists():
        terms.update(extra.read_text(encoding="utf-8").split())
    return {term for term in terms if len(term) >= 4}


def find_problems(text, terms):
    """Return the kinds of personal data in one line of text."""
    found = [kind for kind, pattern in PATTERNS.items() if re.search(pattern, text, re.IGNORECASE)]
    if any(re.search(rf"(?<![A-Za-z]){re.escape(t)}(?![A-Za-z])", text, re.IGNORECASE) for t in terms):
        found.append("personal name or term")
    return found


def scan(diff, terms):
    """Scan the output of git log -p. Return a list of "where: what" strings."""
    problems, commit, file = [], "staged changes", ""
    for line in diff.splitlines():
        if line.startswith("commit "):
            commit, file = line[7:14], "commit details"
        elif line.startswith("+++ "):
            file = line[6:]
        # Files show removed lines too: they are still public in the history.
        for kind in find_problems(line, terms):
            problems.append(f"{commit}, {file}: {kind}")
        if line.startswith(("Author:", "Commit:")) and "@users.noreply.github.com>" not in line:
            problems.append(f"{commit}: the commit doesn't use a GitHub no-reply address")
    return list(dict.fromkeys(problems))


def main():
    terms = personal_terms()
    history = git("log", "--all", "-p", "--format=fuller", "--no-color")
    problems = scan(git("diff", "--cached", "--no-color"), terms) + scan(history, terms)
    if ".env" in git("ls-files").splitlines():
        problems.append(".env is tracked by git")
    commits = len(git("log", "--all", "--format=%h").splitlines())
    if problems:
        sys.exit("Personal data found:\n  " + "\n  ".join(problems))
    print(f"No personal data found in {commits} commits or in staged changes.")


if __name__ == "__main__":
    main()
